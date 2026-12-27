"""Read-only Microsoft Fabric REST API + SQL Analytics Endpoint connector."""

from __future__ import annotations

import json
import os
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..models import CapacityMetrics, ColumnMeta, EnvironmentSnapshot, TableAsset
from .base import WarehouseBackend

FABRIC_API_BASE = "https://api.fabric.microsoft.com/v1"


class LiveFabricBackend(WarehouseBackend):
    """
    Strictly read-only live Microsoft Fabric connector.

    Authentication:
      - Set `FABRIC_ACCESS_TOKEN` (Entra ID token scoped to `https://api.fabric.microsoft.com/.default`), OR
      - Install `azure-identity` (`pip install -e ".[fabric]"`) to use `DefaultAzureCredential`.

    SQL Analytics Endpoint (optional, required for `run_guarded_sql` & schema discovery):
      - Set `FABRIC_SQL_ENDPOINT` (e.g. `<id>.datawarehouse.fabric.microsoft.com`)
      - Set `FABRIC_SQL_DATABASE` (lakehouse / warehouse name)
      - Install `pyodbc` + Microsoft ODBC Driver 18 for SQL Server.
    """

    dialect = "tsql"

    def __init__(
        self,
        access_token: Optional[str] = None,
        sql_endpoint: Optional[str] = None,
        sql_database: Optional[str] = None,
        workspace_filter: Optional[str] = None,
    ) -> None:
        self._access_token = access_token or os.environ.get("FABRIC_ACCESS_TOKEN")
        self._sql_endpoint = sql_endpoint or os.environ.get("FABRIC_SQL_ENDPOINT")
        self._sql_database = sql_database or os.environ.get("FABRIC_SQL_DATABASE")
        self._workspace_filter = workspace_filter or os.environ.get("FABRIC_WORKSPACE_NAME")

    def _resolve_token(self, scope: str = "https://api.fabric.microsoft.com/.default") -> str:
        if self._access_token:
            return self._access_token
        try:
            from azure.identity import DefaultAzureCredential  # type: ignore
        except ImportError as exc:
            raise RuntimeError(
                "No FABRIC_ACCESS_TOKEN set and `azure-identity` is not installed. "
                "Install `pip install -e \".[fabric]\"` or export FABRIC_ACCESS_TOKEN."
            ) from exc
        cred = DefaultAzureCredential()
        return cred.get_token(scope).token

    def _fabric_get(self, path: str) -> Dict[str, Any]:
        token = self._resolve_token()
        req = urllib.request.Request(
            f"{FABRIC_API_BASE}{path}",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
            },
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def get_snapshot(self) -> EnvironmentSnapshot:
        workspaces_resp = self._fabric_get("/workspaces")
        workspaces = workspaces_resp.get("value", [])
        if self._workspace_filter:
            workspaces = [
                w for w in workspaces if w.get("displayName", "").lower() == self._workspace_filter.lower()
            ]

        capacities: List[CapacityMetrics] = []
        try:
            cap_resp = self._fabric_get("/capacities")
            for c in cap_resp.get("value", []):
                capacities.append(
                    CapacityMetrics(
                        capacity_name=c.get("displayName", c.get("id", "unknown")),
                        sku=str(c.get("sku", "F8")),
                        region=str(c.get("region", "unknown")),
                        # Capacity Metrics App API/semantic model supplies live CU %; defaults conservative until wired
                        avg_cu_utilization_pct=50.0,
                        p95_cu_utilization_pct=75.0,
                        idle_hours_per_day=0.0,
                    )
                )
        except Exception:
            # Non-admin users may not have tenant-level /capacities permission
            pass

        tables: List[TableAsset] = []
        for ws in workspaces:
            ws_id = ws.get("id")
            ws_name = ws.get("displayName", str(ws_id))
            try:
                items = self._fabric_get(f"/workspaces/{ws_id}/items").get("value", [])
            except Exception:
                continue
            for item in items:
                if item.get("type") != "Lakehouse":
                    continue
                lh_id = item.get("id")
                lh_name = item.get("displayName", str(lh_id))
                try:
                    lh_tables = self._fabric_get(
                        f"/workspaces/{ws_id}/lakehouses/{lh_id}/tables"
                    ).get("data", [])
                except Exception:
                    lh_tables = []
                for tbl in lh_tables:
                    tables.append(
                        TableAsset(
                            workspace=ws_name,
                            lakehouse=lh_name,
                            schema=str(tbl.get("schema", "dbo") or "dbo"),
                            name=str(tbl.get("name", "unknown")),
                            asset_type="delta_table",
                            description=f"Live Fabric Lakehouse table ({tbl.get('format', 'delta')})",
                        )
                    )

        # Optionally enrich schemas/views from SQL Analytics Endpoint if configured
        if self._sql_endpoint and self._sql_database:
            self._enrich_from_sql_endpoint(tables)

        return EnvironmentSnapshot(
            tenant_label=self._workspace_filter or "Live Microsoft Fabric Tenant",
            captured_at_utc=datetime.now(timezone.utc).isoformat(),
            source_backend="fabric_live",
            capacities=capacities,
            tables=tables,
        )

    def _enrich_from_sql_endpoint(self, tables: List[TableAsset]) -> None:
        try:
            cols, rows = self.execute_readonly_sql(
                "SELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, DATA_TYPE "
                "FROM INFORMATION_SCHEMA.COLUMNS ORDER BY TABLE_SCHEMA, TABLE_NAME, ORDINAL_POSITION"
            )
            _ = cols
            by_fq = {t.fq_name.lower(): t for t in tables}
            for schema, name, col_name, dtype in rows:
                fq = f"{schema}.{name}".lower()
                if fq not in by_fq:
                    t = TableAsset(
                        workspace="sql_endpoint",
                        lakehouse=self._sql_database or "warehouse",
                        schema=str(schema),
                        name=str(name),
                        asset_type="delta_table",
                    )
                    tables.append(t)
                    by_fq[fq] = t
                by_fq[fq].columns.append(ColumnMeta(name=str(col_name), data_type=str(dtype)))
        except Exception:
            pass

    def execute_readonly_sql(self, sql: str) -> Tuple[List[str], List[Sequence[Any]]]:
        if not self._sql_endpoint or not self._sql_database:
            raise RuntimeError(
                "FABRIC_SQL_ENDPOINT and FABRIC_SQL_DATABASE must be set to run live SQL queries."
            )
        try:
            import pyodbc  # type: ignore
        except ImportError as exc:
            raise RuntimeError(
                "`pyodbc` is required for live Fabric SQL Endpoint queries. Install `pip install -e \".[fabric]\"`."
            ) from exc

        import struct

        token_bytes = self._resolve_token("https://database.windows.net/.default").encode("utf-16-le")
        token_struct = struct.pack(f"<I{len(token_bytes)}s", len(token_bytes), token_bytes)
        conn_str = (
            "Driver={ODBC Driver 18 for SQL Server};"
            f"Server={self._sql_endpoint},1433;"
            f"Database={self._sql_database};"
            "Encrypt=yes;TrustServerCertificate=no;ApplicationIntent=ReadOnly;"
        )
        with pyodbc.connect(conn_str, attrs_before={1256: token_struct}, timeout=30) as conn:
            cur = conn.cursor()
            cur.execute(sql)
            cols = [d[0] for d in (cur.description or [])]
            rows = cur.fetchall()
            return cols, rows
