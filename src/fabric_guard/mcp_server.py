"""Spec-compliant Model Context Protocol (MCP) JSON-RPC 2.0 stdio server."""

from __future__ import annotations

import json
import sys
import time
from typing import Any, Dict, IO, List, Optional

from . import __version__
from .audit_log import AuditLogger
from .connectors.base import WarehouseBackend
from .finops import FinOpsAnalyzer
from .policy import PolicyConfig
from .report import render_markdown_report
from .sql_guard import SqlGuard

MCP_PROTOCOL_VERSION = "2024-11-05"


class FabricGuardMcpServer:
    """Exposes governed Fabric catalog, SQL execution, and FinOps diagnostics via MCP."""

    def __init__(
        self,
        backend: WarehouseBackend,
        policy: PolicyConfig,
        audit_logger: Optional[AuditLogger] = None,
    ) -> None:
        self.backend = backend
        self.policy = policy
        self.audit_logger = audit_logger or AuditLogger()
        self.analyzer = FinOpsAnalyzer(policy)

    def _tool_definitions(self) -> List[Dict[str, Any]]:
        return [
            {
                "name": "list_catalog",
                "description": (
                    "List accessible Microsoft Fabric workspaces, lakehouses, tables, and views "
                    "with row counts, freshness, PII classification flags, and governance status."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "schema": {
                            "type": "string",
                            "description": "Optional schema filter (e.g. 'gold', 'silver').",
                        }
                    },
                },
            },
            {
                "name": "describe_table",
                "description": (
                    "Inspect a table or view's columns, semantic descriptions, PII classifications, "
                    "and Delta storage health metrics (active files, small files, unvacuumed GB)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "table": {
                            "type": "string",
                            "description": "Table name or schema.table (e.g. 'gold.dim_customers').",
                        }
                    },
                    "required": ["table"],
                },
            },
            {
                "name": "explain_query_risk",
                "description": (
                    "Dry-run governance & cost check for a SQL query BEFORE execution. Detects write attempts, "
                    "Cartesian joins, unbounded full-table scans, runaway views, and PII columns."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "sql": {
                            "type": "string",
                            "description": "Proposed SQL query to evaluate.",
                        }
                    },
                    "required": ["sql"],
                },
            },
            {
                "name": "run_guarded_sql",
                "description": (
                    "Execute a strictly read-only, policy-checked SQL query with automatic row limits, "
                    "Cartesian join blocking, deterministic PII column masking, and JSONL audit logging."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "sql": {
                            "type": "string",
                            "description": "Read-only SELECT / WITH query to run.",
                        }
                    },
                    "required": ["sql"],
                },
            },
            {
                "name": "run_finops_audit",
                "description": (
                    "Run the Microsoft Fabric FinOps diagnostic engine to quantify monthly/annual USD savings "
                    "across F-SKU right-sizing, idle pause schedules, Delta small-file bloat, unvacuumed storage, "
                    "runaway views, and PII readiness."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "format": {
                            "type": "string",
                            "enum": ["json", "markdown"],
                            "description": "Output format (default: json).",
                        }
                    },
                },
            },
        ]

    def _resource_definitions(self) -> List[Dict[str, Any]]:
        return [
            {
                "uri": "fabric://policy/active",
                "name": "Active Governance & FinOps Policy",
                "mimeType": "application/json",
                "description": "Active SQL guard, PII protection, and FinOps threshold policy.",
            },
            {
                "uri": "fabric://finops/latest-report",
                "name": "Executive FinOps Audit Report",
                "mimeType": "text/markdown",
                "description": "Boardroom-ready Markdown FinOps & AI-readiness diagnostic report.",
            },
        ]

    def call_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        snapshot = self.backend.get_snapshot()
        guard = SqlGuard(self.policy, snapshot.tables)

        if name == "list_catalog":
            schema_filter = str(arguments.get("schema", "")).strip().lower()
            items = []
            for t in snapshot.tables:
                if schema_filter and t.schema.lower() != schema_filter:
                    continue
                pii_cols = [c.name for c in t.columns if c.is_pii or self.policy.is_pii_column(c.name)]
                items.append(
                    {
                        "workspace": t.workspace,
                        "lakehouse": t.lakehouse,
                        "table": t.fq_name,
                        "type": t.asset_type,
                        "row_count": t.row_count,
                        "active_gb": round(t.active_gb, 3),
                        "last_modified_days_ago": t.last_modified_days_ago,
                        "pii_columns": pii_cols,
                        "description": t.description,
                    }
                )
            self.audit_logger.record("list_catalog", "ALLOW", {"schema_filter": schema_filter, "count": len(items)})
            return self._ok_json({"tenant": snapshot.tenant_label, "tables": items})

        if name == "describe_table":
            target = str(arguments.get("table", "")).strip().lower()
            found = next(
                (t for t in snapshot.tables if t.fq_name.lower() == target or t.name.lower() == target),
                None,
            )
            if not found:
                return self._error_text(f"Table or view '{target}' not found in governed catalog.")
            payload = {
                "table": found.fq_name,
                "workspace": found.workspace,
                "lakehouse": found.lakehouse,
                "type": found.asset_type,
                "row_count": found.row_count,
                "active_gb": round(found.active_gb, 3),
                "active_files": found.active_files,
                "small_files": found.small_files,
                "avg_file_mb": round(found.avg_file_mb, 2),
                "unvacuumed_gb": round(found.unvacuumed_gb, 3),
                "description": found.description,
                "owner": found.owner,
                "columns": [
                    {
                        "name": c.name,
                        "data_type": c.data_type,
                        "description": c.description,
                        "is_pii": bool(c.is_pii or self.policy.is_pii_column(c.name)),
                        "pii_category": c.pii_category,
                    }
                    for c in found.columns
                ],
            }
            self.audit_logger.record("describe_table", "ALLOW", {"table": found.fq_name})
            return self._ok_json(payload)

        if name == "explain_query_risk":
            sql = str(arguments.get("sql", ""))
            check = guard.validate(sql, dialect=self.backend.dialect)
            self.audit_logger.record(
                "explain_query_risk",
                "ALLOW" if check.allowed else "DENY",
                {"risk_level": check.risk_level, "reasons": check.reasons, "tables": check.referenced_tables},
            )
            return self._ok_json(check.to_dict())

        if name == "run_guarded_sql":
            sql = str(arguments.get("sql", ""))
            t0 = time.perf_counter()
            check = guard.validate(sql, dialect=self.backend.dialect)
            if not check.allowed:
                self.audit_logger.record(
                    "run_guarded_sql",
                    "DENY",
                    {
                        "sql": sql,
                        "risk_level": check.risk_level,
                        "reasons": check.reasons,
                        "tables": check.referenced_tables,
                    },
                )
                return self._error_json(
                    {
                        "status": "BLOCKED_BY_POLICY",
                        "risk_level": check.risk_level,
                        "reasons": check.reasons,
                        "referenced_tables": check.referenced_tables,
                    }
                )

            try:
                cols, raw_rows = self.backend.execute_readonly_sql(check.rewritten_sql)
            except Exception as exc:
                self.audit_logger.record(
                    "run_guarded_sql",
                    "ERROR",
                    {"sql": check.rewritten_sql, "error": str(exc)},
                )
                return self._error_text(f"Warehouse query execution error: {exc}")

            masked_rows, masked_cols = guard.mask_rows(cols, raw_rows, check.referenced_tables)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            self.audit_logger.record(
                "run_guarded_sql",
                "ALLOW",
                {
                    "rewritten_sql": check.rewritten_sql,
                    "tables": check.referenced_tables,
                    "row_count": len(masked_rows),
                    "masked_columns": masked_cols,
                    "elapsed_ms": elapsed_ms,
                },
            )
            return self._ok_json(
                {
                    "status": "OK",
                    "rewritten_sql": check.rewritten_sql,
                    "enforced_limit": check.enforced_limit,
                    "warnings": check.warnings,
                    "masked_columns": masked_cols,
                    "row_count": len(masked_rows),
                    "elapsed_ms": elapsed_ms,
                    "rows": masked_rows,
                }
            )

        if name == "run_finops_audit":
            fmt = str(arguments.get("format", "json")).lower()
            report = self.analyzer.analyze(snapshot)
            self.audit_logger.record(
                "run_finops_audit",
                "ALLOW",
                {
                    "format": fmt,
                    "finding_count": len(report.findings),
                    "est_annual_savings_usd": report.estimated_annual_savings_usd,
                },
            )
            if fmt == "markdown":
                return {"content": [{"type": "text", "text": render_markdown_report(report)}], "isError": False}
            return self._ok_json(report.to_dict())

        return self._error_text(f"Unknown tool: {name}")

    def read_resource(self, uri: str) -> Dict[str, Any]:
        if uri == "fabric://policy/active":
            text = json.dumps(
                {
                    "policy_version": self.policy.policy_version,
                    "sql_guard": self.policy.sql_guard,
                    "pii_protection": self.policy.pii_protection,
                    "finops": self.policy.finops,
                },
                indent=2,
            )
            return {"contents": [{"uri": uri, "mimeType": "application/json", "text": text}]}

        if uri == "fabric://finops/latest-report":
            report = self.analyzer.analyze(self.backend.get_snapshot())
            return {
                "contents": [
                    {"uri": uri, "mimeType": "text/markdown", "text": render_markdown_report(report)}
                ]
            }

        raise KeyError(f"Unknown resource URI: {uri}")

    def handle_request(self, message: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Process one JSON-RPC 2.0 request/notification dict and return a response dict (or None for notifications)."""
        req_id = message.get("id")
        method = message.get("method", "")
        params = message.get("params") or {}

        # Notifications have no id and expect no response
        if req_id is None and method.startswith("notifications/"):
            return None

        try:
            if method == "initialize":
                result = {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                    },
                    "serverInfo": {
                        "name": "fabric-guard-mcp",
                        "version": __version__,
                    },
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": self._tool_definitions()}
            elif method == "tools/call":
                tool_name = str(params.get("name", ""))
                tool_args = params.get("arguments") or {}
                result = self.call_tool(tool_name, tool_args)
            elif method == "resources/list":
                result = {"resources": self._resource_definitions()}
            elif method == "resources/read":
                uri = str(params.get("uri", ""))
                result = self.read_resource(uri)
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                }

            return {"jsonrpc": "2.0", "id": req_id, "result": result}
        except KeyError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": str(exc)},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32603, "message": f"Internal server error: {exc}"},
            }

    def serve_stdio(
        self,
        in_stream: Optional[IO[str]] = None,
        out_stream: Optional[IO[str]] = None,
    ) -> None:
        """Run newline-delimited JSON-RPC 2.0 MCP transport loop over stdio."""
        inp = in_stream or sys.stdin
        out = out_stream or sys.stdout

        for raw_line in inp:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                err = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
                out.write(json.dumps(err) + "\n")
                out.flush()
                continue

            resp = self.handle_request(msg)
            if resp is not None:
                out.write(json.dumps(resp, ensure_ascii=False) + "\n")
                out.flush()

    @staticmethod
    def _ok_json(payload: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}],
            "isError": False,
        }

    @staticmethod
    def _error_json(payload: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}],
            "isError": True,
        }

    @staticmethod
    def _error_text(msg: str) -> Dict[str, Any]:
        return {"content": [{"type": "text", "text": msg}], "isError": True}
