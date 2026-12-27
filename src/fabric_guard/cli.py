"""Command-line interface for fabric-guard-mcp."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from .audit_log import AuditLogger
from .connectors import DemoFabricBackend, LiveFabricBackend, WarehouseBackend, inspect_delta_table
from .finops import FinOpsAnalyzer
from .mcp_server import FabricGuardMcpServer
from .models import EnvironmentSnapshot
from .policy import PolicyConfig
from .report import render_json_report, render_markdown_report
from .sql_guard import SqlGuard


def _build_backend(backend_name: str, workspace: Optional[str] = None) -> WarehouseBackend:
    if backend_name == "demo":
        return DemoFabricBackend()
    if backend_name == "fabric":
        return LiveFabricBackend(workspace_filter=workspace)
    raise ValueError(f"Unsupported backend: {backend_name}")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="fabric-guard",
        description="Microsoft Fabric FinOps Diagnostic Engine + Governance-Safe MCP Server",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # 1. audit
    p_audit = sub.add_parser("audit", help="Run a read-only FinOps & AI-readiness diagnostic audit.")
    p_audit.add_argument("--backend", choices=["demo", "fabric"], default="demo")
    p_audit.add_argument("--workspace", default=None, help="Optional workspace display name filter (fabric backend).")
    p_audit.add_argument("--policy", default=None, help="Path to policy JSON file.")
    p_audit.add_argument("--format", choices=["md", "json"], default="md")
    p_audit.add_argument("--out", default=None, help="Optional output file path.")

    # 2. check-sql
    p_chk = sub.add_parser("check-sql", help="Dry-run SQL safety, Cartesian-join, scan-cost, and PII check.")
    p_chk.add_argument("--backend", choices=["demo", "fabric"], default="demo")
    p_chk.add_argument("--policy", default=None)
    p_chk.add_argument("--sql", required=True)

    # 3. query
    p_qry = sub.add_parser("query", help="Execute a policy-guarded, PII-masked read-only SQL query.")
    p_qry.add_argument("--backend", choices=["demo", "fabric"], default="demo")
    p_qry.add_argument("--policy", default=None)
    p_qry.add_argument("--sql", required=True)
    p_qry.add_argument("--audit-log", default=None)

    # 4. inspect-delta
    p_dlt = sub.add_parser("inspect-delta", help="Inspect a local Delta table `_delta_log` directory for FinOps bloat.")
    p_dlt.add_argument("--path", required=True, help="Path to Delta table folder or `_delta_log` directory.")
    p_dlt.add_argument("--table-name", default=None)
    p_dlt.add_argument("--policy", default=None)
    p_dlt.add_argument("--format", choices=["md", "json"], default="md")

    # 5. serve-mcp
    p_mcp = sub.add_parser("serve-mcp", help="Run the MCP JSON-RPC 2.0 stdio server for AI agents.")
    p_mcp.add_argument("--backend", choices=["demo", "fabric"], default="demo")
    p_mcp.add_argument("--workspace", default=None)
    p_mcp.add_argument("--policy", default=None)
    p_mcp.add_argument("--audit-log", default=None)

    args = parser.parse_args(argv)
    policy = PolicyConfig.load(getattr(args, "policy", None))

    if args.command == "audit":
        backend = _build_backend(args.backend, workspace=args.workspace)
        report = FinOpsAnalyzer(policy).analyze(backend.get_snapshot())
        rendered = render_markdown_report(report) if args.format == "md" else render_json_report(report)
        if args.out:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="utf-8")
            print(
                f"Wrote {args.format.upper()} FinOps audit ({len(report.findings)} findings, "
                f"est. ${report.estimated_annual_savings_usd:,.2f}/yr savings) to {out_path}"
            )
        else:
            print(rendered)
        return 0

    if args.command == "check-sql":
        backend = _build_backend(args.backend)
        guard = SqlGuard(policy, backend.get_snapshot().tables)
        res = guard.validate(args.sql, dialect=backend.dialect)
        print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
        return 0 if res.allowed else 2

    if args.command == "query":
        backend = _build_backend(args.backend)
        server = FabricGuardMcpServer(backend, policy, AuditLogger(args.audit_log))
        resp = server.call_tool("run_guarded_sql", {"sql": args.sql})
        print(resp["content"][0]["text"])
        return 0 if not resp.get("isError") else 2

    if args.command == "inspect-delta":
        asset = inspect_delta_table(args.path, policy=policy, table_name=args.table_name)
        snap = EnvironmentSnapshot(
            tenant_label=f"Delta Table Inspection ({asset.fq_name})",
            captured_at_utc=datetime.now(timezone.utc).isoformat(),
            source_backend="delta_log_inspector",
            tables=[asset],
        )
        report = FinOpsAnalyzer(policy).analyze(snap)
        print(render_markdown_report(report) if args.format == "md" else render_json_report(report))
        return 0

    if args.command == "serve-mcp":
        backend = _build_backend(args.backend, workspace=args.workspace)
        server = FabricGuardMcpServer(backend, policy, AuditLogger(args.audit_log))
        server.serve_stdio()
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
