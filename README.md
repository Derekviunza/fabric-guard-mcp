# fabric-guard-mcp

**Microsoft Fabric & Lakehouse FinOps Diagnostic Engine + Governance-Safe MCP Server for AI Agents.**

Companies adopting **Microsoft Fabric** and AI coding/analytics agents (Claude Code, Codex, Copilot, Cursor) run into two immediate, expensive problems:

1. **Silent Cloud & Capacity Waste:** Over-provisioned F-SKUs running 24/7, small-file Delta Lake compaction bloat, unvacuumed Parquet tombstones, stale staging tables, and runaway Cartesian SQL views burning Capacity Units (CUs).
2. **Unsafe AI Access to Live Warehouses:** Pointing an AI agent directly at a Fabric SQL Analytics Endpoint or Lakehouse risks accidental writes, unbounded full-table scans, `CROSS JOIN` CU meltdowns, and raw PII exposure.

`fabric-guard-mcp` solves both in one lightweight, auditable toolkit:
- **Read-Only FinOps Audit Engine:** Scans Fabric capacities, lakehouses, Delta `_delta_log` metadata, and SQL views to quantify monthly/annual USD savings and generate safe, reviewable `OPTIMIZE` / `VACUUM` / SKU-rightsizing plans.
- **Governance-Safe MCP Server (JSON-RPC 2.0 over stdio):** Exposes a curated semantic catalog and policy-enforced SQL execution layer to AI agents with read-only enforcement, automatic `LIMIT` caps, Cartesian-join detection, PII column masking, and JSONL audit trails.

---

## Architecture

```text
AI Agent (Claude Code / Codex / Cursor / MCP Client)
        │  JSON-RPC 2.0 (stdio MCP)
        ▼
┌──────────────────────────────────────────────────────────┐
│                  fabric-guard-mcp Server                 │
│  • list_catalog      • describe_table   • explain_risk   │
│  • run_guarded_sql   • run_finops_audit                  │
├───────────────────────────┬──────────────────────────────┤
│     SQL & PII Guard       │     FinOps Audit Engine      │
│  - Read-only enforcement  │  - F-SKU right-sizing & pause│
│  - Cartesian join blocker │  - Small-file Delta bloat    │
│  - Row-limit & scan guard │  - Unvacuumed tombstone GB   │
│  - Automatic PII masking  │  - Runaway SQL view detector │
│  - JSONL audit logging    │  - Stale table waste         │
└─────────────┬─────────────┴──────────────┬───────────────┘
              ▼                            ▼
   Demo SQLite Lakehouse      Live Microsoft Fabric Connectors
  (Zero-setup local demo)    (Fabric REST API + SQL Endpoint +
                              Delta _delta_log Inspector)
```

---

## 60-Second Local Demo (Zero External Dependencies)

Works out of the box on Python 3.9+ using the built-in realistic synthetic Fabric tenant (`demo` backend):

```bash
# 1. Run a full FinOps diagnostic audit & generate an executive Markdown report
PYTHONPATH=src python -m fabric_guard audit --backend demo --out reports/demo_finops_audit.md

# 2. Pre-flight check a risky SQL query (Cartesian join / PII / missing LIMIT)
PYTHONPATH=src python -m fabric_guard check-sql --backend demo --sql "SELECT * FROM gold.dim_customers, gold.fact_orders"

# 3. Execute a safe, PII-masked query against the demo warehouse
PYTHONPATH=src python -m fabric_guard query --backend demo --sql "SELECT customer_id, full_name, email, region, lifetime_value FROM gold.dim_customers LIMIT 5"

# 4. Launch the MCP JSON-RPC 2.0 stdio server for Claude / Codex / Cursor
PYTHONPATH=src python -m fabric_guard serve-mcp --backend demo --audit-log audit_logs/mcp_audit.jsonl

# 5. Inspect a real local Delta table _delta_log directory
PYTHONPATH=src python -m fabric_guard inspect-delta --path /path/to/delta_table

# 6. Run the full test suite
PYTHONPATH=src python -m unittest discover -s tests -v
```

---

## Connecting to a Live Microsoft Fabric Tenant (Read-Only)

Install the optional Fabric extras:

```bash
pip install -e ".[fabric]"
```

Configure read-only environment variables (Entra ID / `DefaultAzureCredential` or bearer token):

```bash
export FABRIC_ACCESS_TOKEN="<entra-bearer-token-or-leave-empty-for-DefaultAzureCredential>"
export FABRIC_SQL_ENDPOINT="<your-workspace-id>.datawarehouse.fabric.microsoft.com"
export FABRIC_SQL_DATABASE="<your-lakehouse-or-warehouse-name>"
```

Then run strictly read-only inventory & guarded queries:

```bash
PYTHONPATH=src python -m fabric_guard audit --backend fabric --out reports/live_audit.md
```

---

## MCP Tools Exposed

| Tool | Purpose |
|---|---|
| `list_catalog` | Lists accessible workspaces, lakehouses, tables, views, row counts, freshness, and PII classification tags. |
| `describe_table` | Returns schema, column types, business descriptions, PII tags, and Delta storage health metrics. |
| `explain_query_risk` | Dry-run static analysis of SQL before execution (read-only check, Cartesian join detection, full-scan cost warning, PII exposure). |
| `run_guarded_sql` | Executes policy-approved read-only SQL with automatic `LIMIT` capping, PII redaction/masking, and JSONL audit logging. |
| `run_finops_audit` | Runs the full FinOps ruleset and returns prioritized findings with estimated monthly/annual USD savings. |

See [`examples/mcp_client_config.json`](examples/mcp_client_config.json) for a drop-in MCP client configuration.

---

## License

MIT
