# Microsoft Fabric FinOps & AI-Readiness Audit — Northstar Retail & Analytics (Demo Fabric Tenant)

- **Captured (UTC):** `2026-12-27T01:59:46.015020+00:00`
- **Backend Source:** `demo`
- **Assets Scanned:** `4` Delta tables, `1` SQL views
- **Active Storage:** `96.58 GB` | **Unvacuumed Reclaimable:** `304.71 GB`

## Executive Summary

| Metric | Value |
|---|---:|
| **Estimated Monthly Savings** | **$4,107.91 / mo** |
| **Estimated Annual Savings** | **$49,294.92 / yr** |
| **Total Findings** | `10` (`1` Critical, `6` High, `3` Medium, `0` Low) |

### Annual Savings Breakdown by Category

| Category | Est. Annual Savings (USD) |
|---|---:|
| `capacity` | $46,507.44 |
| `small_files` | $1,382.40 |
| `unvacuumed` | $549.72 |
| `stale_table` | $440.64 |
| `runaway_view` | $414.72 |
| `governance` | $0.00 |

## Prioritized Findings & Safe Remediations

### [CRITICAL] FG-008 — Runaway / Cartesian View Trap: gold.vw_customer_order_rollup_legacy
- **Asset:** `ws_enterprise_analytics/lh_commercial_gold/gold.vw_customer_order_rollup_legacy`
- **Category:** `runaway_view`
- **Estimated Impact:** `$34.56/mo` (`$414.72/yr`)
- **Diagnosis:** 420,000,000 logical rows across 14.0 MB (30,000,000 rows/MB); Comma-separated tables in FROM clause detected (implicit Cartesian join risk; use explicit JOIN ... ON). A single Semantic Model refresh, export job, or AI agent query against this object can OOM workers and spike Fabric CU throttling.
- **Recommended Remediation (Review Before Executing):**
```sql
-- 1. Block direct agent queries in fabric-guard policy immediately.
-- 2. Inspect and add missing join keys / deduplicate source tables before re-enabling:
SELECT OBJECT_DEFINITION(OBJECT_ID('gold.vw_customer_order_rollup_legacy'));
```

### [HIGH] FG-001 — Over-provisioned Fabric Capacity: cap-prod-eu-01 (F32 -> F16)
- **Asset:** `capacity/cap-prod-eu-01 (F32)`
- **Category:** `capacity`
- **Estimated Impact:** `$2,102.40/mo` (`$25,228.80/yr`)
- **Diagnosis:** Capacity 'cap-prod-eu-01' in North Europe runs at 18.4% avg and 29.2% P95 CU utilization (below 35% threshold). Stepping down from F32 to F16 preserves headroom while cutting compute spend.
- **Recommended Remediation (Review Before Executing):**
```bash
# Review burst/smoothing metrics in Fabric Capacity Metrics App first, then resize:
az fabric capacity update --capacity-name cap-prod-eu-01 --sku name=F16
```

### [HIGH] FG-002 — Automate Off-Hours Pause/Resume on cap-prod-eu-01
- **Asset:** `capacity/cap-prod-eu-01 (F16)`
- **Category:** `capacity`
- **Estimated Impact:** `$919.30/mo` (`$11,031.60/yr`)
- **Diagnosis:** Pay-as-you-go capacity 'cap-prod-eu-01' sits near-idle ~11.5 hrs/day. Suspending for 10.5 hrs/day overnight/weekends (computed on F16 rate to avoid double-counting) eliminates idle CU billing.
- **Recommended Remediation (Review Before Executing):**
```bash
# Schedule via Azure Automation / Logic App (off-hours suspend & morning resume):
az fabric capacity suspend --capacity-name cap-prod-eu-01
az fabric capacity resume  --capacity-name cap-prod-eu-01
```

### [HIGH] FG-003 — Over-provisioned Fabric Capacity: cap-bi-dev-01 (F8 -> F4)
- **Asset:** `capacity/cap-bi-dev-01 (F8)`
- **Category:** `capacity`
- **Estimated Impact:** `$525.60/mo` (`$6,307.20/yr`)
- **Diagnosis:** Capacity 'cap-bi-dev-01' in West Europe runs at 11.2% avg and 24.0% P95 CU utilization (below 35% threshold). Stepping down from F8 to F4 preserves headroom while cutting compute spend.
- **Recommended Remediation (Review Before Executing):**
```bash
# Review burst/smoothing metrics in Fabric Capacity Metrics App first, then resize:
az fabric capacity update --capacity-name cap-bi-dev-01 --sku name=F4
```

### [HIGH] FG-006 — Delta Small-File Bloat: gold.fact_orders (2,480 files, avg 0.87 MB)
- **Asset:** `ws_enterprise_analytics/lh_commercial_gold/gold.fact_orders`
- **Category:** `small_files`
- **Estimated Impact:** `$115.20/mo` (`$1,382.40/yr`)
- **Diagnosis:** 2,390/2,480 active Parquet files (96.4%) are below 32 MB. Excess file listing and Parquet footer reads inflate Spark/SQL CU consumption and Direct Lake framing.
- **Recommended Remediation (Review Before Executing):**
```sql
-- Run in Fabric Spark Notebook (adds V-Order + bin-packing):
OPTIMIZE gold.fact_orders VORDER;
```

### [HIGH] FG-009 — Unvacuumed Delta History: silver.stg_clickstream_raw (215.0 GB reclaimable)
- **Asset:** `ws_enterprise_analytics/lh_staging_silver/silver.stg_clickstream_raw`
- **Category:** `unvacuumed`
- **Estimated Impact:** `$18.77/mo` (`$225.24/yr`)
- **Diagnosis:** 4,800 obsolete Parquet files (215.0 GB) remain past the 7-day retention window, inflating OneLake storage and directory listing overhead.
- **Recommended Remediation (Review Before Executing):**
```sql
-- Dry-run first to inspect removable files, then execute:
VACUUM silver.stg_clickstream_raw RETAIN 168 HOURS DRY RUN;
VACUUM silver.stg_clickstream_raw RETAIN 168 HOURS;
```

### [HIGH] FG-005 — PII Columns in Analytics Layer: gold.dim_customers (4 cols)
- **Asset:** `ws_enterprise_analytics/lh_commercial_gold/gold.dim_customers`
- **Category:** `governance`
- **Estimated Impact:** `$0.00/mo` (`$0.00/yr`)
- **Diagnosis:** Serving-layer object 'gold.dim_customers' exposes PII-classified columns (full_name, email, phone, national_id). Route AI agents strictly through fabric-guard-mcp masking or Fabric Dynamic Data Masking (DDM).
- **Recommended Remediation (Review Before Executing):**
```sql
-- Example Fabric Warehouse Dynamic Data Masking (DDM) + MCP masking policy:
ALTER TABLE gold.dim_customers ALTER COLUMN full_name ADD MASKED WITH (FUNCTION = 'default()');
ALTER TABLE gold.dim_customers ALTER COLUMN email ADD MASKED WITH (FUNCTION = 'default()');
ALTER TABLE gold.dim_customers ALTER COLUMN phone ADD MASKED WITH (FUNCTION = 'default()');
ALTER TABLE gold.dim_customers ALTER COLUMN national_id ADD MASKED WITH (FUNCTION = 'default()');
```

### [MEDIUM] FG-004 — Automate Off-Hours Pause/Resume on cap-bi-dev-01
- **Asset:** `capacity/cap-bi-dev-01 (F4)`
- **Category:** `capacity`
- **Estimated Impact:** `$328.32/mo` (`$3,939.84/yr`)
- **Diagnosis:** Pay-as-you-go capacity 'cap-bi-dev-01' sits near-idle ~16.0 hrs/day. Suspending for 15.0 hrs/day overnight/weekends (computed on F4 rate to avoid double-counting) eliminates idle CU billing.
- **Recommended Remediation (Review Before Executing):**
```bash
# Schedule via Azure Automation / Logic App (off-hours suspend & morning resume):
az fabric capacity suspend --capacity-name cap-bi-dev-01
az fabric capacity resume  --capacity-name cap-bi-dev-01
```

### [MEDIUM] FG-010 — Stale / Unqueried Table: silver.stg_clickstream_raw (142d idle, 94.0 GB)
- **Asset:** `ws_enterprise_analytics/lh_staging_silver/silver.stg_clickstream_raw`
- **Category:** `stale_table`
- **Estimated Impact:** `$36.72/mo` (`$440.64/yr`)
- **Diagnosis:** Table has not been queried in 142 days yet was refreshed 2 days ago (wasted pipeline CU).
- **Recommended Remediation (Review Before Executing):**
```sql
-- Archive to Cold/Archive cloud storage (Parquet + manifest), verify row counts, then pause ingestion pipeline for silver.stg_clickstream_raw.
```

### [MEDIUM] FG-007 — Unvacuumed Delta History: gold.fact_orders (88.5 GB reclaimable)
- **Asset:** `ws_enterprise_analytics/lh_commercial_gold/gold.fact_orders`
- **Category:** `unvacuumed`
- **Estimated Impact:** `$27.04/mo` (`$324.48/yr`)
- **Diagnosis:** 19,400 obsolete Parquet files (88.5 GB) remain past the 7-day retention window, inflating OneLake storage and directory listing overhead.
- **Recommended Remediation (Review Before Executing):**
```sql
-- Dry-run first to inspect removable files, then execute:
VACUUM gold.fact_orders RETAIN 168 HOURS DRY RUN;
VACUUM gold.fact_orders RETAIN 168 HOURS;
```

---
*Generated by `fabric-guard-mcp` (strictly read-only diagnostic pass; no cloud resources were modified).*
