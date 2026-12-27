"""Microsoft Fabric & Lakehouse FinOps Diagnostic Engine."""

from __future__ import annotations

from typing import List, Tuple

from .models import CapacityMetrics, EnvironmentSnapshot, FinOpsFinding, FinOpsReport, TableAsset
from .policy import PolicyConfig
from .sql_guard import detect_cartesian_join

SKU_ORDER = ["F2", "F4", "F8", "F16", "F32", "F64", "F128", "F256"]
SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
HOURS_PER_MONTH = 730.0


def _lower_sku(sku: str) -> str:
    norm = sku.upper()
    if norm not in SKU_ORDER:
        return norm
    idx = SKU_ORDER.index(norm)
    return SKU_ORDER[idx - 1] if idx > 0 else norm


class FinOpsAnalyzer:
    """Evaluates Fabric capacities, Delta tables, and SQL views for cost & reliability waste."""

    def __init__(self, policy: PolicyConfig) -> None:
        self.policy = policy

    def analyze(self, snapshot: EnvironmentSnapshot) -> FinOpsReport:
        findings: List[FinOpsFinding] = []
        seq = 1

        # 1. Capacity right-sizing & idle pause scheduling
        for cap in snapshot.capacities:
            cap_findings, seq = self._analyze_capacity(cap, seq)
            findings.extend(cap_findings)

        # Average hourly CU rate for estimating compute overhead on table findings
        hourly_rates = self.policy.finops.get("fabric_payg_hourly_usd_by_sku", {})
        ref_hourly_cu_usd = 2.88
        if snapshot.capacities:
            ref_hourly_cu_usd = max(
                float(hourly_rates.get(c.sku.upper(), 2.88)) for c in snapshot.capacities
            )

        # 2. Table & View diagnostics
        for asset in snapshot.tables:
            tbl_findings, seq = self._analyze_asset(asset, ref_hourly_cu_usd, seq)
            findings.extend(tbl_findings)

        findings.sort(
            key=lambda f: (
                SEVERITY_RANK.get(f.severity, 99),
                -f.estimated_annual_savings_usd,
                f.finding_id,
            )
        )

        total_monthly = sum(f.estimated_monthly_savings_usd for f in findings)
        total_annual = sum(f.estimated_annual_savings_usd for f in findings)
        total_tables = sum(1 for t in snapshot.tables if t.asset_type != "view")
        total_views = sum(1 for t in snapshot.tables if t.asset_type == "view")
        total_active_gb = sum(t.active_gb for t in snapshot.tables)
        total_unvac_gb = sum(t.unvacuumed_gb for t in snapshot.tables)

        return FinOpsReport(
            tenant_label=snapshot.tenant_label,
            captured_at_utc=snapshot.captured_at_utc,
            source_backend=snapshot.source_backend,
            total_tables=total_tables,
            total_views=total_views,
            total_active_gb=total_active_gb,
            total_unvacuumed_gb=total_unvac_gb,
            estimated_monthly_savings_usd=round(total_monthly, 2),
            estimated_annual_savings_usd=round(total_annual, 2),
            findings=findings,
        )

    def _analyze_capacity(
        self, cap: CapacityMetrics, seq: int
    ) -> Tuple[List[FinOpsFinding], int]:
        cfg = self.policy.finops
        rates = cfg.get("fabric_payg_hourly_usd_by_sku", {})
        cur_sku = cap.sku.upper()
        cur_rate = float(rates.get(cur_sku, 0.0))
        if cur_rate <= 0:
            return [], seq

        findings: List[FinOpsFinding] = []
        effective_sku = cur_sku
        effective_rate = cur_rate
        p95_thresh = float(cfg.get("capacity_underutilization_p95_pct", 35.0))

        # Right-sizing check
        if cap.p95_cu_utilization_pct <= p95_thresh and cur_sku != "F2":
            target_sku = _lower_sku(cur_sku)
            target_rate = float(rates.get(target_sku, cur_rate / 2.0))
            monthly_hours = (cap.running_hours_per_day / 24.0) * HOURS_PER_MONTH
            discount = 0.59 if cap.is_reserved_pricing else 1.0
            monthly_save = round((cur_rate - target_rate) * monthly_hours * discount, 2)
            annual_save = round(monthly_save * 12.0, 2)

            findings.append(
                FinOpsFinding(
                    finding_id=f"FG-{seq:03d}",
                    category="capacity",
                    severity="HIGH" if monthly_save >= 500 else "MEDIUM",
                    asset=f"capacity/{cap.capacity_name} ({cur_sku})",
                    title=f"Over-provisioned Fabric Capacity: {cap.capacity_name} ({cur_sku} -> {target_sku})",
                    summary=(
                        f"Capacity '{cap.capacity_name}' in {cap.region} runs at {cap.avg_cu_utilization_pct:.1f}% avg "
                        f"and {cap.p95_cu_utilization_pct:.1f}% P95 CU utilization (below {p95_thresh:.0f}% threshold). "
                        f"Stepping down from {cur_sku} to {target_sku} preserves headroom while cutting compute spend."
                    ),
                    estimated_monthly_savings_usd=monthly_save,
                    estimated_annual_savings_usd=annual_save,
                    remediation_snippet=(
                        f"# Review burst/smoothing metrics in Fabric Capacity Metrics App first, then resize:\n"
                        f"az fabric capacity update --capacity-name {cap.capacity_name} --sku name={target_sku}"
                    ),
                    metrics={
                        "current_sku": cur_sku,
                        "recommended_sku": target_sku,
                        "avg_cu_pct": cap.avg_cu_utilization_pct,
                        "p95_cu_pct": cap.p95_cu_utilization_pct,
                        "region": cap.region,
                    },
                )
            )
            seq += 1
            effective_sku = target_sku
            effective_rate = target_rate

        # Idle pause/resume check (PAYG only; calculated on post-rightsized SKU to avoid double-counting)
        idle_thresh = float(cfg.get("capacity_idle_hours_per_day_threshold", 8.0))
        if not cap.is_reserved_pricing and cap.idle_hours_per_day >= idle_thresh:
            pausable_hours_per_day = max(0.0, min(cap.idle_hours_per_day, cap.running_hours_per_day) - 1.0)
            monthly_save = round(pausable_hours_per_day * 30.4 * effective_rate, 2)
            annual_save = round(monthly_save * 12.0, 2)

            findings.append(
                FinOpsFinding(
                    finding_id=f"FG-{seq:03d}",
                    category="capacity",
                    severity="HIGH" if monthly_save >= 400 else "MEDIUM",
                    asset=f"capacity/{cap.capacity_name} ({effective_sku})",
                    title=f"Automate Off-Hours Pause/Resume on {cap.capacity_name}",
                    summary=(
                        f"Pay-as-you-go capacity '{cap.capacity_name}' sits near-idle ~{cap.idle_hours_per_day:.1f} hrs/day. "
                        f"Suspending for {pausable_hours_per_day:.1f} hrs/day overnight/weekends (computed on {effective_sku} rate to avoid double-counting) "
                        f"eliminates idle CU billing."
                    ),
                    estimated_monthly_savings_usd=monthly_save,
                    estimated_annual_savings_usd=annual_save,
                    remediation_snippet=(
                        f"# Schedule via Azure Automation / Logic App (off-hours suspend & morning resume):\n"
                        f"az fabric capacity suspend --capacity-name {cap.capacity_name}\n"
                        f"az fabric capacity resume  --capacity-name {cap.capacity_name}"
                    ),
                    metrics={
                        "sku_basis": effective_sku,
                        "idle_hours_per_day": cap.idle_hours_per_day,
                        "pausable_hours_per_day": pausable_hours_per_day,
                    },
                )
            )
            seq += 1

        return findings, seq

    def _analyze_asset(
        self, asset: TableAsset, ref_hourly_cu_usd: float, seq: int
    ) -> Tuple[List[FinOpsFinding], int]:
        cfg = self.policy.finops
        findings: List[FinOpsFinding] = []
        asset_label = f"{asset.workspace}/{asset.lakehouse}/{asset.fq_name}"
        storage_rate = float(cfg.get("onelake_storage_usd_per_gb_month", 0.023))

        # A. Runaway / Cartesian View or Row-Explosion Trap
        row_thresh = int(cfg.get("runaway_view_row_threshold", 50_000_000))
        comp_ratio_thresh = float(cfg.get("cartesian_compression_ratio_rows_per_mb", 2_000_000))
        active_mb = max(asset.active_bytes / (1024.0 ** 2), 0.1)
        rows_per_mb = asset.row_count / active_mb if asset.row_count > 0 else 0.0
        sql_cart_issue = detect_cartesian_join(asset.sql_definition) if asset.sql_definition else None

        if (
            asset.row_count >= row_thresh
            and (asset.asset_type == "view" or rows_per_mb >= comp_ratio_thresh or sql_cart_issue)
        ) or sql_cart_issue:
            # Conservative CU throttling avoidance estimate: ~12-30 wasted CU-hours/mo from refreshes & BI/agent scans
            wasted_cu_hours_mo = 35.0 if asset.row_count >= 500_000_000 else 15.0
            monthly_save = round(wasted_cu_hours_mo * ref_hourly_cu_usd * 0.4, 2)
            annual_save = round(monthly_save * 12.0, 2)
            detail_parts = []
            if asset.row_count >= row_thresh:
                detail_parts.append(f"{asset.row_count:,} logical rows across {active_mb:.1f} MB ({rows_per_mb:,.0f} rows/MB)")
            if sql_cart_issue:
                detail_parts.append(sql_cart_issue.rstrip("."))

            findings.append(
                FinOpsFinding(
                    finding_id=f"FG-{seq:03d}",
                    category="runaway_view",
                    severity="CRITICAL",
                    asset=asset_label,
                    title=f"Runaway / Cartesian View Trap: {asset.fq_name}",
                    summary=(
                        f"{'; '.join(detail_parts)}. A single Semantic Model refresh, export job, or AI agent query "
                        f"against this object can OOM workers and spike Fabric CU throttling."
                    ),
                    estimated_monthly_savings_usd=monthly_save,
                    estimated_annual_savings_usd=annual_save,
                    remediation_snippet=(
                        f"-- 1. Block direct agent queries in fabric-guard policy immediately.\n"
                        f"-- 2. Inspect and add missing join keys / deduplicate source tables before re-enabling:\n"
                        f"SELECT OBJECT_DEFINITION(OBJECT_ID('{asset.fq_name}'));"
                    ),
                    metrics={
                        "row_count": asset.row_count,
                        "active_mb": round(active_mb, 2),
                        "rows_per_mb": round(rows_per_mb, 1),
                        "sql_cartesian_signal": sql_cart_issue,
                    },
                )
            )
            seq += 1

        # B. Delta Lake Small-File Compaction Bloat
        sf_mb = float(cfg.get("small_file_mb_threshold", 32.0))
        sf_min = int(cfg.get("small_file_min_count", 25))
        sf_ratio_thresh = float(cfg.get("small_file_ratio_threshold", 0.65))
        if (
            asset.asset_type == "delta_table"
            and asset.active_files >= sf_min
            and (asset.small_file_ratio >= sf_ratio_thresh or asset.avg_file_mb < sf_mb)
        ):
            # Conservative compute-overhead estimate proportional to excess file opens
            excess_files = max(0, asset.active_files - max(1, int(asset.active_gb * 8)))
            est_cu_hours_saved_mo = min(40.0, (excess_files / 250.0) * 4.5)
            monthly_save = round(est_cu_hours_saved_mo * ref_hourly_cu_usd * 0.5, 2)
            annual_save = round(monthly_save * 12.0, 2)

            findings.append(
                FinOpsFinding(
                    finding_id=f"FG-{seq:03d}",
                    category="small_files",
                    severity="HIGH" if asset.active_files >= 500 else "MEDIUM",
                    asset=asset_label,
                    title=f"Delta Small-File Bloat: {asset.fq_name} ({asset.active_files:,} files, avg {asset.avg_file_mb:.2f} MB)",
                    summary=(
                        f"{asset.small_files:,}/{asset.active_files:,} active Parquet files ({asset.small_file_ratio * 100:.1f}%) "
                        f"are below {sf_mb:.0f} MB. Excess file listing and Parquet footer reads inflate Spark/SQL CU consumption and Direct Lake framing."
                    ),
                    estimated_monthly_savings_usd=monthly_save,
                    estimated_annual_savings_usd=annual_save,
                    remediation_snippet=(
                        f"-- Run in Fabric Spark Notebook (adds V-Order + bin-packing):\n"
                        f"OPTIMIZE {asset.fq_name} VORDER;"
                    ),
                    metrics={
                        "active_files": asset.active_files,
                        "small_files": asset.small_files,
                        "small_file_ratio": round(asset.small_file_ratio, 3),
                        "avg_file_mb": round(asset.avg_file_mb, 2),
                    },
                )
            )
            seq += 1

        # C. Unvacuumed Delta Tombstones
        unvac_thresh = float(cfg.get("unvacuumed_gb_threshold", 10.0))
        ret_days = int(cfg.get("unvacuumed_retention_days", 7))
        if asset.asset_type == "delta_table" and asset.unvacuumed_gb >= unvac_thresh:
            storage_save_mo = asset.unvacuumed_gb * storage_rate
            # Plus modest OneLake metadata/scan hygiene savings
            monthly_save = round(storage_save_mo + min(25.0, (asset.unvacuumed_files / 2000.0) * ref_hourly_cu_usd), 2)
            annual_save = round(monthly_save * 12.0, 2)

            findings.append(
                FinOpsFinding(
                    finding_id=f"FG-{seq:03d}",
                    category="unvacuumed",
                    severity="MEDIUM" if asset.unvacuumed_gb < 150 else "HIGH",
                    asset=asset_label,
                    title=f"Unvacuumed Delta History: {asset.fq_name} ({asset.unvacuumed_gb:.1f} GB reclaimable)",
                    summary=(
                        f"{asset.unvacuumed_files:,} obsolete Parquet files ({asset.unvacuumed_gb:.1f} GB) remain past the "
                        f"{ret_days}-day retention window, inflating OneLake storage and directory listing overhead."
                    ),
                    estimated_monthly_savings_usd=monthly_save,
                    estimated_annual_savings_usd=annual_save,
                    remediation_snippet=(
                        f"-- Dry-run first to inspect removable files, then execute:\n"
                        f"VACUUM {asset.fq_name} RETAIN {ret_days * 24} HOURS DRY RUN;\n"
                        f"VACUUM {asset.fq_name} RETAIN {ret_days * 24} HOURS;"
                    ),
                    metrics={
                        "unvacuumed_gb": round(asset.unvacuumed_gb, 2),
                        "unvacuumed_files": asset.unvacuumed_files,
                        "retention_hours": ret_days * 24,
                    },
                )
            )
            seq += 1

        # D. Stale / Orphaned Tables
        stale_days = int(cfg.get("stale_table_days", 90))
        stale_min_gb = float(cfg.get("stale_table_min_gb", 5.0))
        if (
            asset.asset_type == "delta_table"
            and asset.last_queried_days_ago >= stale_days
            and asset.active_gb >= stale_min_gb
        ):
            # Storage + avoiding unnecessary refresh pipelines if still written recently
            storage_save_mo = asset.active_gb * storage_rate
            refresh_waste_mo = (ref_hourly_cu_usd * 6.0) if asset.last_modified_days_ago <= 14 else 0.0
            monthly_save = round(storage_save_mo + refresh_waste_mo, 2)
            annual_save = round(monthly_save * 12.0, 2)

            findings.append(
                FinOpsFinding(
                    finding_id=f"FG-{seq:03d}",
                    category="stale_table",
                    severity="MEDIUM" if refresh_waste_mo > 0 else "LOW",
                    asset=asset_label,
                    title=f"Stale / Unqueried Table: {asset.fq_name} ({asset.last_queried_days_ago}d idle, {asset.active_gb:.1f} GB)",
                    summary=(
                        f"Table has not been queried in {asset.last_queried_days_ago} days"
                        + (
                            f" yet was refreshed {asset.last_modified_days_ago} days ago (wasted pipeline CU)."
                            if refresh_waste_mo > 0
                            else f" while occupying {asset.active_gb:.1f} GB in OneLake."
                        )
                    ),
                    estimated_monthly_savings_usd=monthly_save,
                    estimated_annual_savings_usd=annual_save,
                    remediation_snippet=(
                        f"-- Archive to Cold/Archive cloud storage (Parquet + manifest), verify row counts, then pause ingestion pipeline for {asset.fq_name}."
                    ),
                    metrics={
                        "last_queried_days_ago": asset.last_queried_days_ago,
                        "last_modified_days_ago": asset.last_modified_days_ago,
                        "active_gb": round(asset.active_gb, 2),
                    },
                )
            )
            seq += 1

        # E. AI Governance / PII Exposure Readiness Check
        pii_cols = [c.name for c in asset.columns if c.is_pii or self.policy.is_pii_column(c.name)]
        if pii_cols and asset.schema.lower() in {"gold", "analytics", "dbo"}:
            findings.append(
                FinOpsFinding(
                    finding_id=f"FG-{seq:03d}",
                    category="governance",
                    severity="HIGH",
                    asset=asset_label,
                    title=f"PII Columns in Analytics Layer: {asset.fq_name} ({len(pii_cols)} cols)",
                    summary=(
                        f"Serving-layer object '{asset.fq_name}' exposes PII-classified columns ({', '.join(pii_cols)}). "
                        f"Route AI agents strictly through fabric-guard-mcp masking or Fabric Dynamic Data Masking (DDM)."
                    ),
                    estimated_monthly_savings_usd=0.0,
                    estimated_annual_savings_usd=0.0,
                    remediation_snippet=(
                        f"-- Example Fabric Warehouse Dynamic Data Masking (DDM) + MCP masking policy:\n"
                        + "\n".join(
                            f"ALTER TABLE {asset.fq_name} ALTER COLUMN {c} ADD MASKED WITH (FUNCTION = 'default()');"
                            for c in pii_cols
                        )
                    ),
                    metrics={"pii_columns": pii_cols},
                )
            )
            seq += 1

        return findings, seq
