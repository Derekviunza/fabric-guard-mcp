"""Core domain models for Fabric FinOps diagnostics and governed MCP metadata."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class ColumnMeta:
    name: str
    data_type: str
    description: str = ""
    is_pii: bool = False
    pii_category: Optional[str] = None


@dataclass
class TableAsset:
    workspace: str
    lakehouse: str
    schema: str
    name: str
    asset_type: str = "delta_table"  # "delta_table" | "view"
    row_count: int = 0
    active_bytes: int = 0
    active_files: int = 0
    small_files: int = 0
    unvacuumed_bytes: int = 0
    unvacuumed_files: int = 0
    last_modified_days_ago: int = 0
    last_queried_days_ago: int = 0
    description: str = ""
    owner: str = ""
    sql_definition: str = ""
    columns: List[ColumnMeta] = field(default_factory=list)

    @property
    def fq_name(self) -> str:
        return f"{self.schema}.{self.name}"

    @property
    def active_gb(self) -> float:
        return self.active_bytes / (1024.0 ** 3)

    @property
    def unvacuumed_gb(self) -> float:
        return self.unvacuumed_bytes / (1024.0 ** 3)

    @property
    def avg_file_mb(self) -> float:
        if self.active_files <= 0:
            return 0.0
        return (self.active_bytes / self.active_files) / (1024.0 ** 2)

    @property
    def small_file_ratio(self) -> float:
        if self.active_files <= 0:
            return 0.0
        return self.small_files / float(self.active_files)


@dataclass
class CapacityMetrics:
    capacity_name: str
    sku: str  # e.g. "F8", "F16", "F32", "F64"
    region: str
    avg_cu_utilization_pct: float
    p95_cu_utilization_pct: float
    idle_hours_per_day: float
    running_hours_per_day: float = 24.0
    is_reserved_pricing: bool = False


@dataclass
class EnvironmentSnapshot:
    tenant_label: str
    captured_at_utc: str
    source_backend: str
    capacities: List[CapacityMetrics] = field(default_factory=list)
    tables: List[TableAsset] = field(default_factory=list)


@dataclass
class FinOpsFinding:
    finding_id: str
    category: str  # capacity | small_files | unvacuumed | runaway_view | stale_table | governance
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW
    asset: str
    title: str
    summary: str
    estimated_monthly_savings_usd: float
    estimated_annual_savings_usd: float
    remediation_snippet: str = ""
    metrics: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class FinOpsReport:
    tenant_label: str
    captured_at_utc: str
    source_backend: str
    total_tables: int
    total_views: int
    total_active_gb: float
    total_unvacuumed_gb: float
    estimated_monthly_savings_usd: float
    estimated_annual_savings_usd: float
    findings: List[FinOpsFinding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tenant_label": self.tenant_label,
            "captured_at_utc": self.captured_at_utc,
            "source_backend": self.source_backend,
            "total_tables": self.total_tables,
            "total_views": self.total_views,
            "total_active_gb": round(self.total_active_gb, 3),
            "total_unvacuumed_gb": round(self.total_unvacuumed_gb, 3),
            "estimated_monthly_savings_usd": round(self.estimated_monthly_savings_usd, 2),
            "estimated_annual_savings_usd": round(self.estimated_annual_savings_usd, 2),
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }
