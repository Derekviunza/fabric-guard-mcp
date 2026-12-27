"""Governance, PII, and FinOps policy loader."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


DEFAULT_POLICY_DICT: Dict[str, Any] = {
    "policy_version": "1.0.0",
    "sql_guard": {
        "read_only": True,
        "max_rows": 250,
        "default_limit": 100,
        "block_select_star_above_rows": 50000,
        "block_unfiltered_scan_above_rows": 500000,
        "block_cartesian_joins": True,
        "blocked_keywords": [
            "DROP",
            "DELETE",
            "UPDATE",
            "INSERT",
            "ALTER",
            "TRUNCATE",
            "MERGE",
            "EXEC",
            "EXECUTE",
            "GRANT",
            "REVOKE",
            "CREATE",
            "REPLACE",
            "COPY",
            "ATTACH",
            "DETACH",
            "PRAGMA",
            "VACUUM",
            "CALL",
        ],
        "allowed_schemas": ["gold", "silver", "dbo", "analytics"],
        "blocked_tables": [],
    },
    "pii_protection": {
        "mode": "mask",
        "mask_placeholder": "[REDACTED_PII]",
        "partial_mask_patterns": ["email", "phone", "mobile"],
        "sensitive_column_patterns": [
            "email",
            "phone",
            "mobile",
            "ssn",
            "national_id",
            "passport",
            "tax_id",
            "kra_pin",
            "dob",
            "date_of_birth",
            "birth_date",
            "salary",
            "bank_account",
            "iban",
            "credit_card",
            "patient_name",
            "full_name",
            "home_address",
            "street_address",
        ],
    },
    "finops": {
        "small_file_mb_threshold": 32.0,
        "small_file_min_count": 25,
        "small_file_ratio_threshold": 0.65,
        "unvacuumed_gb_threshold": 10.0,
        "unvacuumed_retention_days": 7,
        "stale_table_days": 90,
        "stale_table_min_gb": 5.0,
        "runaway_view_row_threshold": 50000000,
        "cartesian_compression_ratio_rows_per_mb": 2000000,
        "capacity_underutilization_p95_pct": 35.0,
        "capacity_idle_hours_per_day_threshold": 8.0,
        "onelake_storage_usd_per_gb_month": 0.023,
        "fabric_payg_hourly_usd_by_sku": {
            "F2": 0.36,
            "F4": 0.72,
            "F8": 1.44,
            "F16": 2.88,
            "F32": 5.76,
            "F64": 11.52,
            "F128": 23.04,
            "F256": 46.08,
        },
    },
}


@dataclass
class PolicyConfig:
    policy_version: str
    sql_guard: Dict[str, Any] = field(default_factory=dict)
    pii_protection: Dict[str, Any] = field(default_factory=dict)
    finops: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PolicyConfig":
        merged_sql = {**DEFAULT_POLICY_DICT["sql_guard"], **data.get("sql_guard", {})}
        merged_pii = {**DEFAULT_POLICY_DICT["pii_protection"], **data.get("pii_protection", {})}
        merged_finops = {**DEFAULT_POLICY_DICT["finops"], **data.get("finops", {})}
        if "fabric_payg_hourly_usd_by_sku" in data.get("finops", {}):
            merged_finops["fabric_payg_hourly_usd_by_sku"] = {
                **DEFAULT_POLICY_DICT["finops"]["fabric_payg_hourly_usd_by_sku"],
                **data["finops"]["fabric_payg_hourly_usd_by_sku"],
            }
        return cls(
            policy_version=str(data.get("policy_version", DEFAULT_POLICY_DICT["policy_version"])),
            sql_guard=merged_sql,
            pii_protection=merged_pii,
            finops=merged_finops,
        )

    @classmethod
    def load(cls, path: Optional[str] = None) -> "PolicyConfig":
        if not path:
            return cls.from_dict(DEFAULT_POLICY_DICT)
        policy_path = Path(path)
        raw = json.loads(policy_path.read_text(encoding="utf-8"))
        return cls.from_dict(raw)

    def is_pii_column(self, col_name: str) -> bool:
        lower = col_name.lower()
        patterns: List[str] = self.pii_protection.get("sensitive_column_patterns", [])
        return any(pat.lower() in lower for pat in patterns)

    def is_partial_mask_column(self, col_name: str) -> bool:
        lower = col_name.lower()
        patterns: List[str] = self.pii_protection.get("partial_mask_patterns", [])
        return any(pat.lower() in lower for pat in patterns)
