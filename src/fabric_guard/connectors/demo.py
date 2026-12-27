"""Realistic synthetic Microsoft Fabric tenant + queryable SQLite demo warehouse."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from typing import Any, List, Sequence, Tuple

from ..models import CapacityMetrics, ColumnMeta, EnvironmentSnapshot, TableAsset
from .base import WarehouseBackend


class DemoFabricBackend(WarehouseBackend):
    """Zero-dependency synthetic Fabric environment for local demos, sales calls, and CI tests."""

    dialect = "sqlite"

    def __init__(self) -> None:
        self._conn = sqlite3.connect(":memory:")
        self._conn.execute("ATTACH DATABASE ':memory:' AS gold")
        self._conn.execute("ATTACH DATABASE ':memory:' AS silver")
        self._seed_demo_tables()

    def _seed_demo_tables(self) -> None:
        cur = self._conn.cursor()
        cur.execute(
            """
            CREATE TABLE gold.dim_customers (
                customer_id INTEGER PRIMARY KEY,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL,
                phone TEXT NOT NULL,
                national_id TEXT NOT NULL,
                region TEXT NOT NULL,
                segment TEXT NOT NULL,
                lifetime_value REAL NOT NULL
            )
            """
        )
        cur.executemany(
            "INSERT INTO gold.dim_customers VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (1001, "Amina Ochieng", "amina.ochieng@example.org", "+254712001122", "KE-29384711", "East Africa", "Enterprise", 48200.50),
                (1002, "Liam Patel", "liam.patel@example.co.uk", "+447700900412", "UK-88412093", "EMEA", "Mid-Market", 19450.00),
                (1003, "Nadia Al-Mansoor", "nadia.m@example.ae", "+971501239876", "AE-78419901", "MENA", "Enterprise", 76890.25),
                (1004, "David Kamau", "dkamau@example.co.ke", "+254722889900", "KE-31029485", "East Africa", "SMB", 6120.00),
                (1005, "Sofia Lindholm", "sofia.l@example.se", "+46701234567", "SE-90011284", "EMEA", "Enterprise", 62300.75),
                (1006, "Tariq Hassan", "tariq.h@example.ae", "+971529871122", "AE-78419944", "MENA", "Mid-Market", 28400.00),
            ],
        )

        cur.execute(
            """
            CREATE TABLE gold.dim_products (
                product_id INTEGER PRIMARY KEY,
                sku TEXT NOT NULL,
                product_name TEXT NOT NULL,
                category TEXT NOT NULL,
                unit_price_usd REAL NOT NULL
            )
            """
        )
        cur.executemany(
            "INSERT INTO gold.dim_products VALUES (?, ?, ?, ?, ?)",
            [
                (10, "CLD-FIN-01", "Cloud FinOps Connector", "DataOps", 299.00),
                (11, "GOV-MCP-02", "Governed MCP Gateway", "AI Governance", 499.00),
                (12, "BI-SEM-03", "Semantic Metrics Pack", "Analytics", 199.00),
                (13, "ETL-DLT-04", "Delta Compaction Suite", "DataOps", 349.00),
            ],
        )

        cur.execute(
            """
            CREATE TABLE gold.fact_orders (
                order_id INTEGER PRIMARY KEY,
                customer_id INTEGER NOT NULL,
                product_id INTEGER NOT NULL,
                order_date TEXT NOT NULL,
                region TEXT NOT NULL,
                quantity INTEGER NOT NULL,
                net_revenue_usd REAL NOT NULL
            )
            """
        )
        cur.executemany(
            "INSERT INTO gold.fact_orders VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                (5001, 1001, 10, "2026-11-15", "East Africa", 12, 3588.00),
                (5002, 1002, 11, "2026-11-18", "EMEA", 6, 2994.00),
                (5003, 1003, 11, "2026-11-22", "MENA", 20, 9980.00),
                (5004, 1001, 13, "2026-12-01", "East Africa", 10, 3490.00),
                (5005, 1004, 12, "2026-12-04", "East Africa", 8, 1592.00),
                (5006, 1005, 10, "2026-12-09", "EMEA", 25, 7475.00),
                (5007, 1003, 13, "2026-12-12", "MENA", 15, 5235.00),
                (5008, 1006, 12, "2026-12-18", "MENA", 14, 2786.00),
            ],
        )

        cur.execute(
            """
            CREATE TABLE silver.stg_clickstream_raw (
                event_id INTEGER PRIMARY KEY,
                event_date TEXT NOT NULL,
                page_path TEXT NOT NULL,
                session_id TEXT NOT NULL
            )
            """
        )
        cur.executemany(
            "INSERT INTO silver.stg_clickstream_raw VALUES (?, ?, ?, ?)",
            [
                (1, "2026-06-01", "/pricing", "sess-a1"),
                (2, "2026-06-01", "/docs/mcp", "sess-a2"),
            ],
        )
        self._conn.commit()

    def get_snapshot(self) -> EnvironmentSnapshot:
        gb = 1024 ** 3
        mb = 1024 ** 2
        return EnvironmentSnapshot(
            tenant_label="Northstar Retail & Analytics (Demo Fabric Tenant)",
            captured_at_utc=datetime.now(timezone.utc).isoformat(),
            source_backend="demo",
            capacities=[
                CapacityMetrics(
                    capacity_name="cap-prod-eu-01",
                    sku="F32",
                    region="North Europe",
                    avg_cu_utilization_pct=18.4,
                    p95_cu_utilization_pct=29.2,
                    idle_hours_per_day=11.5,
                    running_hours_per_day=24.0,
                    is_reserved_pricing=False,
                ),
                CapacityMetrics(
                    capacity_name="cap-bi-dev-01",
                    sku="F8",
                    region="West Europe",
                    avg_cu_utilization_pct=11.2,
                    p95_cu_utilization_pct=24.0,
                    idle_hours_per_day=16.0,
                    running_hours_per_day=24.0,
                    is_reserved_pricing=False,
                ),
            ],
            tables=[
                TableAsset(
                    workspace="ws_enterprise_analytics",
                    lakehouse="lh_commercial_gold",
                    schema="gold",
                    name="dim_customers",
                    asset_type="delta_table",
                    row_count=125_000,
                    active_bytes=int(0.45 * gb),
                    active_files=8,
                    small_files=2,
                    unvacuumed_bytes=int(1.2 * gb),
                    unvacuumed_files=14,
                    last_modified_days_ago=1,
                    last_queried_days_ago=0,
                    description="Conformed customer master dimension with regional LTV metrics (contains PII).",
                    owner="data-platform@northstar.example",
                    columns=[
                        ColumnMeta("customer_id", "BIGINT", "Unique customer surrogate key"),
                        ColumnMeta("full_name", "STRING", "Customer legal full name", is_pii=True, pii_category="identity"),
                        ColumnMeta("email", "STRING", "Primary contact email", is_pii=True, pii_category="contact"),
                        ColumnMeta("phone", "STRING", "Mobile phone number", is_pii=True, pii_category="contact"),
                        ColumnMeta("national_id", "STRING", "Government identifier", is_pii=True, pii_category="gov_id"),
                        ColumnMeta("region", "STRING", "Commercial sales region"),
                        ColumnMeta("segment", "STRING", "Account segment (Enterprise/Mid-Market/SMB)"),
                        ColumnMeta("lifetime_value", "DECIMAL(12,2)", "Cumulative net revenue USD"),
                    ],
                ),
                TableAsset(
                    workspace="ws_enterprise_analytics",
                    lakehouse="lh_commercial_gold",
                    schema="gold",
                    name="dim_products",
                    asset_type="delta_table",
                    row_count=4_200,
                    active_bytes=int(18 * mb),
                    active_files=2,
                    small_files=0,
                    unvacuumed_bytes=int(12 * mb),
                    unvacuumed_files=1,
                    last_modified_days_ago=3,
                    last_queried_days_ago=0,
                    description="Product catalog and list pricing dimension.",
                    owner="data-platform@northstar.example",
                    columns=[
                        ColumnMeta("product_id", "BIGINT", "Product surrogate key"),
                        ColumnMeta("sku", "STRING", "Canonical SKU code"),
                        ColumnMeta("product_name", "STRING", "Display product title"),
                        ColumnMeta("category", "STRING", "Product family"),
                        ColumnMeta("unit_price_usd", "DECIMAL(10,2)", "Standard list price in USD"),
                    ],
                ),
                TableAsset(
                    workspace="ws_enterprise_analytics",
                    lakehouse="lh_commercial_gold",
                    schema="gold",
                    name="fact_orders",
                    asset_type="delta_table",
                    row_count=1_850_000,
                    active_bytes=int(2.1 * gb),
                    active_files=2_480,
                    small_files=2_390,
                    unvacuumed_bytes=int(88.5 * gb),
                    unvacuumed_files=19_400,
                    last_modified_days_ago=0,
                    last_queried_days_ago=0,
                    description="Daily transactional order line facts (micro-batched every 15 min without OPTIMIZE/VACUUM).",
                    owner="revops-de@northstar.example",
                    columns=[
                        ColumnMeta("order_id", "BIGINT", "Unique order line ID"),
                        ColumnMeta("customer_id", "BIGINT", "FK to gold.dim_customers"),
                        ColumnMeta("product_id", "BIGINT", "FK to gold.dim_products"),
                        ColumnMeta("order_date", "DATE", "Transaction booking date (UTC)"),
                        ColumnMeta("region", "STRING", "Booking region"),
                        ColumnMeta("quantity", "INT", "Units ordered"),
                        ColumnMeta("net_revenue_usd", "DECIMAL(12,2)", "Net booked revenue in USD"),
                    ],
                ),
                TableAsset(
                    workspace="ws_enterprise_analytics",
                    lakehouse="lh_commercial_gold",
                    schema="gold",
                    name="vw_customer_order_rollup_legacy",
                    asset_type="view",
                    row_count=420_000_000,
                    active_bytes=int(14 * mb),
                    active_files=0,
                    small_files=0,
                    unvacuumed_bytes=0,
                    unvacuumed_files=0,
                    last_modified_days_ago=42,
                    last_queried_days_ago=4,
                    description="Legacy BI summary view containing an accidental Cartesian join.",
                    owner="legacy-bi@northstar.example",
                    sql_definition="SELECT c.customer_id, o.order_id, o.net_revenue_usd FROM gold.dim_customers c, gold.fact_orders o",
                    columns=[
                        ColumnMeta("customer_id", "BIGINT", "Customer key"),
                        ColumnMeta("order_id", "BIGINT", "Order key"),
                        ColumnMeta("net_revenue_usd", "DECIMAL(12,2)", "Revenue"),
                    ],
                ),
                TableAsset(
                    workspace="ws_enterprise_analytics",
                    lakehouse="lh_staging_silver",
                    schema="silver",
                    name="stg_clickstream_raw",
                    asset_type="delta_table",
                    row_count=38_000_000,
                    active_bytes=int(94.0 * gb),
                    active_files=640,
                    small_files=120,
                    unvacuumed_bytes=int(215.0 * gb),
                    unvacuumed_files=4_800,
                    last_modified_days_ago=2,
                    last_queried_days_ago=142,
                    description="Unqueried raw clickstream staging table still refreshed nightly by a forgotten pipeline.",
                    owner="marketing-ops@northstar.example",
                    columns=[
                        ColumnMeta("event_id", "BIGINT", "Raw event ID"),
                        ColumnMeta("event_date", "DATE", "Event date"),
                        ColumnMeta("page_path", "STRING", "Visited URL path"),
                        ColumnMeta("session_id", "STRING", "Session token"),
                    ],
                ),
            ],
        )

    def execute_readonly_sql(self, sql: str) -> Tuple[List[str], List[Sequence[Any]]]:
        cur = self._conn.cursor()
        cur.execute(sql)
        cols = [d[0] for d in (cur.description or [])]
        rows = cur.fetchall()
        return cols, rows
