"""Unit tests for SQL safety guard, cost caps, and PII masking."""

from __future__ import annotations

import unittest

from fabric_guard.connectors import DemoFabricBackend
from fabric_guard.policy import PolicyConfig
from fabric_guard.sql_guard import SqlGuard


class TestSqlGuard(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = PolicyConfig.load()
        self.backend = DemoFabricBackend()
        self.guard = SqlGuard(self.policy, self.backend.get_snapshot().tables)

    def test_blocks_write_operations_and_injection(self) -> None:
        bad_queries = [
            "DROP TABLE gold.dim_customers",
            "DELETE FROM gold.fact_orders WHERE order_id = 1",
            "SELECT * FROM gold.dim_products; DROP TABLE gold.dim_products;",
            "/* benign */ UPDATE gold.dim_products SET unit_price_usd = 0",
            "SELECT * INTO gold.copy_tbl FROM gold.dim_products",
        ]
        for q in bad_queries:
            res = self.guard.validate(q)
            self.assertFalse(res.allowed, f"Expected query to be blocked: {q}")
            self.assertIn(res.risk_level, ("HIGH", "CRITICAL"))

    def test_blocks_cartesian_joins(self) -> None:
        for q in [
            "SELECT c.customer_id, o.order_id FROM gold.dim_customers c CROSS JOIN gold.fact_orders o",
            "SELECT c.customer_id, o.order_id FROM gold.dim_customers c, gold.fact_orders o",
            "SELECT c.customer_id, o.order_id FROM gold.dim_customers c JOIN gold.fact_orders o",
        ]:
            res = self.guard.validate(q)
            self.assertFalse(res.allowed, f"Expected Cartesian query to be blocked: {q}")
            self.assertTrue(any("Cartesian" in r or "CROSS JOIN" in r for r in res.reasons))
            self.assertIn("gold.fact_orders", res.referenced_tables)

    def test_blocks_runaway_view_and_large_unfiltered_scan(self) -> None:
        res_view = self.guard.validate("SELECT customer_id FROM gold.vw_customer_order_rollup_legacy LIMIT 5")
        self.assertFalse(res_view.allowed)
        self.assertEqual(res_view.risk_level, "CRITICAL")

        res_star = self.guard.validate("SELECT * FROM gold.fact_orders WHERE region = 'MENA' LIMIT 10")
        self.assertFalse(res_star.allowed)
        self.assertTrue(any("SELECT *" in r for r in res_star.reasons))

        res_unfiltered = self.guard.validate("SELECT order_id, net_revenue_usd FROM gold.fact_orders LIMIT 10")
        self.assertFalse(res_unfiltered.allowed)
        self.assertTrue(any("Unfiltered scan" in r for r in res_unfiltered.reasons))

    def test_allows_safe_aggregate_and_clamps_limit(self) -> None:
        q = (
            "WITH regional AS ("
            "  SELECT region, SUM(net_revenue_usd) AS rev FROM gold.fact_orders GROUP BY region"
            ") SELECT region, rev FROM regional ORDER BY rev DESC LIMIT 9999"
        )
        res = self.guard.validate(q)
        self.assertTrue(res.allowed, f"Unexpectedly blocked: {res.reasons}")
        self.assertEqual(res.enforced_limit, 250)
        self.assertIn("LIMIT 250", res.rewritten_sql)

    def test_tsql_top_rewriting(self) -> None:
        res = self.guard.validate("SELECT product_id, product_name FROM gold.dim_products LIMIT 5000", dialect="tsql")
        self.assertTrue(res.allowed)
        self.assertEqual(res.enforced_limit, 250)
        self.assertIn("TOP (250)", res.rewritten_sql)
        self.assertNotIn("LIMIT", res.rewritten_sql.upper())

    def test_pii_masking_on_live_demo_rows(self) -> None:
        q = "SELECT customer_id, full_name, email, phone, national_id, region FROM gold.dim_customers LIMIT 3"
        check = self.guard.validate(q)
        self.assertTrue(check.allowed, f"Unexpectedly blocked: {check.reasons}")
        cols, raw_rows = self.backend.execute_readonly_sql(check.rewritten_sql)
        masked_rows, masked_cols = self.guard.mask_rows(cols, raw_rows, check.referenced_tables)

        self.assertEqual(len(masked_rows), 3)
        self.assertEqual(set(masked_cols), {"full_name", "email", "phone", "national_id"})
        first = masked_rows[0]
        self.assertEqual(first["full_name"], "[REDACTED_PII]")
        self.assertEqual(first["national_id"], "[REDACTED_PII]")
        self.assertTrue(first["email"].startswith("a***@"))
        self.assertEqual(first["phone"], "***-***-1122")
        self.assertEqual(first["region"], "East Africa")


if __name__ == "__main__":
    unittest.main()
