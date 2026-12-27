"""Unit tests for the Microsoft Fabric FinOps diagnostic engine and report renderer."""

from __future__ import annotations

import json
import unittest

from fabric_guard.connectors import DemoFabricBackend
from fabric_guard.finops import FinOpsAnalyzer
from fabric_guard.policy import PolicyConfig
from fabric_guard.report import render_json_report, render_markdown_report


class TestFinOpsAnalyzer(unittest.TestCase):
    def test_demo_tenant_audit_detects_all_waste_categories(self) -> None:
        policy = PolicyConfig.load()
        snapshot = DemoFabricBackend().get_snapshot()
        report = FinOpsAnalyzer(policy).analyze(snapshot)

        categories = {f.category for f in report.findings}
        self.assertEqual(
            categories,
            {"capacity", "runaway_view", "small_files", "unvacuumed", "stale_table", "governance"},
        )
        self.assertGreater(report.estimated_annual_savings_usd, 30_000.0)
        self.assertEqual(report.findings[0].severity, "CRITICAL")
        self.assertEqual(report.findings[0].category, "runaway_view")

        md = render_markdown_report(report)
        self.assertIn("Executive Summary", md)
        self.assertIn("OPTIMIZE gold.fact_orders VORDER;", md)
        self.assertIn("VACUUM gold.fact_orders RETAIN 168 HOURS;", md)

        parsed_json = json.loads(render_json_report(report))
        self.assertEqual(parsed_json["finding_count"], len(report.findings))


if __name__ == "__main__":
    unittest.main()
