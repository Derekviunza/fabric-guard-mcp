"""End-to-end JSON-RPC 2.0 MCP protocol tests over stdio streams."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path

from fabric_guard.audit_log import AuditLogger
from fabric_guard.connectors import DemoFabricBackend
from fabric_guard.mcp_server import FabricGuardMcpServer
from fabric_guard.policy import PolicyConfig


class TestMcpServerProtocol(unittest.TestCase):
    def test_full_mcp_stdio_session(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            audit_file = Path(tmp) / "audit.jsonl"
            server = FabricGuardMcpServer(
                backend=DemoFabricBackend(),
                policy=PolicyConfig.load(),
                audit_logger=AuditLogger(str(audit_file)),
            )

            requests = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_catalog", "arguments": {"schema": "gold"}}},
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "run_guarded_sql",
                        "arguments": {
                            "sql": "SELECT customer_id, full_name, email, region FROM gold.dim_customers WHERE region = 'MENA'"
                        },
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "run_guarded_sql",
                        "arguments": {"sql": "DELETE FROM gold.dim_customers"},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {"name": "run_finops_audit", "arguments": {"format": "json"}},
                },
                {"jsonrpc": "2.0", "id": 7, "method": "resources/list", "params": {}},
                {"jsonrpc": "2.0", "id": 8, "method": "resources/read", "params": {"uri": "fabric://finops/latest-report"}},
            ]

            inp = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
            out = io.StringIO()
            server.serve_stdio(in_stream=inp, out_stream=out)

            responses = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
            # 9 input messages minus 1 notification = 8 responses
            self.assertEqual(len(responses), 8)

            # 1. initialize
            self.assertEqual(responses[0]["id"], 1)
            self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "fabric-guard-mcp")

            # 2. tools/list
            tool_names = {t["name"] for t in responses[1]["result"]["tools"]}
            self.assertEqual(
                tool_names,
                {"list_catalog", "describe_table", "explain_query_risk", "run_guarded_sql", "run_finops_audit"},
            )

            # 3. list_catalog filtered to gold
            cat_payload = json.loads(responses[2]["result"]["content"][0]["text"])
            self.assertTrue(all(t["table"].startswith("gold.") for t in cat_payload["tables"]))

            # 4. run_guarded_sql succeeds with PII masking
            self.assertFalse(responses[3]["result"]["isError"])
            sql_payload = json.loads(responses[3]["result"]["content"][0]["text"])
            self.assertEqual(sql_payload["row_count"], 2)
            self.assertEqual(set(sql_payload["masked_columns"]), {"full_name", "email"})
            self.assertEqual(sql_payload["rows"][0]["full_name"], "[REDACTED_PII]")
            self.assertIn("***@", sql_payload["rows"][0]["email"])

            # 5. DELETE blocked by policy
            self.assertTrue(responses[4]["result"]["isError"])
            err_payload = json.loads(responses[4]["result"]["content"][0]["text"])
            self.assertEqual(err_payload["status"], "BLOCKED_BY_POLICY")

            # 6. run_finops_audit
            audit_payload = json.loads(responses[5]["result"]["content"][0]["text"])
            self.assertGreater(audit_payload["estimated_annual_savings_usd"], 30_000.0)

            # 7-8. resources
            self.assertEqual(len(responses[6]["result"]["resources"]), 2)
            md_text = responses[7]["result"]["contents"][0]["text"]
            self.assertIn("# Microsoft Fabric FinOps & AI-Readiness Audit", md_text)

            # Audit log captured all 4 tool invocations
            audit_lines = [json.loads(l) for l in audit_file.read_text(encoding="utf-8").splitlines() if l.strip()]
            self.assertEqual(len(audit_lines), 4)
            verdicts = [e["verdict"] for e in audit_lines]
            self.assertEqual(verdicts, ["ALLOW", "ALLOW", "DENY", "ALLOW"])


if __name__ == "__main__":
    unittest.main()
