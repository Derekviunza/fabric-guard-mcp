"""Unit tests for the pure-Python Delta Lake `_delta_log` inspector."""

from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path

from fabric_guard.connectors import inspect_delta_table
from fabric_guard.finops import FinOpsAnalyzer
from fabric_guard.models import EnvironmentSnapshot
from fabric_guard.policy import PolicyConfig


class TestDeltaInspector(unittest.TestCase):
    def test_parses_small_files_and_old_tombstones(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tbl_dir = Path(tmp) / "fact_events"
            log_dir = tbl_dir / "_delta_log"
            log_dir.mkdir(parents=True)

            old_ts = int((time.time() - 20 * 86400) * 1000)
            now_ts = int(time.time() * 1000)

            # Commit 0: 20 large historical files (1 GB each) + 40 tiny active files (1 MB each)
            c0_lines = [json.dumps({"commitInfo": {"timestamp": old_ts}})]
            for i in range(20):
                c0_lines.append(
                    json.dumps(
                        {
                            "add": {
                                "path": f"part-old-{i:03d}.parquet",
                                "size": 1024 ** 3,
                                "stats": json.dumps({"numRecords": 10000}),
                            }
                        }
                    )
                )
            for i in range(40):
                c0_lines.append(
                    json.dumps(
                        {
                            "add": {
                                "path": f"part-small-{i:03d}.parquet",
                                "size": 1024 ** 2,
                                "stats": json.dumps({"numRecords": 500}),
                            }
                        }
                    )
                )
            (log_dir / "00000000000000000000.json").write_text("\n".join(c0_lines) + "\n", encoding="utf-8")

            # Commit 1: remove the 20 old 1 GB files 15 days ago (past 7-day retention -> reclaimable!)
            del_ts = int((time.time() - 15 * 86400) * 1000)
            c1_lines = [json.dumps({"commitInfo": {"timestamp": now_ts}})]
            for i in range(20):
                c1_lines.append(
                    json.dumps(
                        {
                            "remove": {
                                "path": f"part-old-{i:03d}.parquet",
                                "deletionTimestamp": del_ts,
                                "size": 1024 ** 3,
                            }
                        }
                    )
                )
            (log_dir / "00000000000000000001.json").write_text("\n".join(c1_lines) + "\n", encoding="utf-8")

            policy = PolicyConfig.load()
            asset = inspect_delta_table(str(tbl_dir), policy=policy)

            self.assertEqual(asset.name, "fact_events")
            self.assertEqual(asset.active_files, 40)
            self.assertEqual(asset.small_files, 40)
            self.assertEqual(asset.unvacuumed_files, 20)
            self.assertAlmostEqual(asset.unvacuumed_gb, 20.0, places=2)

            report = FinOpsAnalyzer(policy).analyze(
                EnvironmentSnapshot("Test", "2026-12-27T00:00:00Z", "delta", tables=[asset])
            )
            cats = {f.category for f in report.findings}
            self.assertIn("small_files", cats)
            self.assertIn("unvacuumed", cats)


if __name__ == "__main__":
    unittest.main()
