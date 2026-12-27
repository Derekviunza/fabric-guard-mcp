"""Pure-Python Delta Lake `_delta_log/*.json` storage health inspector."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Dict, Optional

from ..models import TableAsset
from ..policy import PolicyConfig


def inspect_delta_table(
    table_path: str,
    policy: Optional[PolicyConfig] = None,
    workspace: str = "local",
    lakehouse: str = "delta_scan",
    schema: str = "dbo",
    table_name: Optional[str] = None,
) -> TableAsset:
    """
    Parse real Delta Lake `_delta_log/*.json` commit logs (read-only, zero Spark needed)
    to measure active file bloat, small-file ratio, and reclaimable unvacuumed tombstones.
    """
    cfg = policy or PolicyConfig.load()
    root = Path(table_path)
    log_dir = root / "_delta_log" if (root / "_delta_log").is_dir() else root
    if not log_dir.is_dir():
        raise FileNotFoundError(f"Delta log directory not found at: {log_dir}")

    commit_files = sorted(
        p for p in log_dir.iterdir() if p.is_file() and p.suffix == ".json" and p.stem.isdigit()
    )
    if not commit_files:
        raise ValueError(f"No numbered Delta commit JSON files found in: {log_dir}")

    small_file_bytes = int(float(cfg.finops.get("small_file_mb_threshold", 32.0)) * 1024 * 1024)
    retention_days = int(cfg.finops.get("unvacuumed_retention_days", 7))
    now_ms = int(time.time() * 1000)
    retention_cutoff_ms = now_ms - (retention_days * 86400 * 1000)

    active_files: Dict[str, int] = {}
    removed_files: Dict[str, tuple] = {}  # path -> (size_bytes, deletion_ts_ms)
    total_rows = 0
    latest_ts_ms = 0

    for cf in commit_files:
        for line in cf.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            action = json.loads(line)
            if "commitInfo" in action:
                ts = int(action["commitInfo"].get("timestamp") or 0)
                latest_ts_ms = max(latest_ts_ms, ts)
            elif "add" in action:
                add = action["add"]
                path = str(add.get("path", ""))
                size = int(add.get("size") or 0)
                active_files[path] = size
                removed_files.pop(path, None)
                stats_raw = add.get("stats")
                if isinstance(stats_raw, str):
                    try:
                        stats = json.loads(stats_raw)
                        if isinstance(stats.get("numRecords"), int):
                            total_rows += stats["numRecords"]
                    except json.JSONDecodeError:
                        pass
            elif "remove" in action:
                rem = action["remove"]
                path = str(rem.get("path", ""))
                prev_size = active_files.pop(path, 0)
                rem_size = int(rem.get("size") or prev_size or 0)
                del_ts = int(rem.get("deletionTimestamp") or 0)
                removed_files[path] = (rem_size, del_ts)

    active_bytes = sum(active_files.values())
    small_count = sum(1 for sz in active_files.values() if sz < small_file_bytes)

    unvac_files = 0
    unvac_bytes = 0
    for sz, del_ts in removed_files.values():
        if del_ts == 0 or del_ts <= retention_cutoff_ms:
            unvac_files += 1
            unvac_bytes += sz

    last_mod_days = 0
    if latest_ts_ms > 0:
        last_mod_days = max(0, int((now_ms - latest_ts_ms) // (86400 * 1000)))

    resolved_name = table_name or (root.name if log_dir.name == "_delta_log" else root.parent.name)
    return TableAsset(
        workspace=workspace,
        lakehouse=lakehouse,
        schema=schema,
        name=resolved_name,
        asset_type="delta_table",
        row_count=total_rows,
        active_bytes=active_bytes,
        active_files=len(active_files),
        small_files=small_count,
        unvacuumed_bytes=unvac_bytes,
        unvacuumed_files=unvac_files,
        last_modified_days_ago=last_mod_days,
        last_queried_days_ago=0,
        description=f"Delta table inspected directly from {log_dir}",
    )
