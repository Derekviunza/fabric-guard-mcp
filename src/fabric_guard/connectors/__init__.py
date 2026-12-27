"""Pluggable warehouse & metadata connectors for fabric-guard-mcp."""

from .base import WarehouseBackend
from .delta_inspector import inspect_delta_table
from .demo import DemoFabricBackend
from .fabric_live import LiveFabricBackend

__all__ = [
    "WarehouseBackend",
    "DemoFabricBackend",
    "LiveFabricBackend",
    "inspect_delta_table",
]
