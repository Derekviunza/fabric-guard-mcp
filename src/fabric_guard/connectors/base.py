"""Abstract base interface for warehouse metadata & read-only query backends."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, List, Sequence, Tuple

from ..models import EnvironmentSnapshot


class WarehouseBackend(ABC):
    dialect: str = "sqlite"

    @abstractmethod
    def get_snapshot(self) -> EnvironmentSnapshot:
        """Return read-only tenant capacities, tables, views, and storage health."""

    @abstractmethod
    def execute_readonly_sql(self, sql: str) -> Tuple[List[str], List[Sequence[Any]]]:
        """Execute a validated read-only SQL query and return (columns, rows)."""
