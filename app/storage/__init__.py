"""
Persistent SQLite storage package for DECEPTRA detection events.
"""

from __future__ import annotations

from app.storage.models import StoredEvent
from app.storage.repository import (
    SQLiteEventRepository,
    get_default_repository,
    reset_default_repository,
)
from app.storage.schema import (
    CREATE_EVENTS_TABLE_SQL,
    CREATE_INDEXES_SQL,
    init_database,
)

__all__ = [
    "StoredEvent",
    "SQLiteEventRepository",
    "get_default_repository",
    "reset_default_repository",
    "init_database",
    "CREATE_EVENTS_TABLE_SQL",
    "CREATE_INDEXES_SQL",
]
