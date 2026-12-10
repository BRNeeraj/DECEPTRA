
"""
Database schema definitions and initialization for DECEPTRA SQLite event storage.

Supports backward-compatible event integrity columns for SHA-256 hash chaining.
"""

from __future__ import annotations

import sqlite3


# Table DDL
CREATE_EVENTS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS detection_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT UNIQUE NOT NULL,
    timestamp REAL NOT NULL,
    session_id TEXT NOT NULL,
    client_ip TEXT NOT NULL,
    authenticated_user TEXT NOT NULL DEFAULT 'root',
    raw_input_preview TEXT NOT NULL,
    input_sha256 TEXT NOT NULL,
    risk_score REAL NOT NULL,
    policy_action TEXT NOT NULL,
    matched_rule_ids TEXT NOT NULL DEFAULT '[]',
    ml_available INTEGER NOT NULL DEFAULT 0,
    ml_probability REAL,
    anomaly_indicators TEXT NOT NULL DEFAULT '[]',
    safe_explanation TEXT NOT NULL DEFAULT '',
    total_latency_ms REAL NOT NULL DEFAULT 0.0,
    event_hash TEXT,
    previous_event_hash TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
"""


# Covering indexes for fast queries, pagination, and session auditing
CREATE_INDEXES_SQL = [
    "CREATE INDEX IF NOT EXISTS idx_detection_events_event_id ON detection_events(event_id);",
    "CREATE INDEX IF NOT EXISTS idx_detection_events_session_id ON detection_events(session_id);",
    "CREATE INDEX IF NOT EXISTS idx_detection_events_policy_action ON detection_events(policy_action);",
    "CREATE INDEX IF NOT EXISTS idx_detection_events_timestamp ON detection_events(timestamp);",
    "CREATE INDEX IF NOT EXISTS idx_detection_events_client_ip ON detection_events(client_ip);",
    "CREATE INDEX IF NOT EXISTS idx_detection_events_input_sha256 ON detection_events(input_sha256);",
    "CREATE INDEX IF NOT EXISTS idx_detection_events_session_action ON detection_events(session_id, policy_action);",
    "CREATE INDEX IF NOT EXISTS idx_detection_events_action_timestamp ON detection_events(policy_action, timestamp);",
    "CREATE INDEX IF NOT EXISTS idx_detection_events_event_hash ON detection_events(event_hash);",
]


# Pragmas for concurrent access, WAL journaling, and busy timeout
PRAGMA_SETUP_SQL = [
    "PRAGMA foreign_keys = ON;",
    "PRAGMA busy_timeout = 5000;",
]

PRAGMA_WAL_SQL = "PRAGMA journal_mode = WAL;"
PRAGMA_SYNCHRONOUS_SQL = "PRAGMA synchronous = NORMAL;"


def _migrate_event_integrity_columns(conn: sqlite3.Connection) -> None:
    """
    Add integrity columns to an existing detection_events table.

    Existing records remain unchanged. Their NULL event_hash identifies
    them as legacy, unsealed records.
    """
    existing_columns = {
        row[1]
        for row in conn.execute("PRAGMA table_info(detection_events)").fetchall()
    }

    if "event_hash" not in existing_columns:
        conn.execute(
            "ALTER TABLE detection_events ADD COLUMN event_hash TEXT;"
        )

    if "previous_event_hash" not in existing_columns:
        conn.execute(
            "ALTER TABLE detection_events ADD COLUMN previous_event_hash TEXT;"
        )


def init_database(conn: sqlite3.Connection, is_memory: bool = False) -> None:
    """
    Initialize SQLite schema, applying pragmas, migrations, and indexes.

    Args:
        conn: SQLite connection.
        is_memory: True for an in-memory database, False for file-backed.
    """
    cursor = conn.cursor()

    try:
        for pragma in PRAGMA_SETUP_SQL:
            cursor.execute(pragma)

        if not is_memory:
            cursor.execute(PRAGMA_WAL_SQL)
            cursor.execute(PRAGMA_SYNCHRONOUS_SQL)

        cursor.execute(CREATE_EVENTS_TABLE_SQL)

        # Migrate existing databases without modifying historical events.
        _migrate_event_integrity_columns(conn)

        for idx_sql in CREATE_INDEXES_SQL:
            cursor.execute(idx_sql)

        conn.commit()

    finally:
        cursor.close()
