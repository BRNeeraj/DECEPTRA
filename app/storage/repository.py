"""
SQLite repository implementation for DECEPTRA detection events.

Provides thread-safe persistence, filtering, pagination, connection management,
and credential redaction guarantees using Python's built-in sqlite3.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sqlite3
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from app.detection.contracts import DetectionEvent, PolicyAction, redact_credentials
from app.storage.models import StoredEvent
from app.storage.schema import init_database

logger = logging.getLogger(__name__)

# Permitted column names for ORDER BY clauses to prevent SQL injection
_ALLOWED_ORDER_COLUMNS: Set[str] = {
    "id",
    "timestamp",
    "risk_score",
    "total_latency_ms",
    "created_at",
}

def _canonical_event_payload(row: sqlite3.Row) -> str:
    """
    Serialize an event deterministically for integrity hashing.

    Includes all stored event columns except event_hash itself.
    """
    payload = {
        key: row[key]
        for key in row.keys()
        if key != "event_hash"
    }

    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _calculate_event_hash(row: sqlite3.Row) -> str:
    """Calculate the SHA-256 hash of a canonical stored event."""
    payload = _canonical_event_payload(row)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()

class SQLiteEventRepository:
    """
    Thread-safe SQLite repository for persistent detection event storage.

    Features:
    - Thread-safe transactions protected by an internal re-entrant lock.
    - Parameterized queries to eliminate SQL injection risks.
    - Automatic credential redaction defense-in-depth on write.
    - Fast filtering by session_id, policy_action, date range, and risk score.
    - Offset and limit pagination.
    - Clean connection management supporting both in-memory and file-based databases.
    """

    def __init__(self, db_path: str = "data/deceptra_events.db") -> None:
        """
        Initialize the SQLite repository.

        Args:
            db_path: Path to the SQLite database file, or ':memory:' for an in-memory database.
        """
        self.db_path = str(db_path)
        self.is_memory = self.db_path == ":memory:"
        self._lock = threading.RLock()
        self._closed = False

        if not self.is_memory:
            parent_dir = Path(self.db_path).parent
            parent_dir.mkdir(parents=True, exist_ok=True)

        self._conn = sqlite3.connect(
            self.db_path,
            check_same_thread=False,
            timeout=5.0,
            isolation_level=None,  # Autocommit mode; explicit transactions managed manually
        )
        self._conn.row_factory = sqlite3.Row

        with self._lock:
            init_database(self._conn, is_memory=self.is_memory)

    def close(self) -> None:
        """Close the SQLite database connection safely."""
        with self._lock:
            if not self._closed:
                try:
                    self._conn.close()
                except Exception as exc:
                    logger.warning("Error closing SQLite connection: %s", exc)
                finally:
                    self._closed = True

    def __enter__(self) -> SQLiteEventRepository:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    # --------------------------------------------------------------------------
    # Insertion
    # --------------------------------------------------------------------------

    def insert_event(self, event: Union[DetectionEvent, StoredEvent]) -> StoredEvent:
        """
        Persist a detection event into SQLite.

        Args:
            event: DetectionEvent contract or StoredEvent instance.

        Returns:
            StoredEvent containing database row id and created_at timestamp.

        Raises:
            ValueError: If event_id already exists or invalid data.
            RuntimeError: If repository is closed.
        """
        if self._closed:
            raise RuntimeError("Cannot insert into closed SQLiteEventRepository")

        if isinstance(event, DetectionEvent):
            stored = StoredEvent.from_detection_event(event)
        elif isinstance(event, StoredEvent):
            stored = stored_event_sanitize(event)
        else:
            raise TypeError(f"Expected DetectionEvent or StoredEvent, got {type(event).__name__}")

        matched_rules_json = json.dumps(list(stored.matched_rule_ids))
        anomalies_json = json.dumps(list(stored.anomaly_indicators))

        sql = """
        INSERT INTO detection_events (
            event_id,
            timestamp,
            session_id,
            client_ip,
            authenticated_user,
            raw_input_preview,
            input_sha256,
            risk_score,
            policy_action,
            matched_rule_ids,
            ml_available,
            ml_probability,
            anomaly_indicators,
            safe_explanation,
            total_latency_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """
        params = (
            stored.event_id,
            stored.timestamp,
            stored.session_id,
            stored.client_ip,
            stored.authenticated_user,
            stored.raw_input_preview,
            stored.input_sha256,
            stored.risk_score,
            stored.policy_action.value,
            matched_rules_json,
            1 if stored.ml_available else 0,
            stored.ml_probability,
            anomalies_json,
            stored.safe_explanation,
            stored.total_latency_ms,
        )

        with self._lock:
            cursor = self._conn.cursor()
            try:
                cursor.execute("BEGIN IMMEDIATE;")

                # Continue the chain from the most recently inserted sealed event.
                previous = cursor.execute(
                    """
                    SELECT event_hash
                    FROM detection_events
                    WHERE event_hash IS NOT NULL
                    ORDER BY id DESC
                    LIMIT 1;
                    """
                ).fetchone()
                previous_hash = previous["event_hash"] if previous else None

                insert_sql = """
                    INSERT INTO detection_events (
                        event_id,
                        timestamp,
                        session_id,
                        client_ip,
                        authenticated_user,
                        raw_input_preview,
                        input_sha256,
                        risk_score,
                        policy_action,
                        matched_rule_ids,
                        ml_available,
                        ml_probability,
                        anomaly_indicators,
                        safe_explanation,
                        total_latency_ms,
                        previous_event_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """
                cursor.execute(insert_sql, params + (previous_hash,))
                row_id = cursor.lastrowid

                # Hash the complete persisted row, including previous_event_hash.
                row = cursor.execute(
                    "SELECT * FROM detection_events WHERE id = ?;", (row_id,)
                ).fetchone()
                if row is None:
                    raise RuntimeError("Inserted event could not be read back")

                event_hash = _calculate_event_hash(row)
                cursor.execute(
                    "UPDATE detection_events SET event_hash = ? WHERE id = ?;",
                    (event_hash, row_id),
                )
                created_at = row["created_at"]
                cursor.execute("COMMIT;")

                return StoredEvent(
                    id=row_id,
                    event_id=stored.event_id,
                    timestamp=stored.timestamp,
                    session_id=stored.session_id,
                    client_ip=stored.client_ip,
                    authenticated_user=stored.authenticated_user,
                    raw_input_preview=stored.raw_input_preview,
                    input_sha256=stored.input_sha256,
                    risk_score=stored.risk_score,
                    policy_action=stored.policy_action,
                    matched_rule_ids=stored.matched_rule_ids,
                    ml_available=stored.ml_available,
                    ml_probability=stored.ml_probability,
                    anomaly_indicators=stored.anomaly_indicators,
                    safe_explanation=stored.safe_explanation,
                    total_latency_ms=stored.total_latency_ms,
                    created_at=created_at,
                )
            except sqlite3.IntegrityError as err:
                if self._conn.in_transaction:
                    cursor.execute("ROLLBACK;")
                raise ValueError(
                    f"Event with event_id '{stored.event_id}' already exists"
                ) from err
            except Exception:
                if self._conn.in_transaction:
                    cursor.execute("ROLLBACK;")
                raise
            finally:
                cursor.close()

    def verify_integrity(self) -> Dict[str, Any]:
        """Verify event hashes and the insertion-order hash chain.

        Unsealed rows before the first sealed event are treated as legacy
        records. An unsealed row after the chain has started is reported as
        an integrity error.
        """
        if self._closed:
            raise RuntimeError("Repository is closed")

        errors: List[Dict[str, Any]] = []
        checked_events = 0
        legacy_events = 0
        expected_previous_hash: Optional[str] = None
        seen_sealed_event = False

        with self._lock:
            cursor = self._conn.cursor()
            try:
                cursor.execute(
                    "SELECT * FROM detection_events ORDER BY id ASC;"
                )
                rows = cursor.fetchall()

                for row in rows:
                    stored_hash = row["event_hash"]

                    if stored_hash is None:
                        legacy_events += 1

                        if seen_sealed_event:
                            errors.append({
                                "event_id": row["event_id"],
                                "problem": (
                                    "Unsealed event found after hash chain started"
                                ),
                            })
                        continue

                    seen_sealed_event = True
                    checked_events += 1

                    if row["previous_event_hash"] != expected_previous_hash:
                        errors.append({
                            "event_id": row["event_id"],
                            "problem": "Previous hash mismatch",
                        })

                    calculated_hash = _calculate_event_hash(row)
                    if calculated_hash != stored_hash:
                        errors.append({
                            "event_id": row["event_id"],
                            "problem": "Event hash mismatch",
                        })

                    # Continue from the stored link so subsequent link errors
                    # remain visible even if this row's payload was modified.
                    expected_previous_hash = stored_hash
            finally:
                cursor.close()

        return {
            "valid": not errors,
            "checked_events": checked_events,
            "legacy_events": legacy_events,
            "errors": errors,
        }


    # --------------------------------------------------------------------------
    # Retrieval & Filtering
    # --------------------------------------------------------------------------

    def get_by_event_id(self, event_id: str) -> Optional[StoredEvent]:
        """Retrieve a single stored event by its unique event_id."""
        if self._closed:
            raise RuntimeError("Repository is closed")

        sql = "SELECT * FROM detection_events WHERE event_id = ?;"
        with self._lock:
            cursor = self._conn.cursor()
            try:
                cursor.execute(sql, (event_id,))
                row = cursor.fetchone()
                return _row_to_stored_event(row) if row else None
            finally:
                cursor.close()

    def get_by_session_id(
        self, session_id: str, limit: int = 100, offset: int = 0
    ) -> Tuple[StoredEvent, ...]:
        """Retrieve all events associated with a specific SSH session."""
        return self.find_events(session_id=session_id, limit=limit, offset=offset, order_by="timestamp", descending=False)

    def get_by_action(
        self, action: Union[PolicyAction, str], limit: int = 100, offset: int = 0
    ) -> Tuple[StoredEvent, ...]:
        """Retrieve all events matching a policy enforcement action."""
        return self.find_events(action=action, limit=limit, offset=offset)

    def find_events(
        self,
        session_id: Optional[str] = None,
        action: Optional[Union[PolicyAction, str]] = None,
        client_ip: Optional[str] = None,
        start_time: Optional[float] = None,
        end_time: Optional[float] = None,
        min_risk_score: Optional[float] = None,
        max_risk_score: Optional[float] = None,
        limit: int = 50,
        offset: int = 0,
        order_by: str = "timestamp",
        descending: bool = True,
    ) -> Tuple[StoredEvent, ...]:
        """
        Query detection events using flexible, parameterized filters and pagination.

        Args:
            session_id: Optional SSH session ID filter.
            action: Optional PolicyAction or string (ALLOW, FLAG, BLOCK, ESCALATE).
            client_ip: Optional client IPv4 address filter.
            start_time: Optional minimum timestamp inclusive.
            end_time: Optional maximum timestamp inclusive.
            min_risk_score: Optional minimum risk score inclusive (0.0 - 100.0).
            max_risk_score: Optional maximum risk score inclusive (0.0 - 100.0).
            limit: Maximum records to return (clamped between 1 and 1000).
            offset: Number of records to skip (>= 0).
            order_by: Sorting column ('timestamp', 'risk_score', 'id', 'created_at').
            descending: Sort order (True = DESC, False = ASC).

        Returns:
            Tuple of matching StoredEvent objects.
        """
        if self._closed:
            raise RuntimeError("Repository is closed")

        if order_by not in _ALLOWED_ORDER_COLUMNS:
            raise ValueError(f"Invalid order_by column: {order_by!r}. Allowed: {_ALLOWED_ORDER_COLUMNS}")
        if offset < 0:
            raise ValueError(f"offset must be non-negative, got {offset}")
        limit = max(1, min(1000, int(limit)))

        clauses: List[str] = []
        params: List[Any] = []

        if session_id is not None:
            clauses.append("session_id = ?")
            params.append(str(session_id))

        if action is not None:
            act_val = action.value if isinstance(action, PolicyAction) else str(action)
            clauses.append("policy_action = ?")
            params.append(act_val)

        if client_ip is not None:
            clauses.append("client_ip = ?")
            params.append(str(client_ip))

        if start_time is not None:
            clauses.append("timestamp >= ?")
            params.append(float(start_time))

        if end_time is not None:
            clauses.append("timestamp <= ?")
            params.append(float(end_time))

        if min_risk_score is not None:
            clauses.append("risk_score >= ?")
            params.append(float(min_risk_score))

        if max_risk_score is not None:
            clauses.append("risk_score <= ?")
            params.append(float(max_risk_score))

        where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        direction = "DESC" if descending else "ASC"
        order_sql = f" ORDER BY {order_by} {direction}, id {direction}"
        limit_sql = " LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        sql = f"SELECT * FROM detection_events{where_sql}{order_sql}{limit_sql};"

        with self._lock:
            cursor = self._conn.cursor()
            try:
                cursor.execute(sql, params)
                rows = cursor.fetchall()
                return tuple(_row_to_stored_event(row) for row in rows)
            finally:
                cursor.close()

    def count_events(
        self,
        session_id: Optional[str] = None,
        action: Optional[Union[PolicyAction, str]] = None,
        client_ip: Optional[str] = None,
        start_time: Optional[float] = None,
        end_time: Optional[float] = None,
        min_risk_score: Optional[float] = None,
        max_risk_score: Optional[float] = None,
    ) -> int:
        """Count total matching records for given filter criteria."""
        if self._closed:
            raise RuntimeError("Repository is closed")

        clauses: List[str] = []
        params: List[Any] = []

        if session_id is not None:
            clauses.append("session_id = ?")
            params.append(str(session_id))

        if action is not None:
            act_val = action.value if isinstance(action, PolicyAction) else str(action)
            clauses.append("policy_action = ?")
            params.append(act_val)

        if client_ip is not None:
            clauses.append("client_ip = ?")
            params.append(str(client_ip))

        if start_time is not None:
            clauses.append("timestamp >= ?")
            params.append(float(start_time))

        if end_time is not None:
            clauses.append("timestamp <= ?")
            params.append(float(end_time))

        if min_risk_score is not None:
            clauses.append("risk_score >= ?")
            params.append(float(min_risk_score))

        if max_risk_score is not None:
            clauses.append("risk_score <= ?")
            params.append(float(max_risk_score))

        where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"SELECT COUNT(*) as count FROM detection_events{where_sql};"

        with self._lock:
            cursor = self._conn.cursor()
            try:
                cursor.execute(sql, params)
                row = cursor.fetchone()
                return int(row["count"]) if row else 0
            finally:
                cursor.close()

    # --------------------------------------------------------------------------
    # Session Aggregation & Forensic Timelines
    # --------------------------------------------------------------------------

    def get_sessions(
        self,
        limit: int = 25,
        offset: int = 0,
        client_ip: Optional[str] = None,
        min_risk: Optional[float] = None,
        action: Optional[Union[PolicyAction, str]] = None,
    ) -> Tuple[Dict[str, Any], ...]:
        """
        Retrieve aggregated session summaries grouped by SSH session ID.

        Handles missing/null session IDs safely by grouping under 'unknown_session'.
        Computes first/last timestamps, duration, total event counts, peak risk,
        action distributions, and highest policy action.

        Args:
            limit: Maximum sessions to retrieve (1 to 100).
            offset: Number of sessions to skip (>= 0).
            client_ip: Optional filter by client IP.
            min_risk: Optional minimum peak risk score filter (0.0 to 100.0).
            action: Optional highest policy action filter.

        Returns:
            Tuple of session summary dictionaries sorted by most recent activity.
        """
        if self._closed:
            raise RuntimeError("Repository is closed")

        if offset < 0:
            raise ValueError(f"offset must be non-negative, got {offset}")
        limit = max(1, min(100, int(limit)))

        where_clauses: List[str] = []
        where_params: List[Any] = []

        if client_ip is not None and str(client_ip).strip():
            where_clauses.append("client_ip = ?")
            where_params.append(str(client_ip).strip())

        where_sql = (" WHERE " + " AND ".join(where_clauses)) if where_clauses else ""

        having_clauses: List[str] = []
        having_params: List[Any] = []

        if min_risk is not None:
            having_clauses.append("MAX(risk_score) >= ?")
            having_params.append(float(min_risk))

        if action is not None and str(action).strip():
            act_val = action.value if isinstance(action, PolicyAction) else str(action).strip().upper()
            having_clauses.append("""
                CASE
                    WHEN SUM(CASE WHEN policy_action = 'ESCALATE' THEN 1 ELSE 0 END) > 0 THEN 'ESCALATE'
                    WHEN SUM(CASE WHEN policy_action = 'BLOCK' THEN 1 ELSE 0 END) > 0 THEN 'BLOCK'
                    WHEN SUM(CASE WHEN policy_action = 'FLAG' THEN 1 ELSE 0 END) > 0 THEN 'FLAG'
                    ELSE 'ALLOW'
                END = ?
            """)
            having_params.append(act_val)

        having_sql = (" HAVING " + " AND ".join(having_clauses)) if having_clauses else ""

        sql = f"""
        SELECT
            COALESCE(NULLIF(TRIM(session_id), ''), 'unknown_session') as session_id,
            COALESCE(MIN(client_ip), '127.0.0.1') as client_ip,
            COALESCE(MIN(authenticated_user), 'root') as authenticated_user,
            MIN(timestamp) as first_event_timestamp,
            MAX(timestamp) as last_event_timestamp,
            MAX(timestamp) - MIN(timestamp) as session_duration,
            COUNT(*) as total_events,
            MAX(risk_score) as max_risk_score,
            SUM(CASE WHEN policy_action = 'ALLOW' THEN 1 ELSE 0 END) as allow_count,
            SUM(CASE WHEN policy_action = 'FLAG' THEN 1 ELSE 0 END) as flag_count,
            SUM(CASE WHEN policy_action = 'BLOCK' THEN 1 ELSE 0 END) as block_count,
            SUM(CASE WHEN policy_action = 'ESCALATE' THEN 1 ELSE 0 END) as escalate_count,
            CASE
                WHEN SUM(CASE WHEN policy_action = 'ESCALATE' THEN 1 ELSE 0 END) > 0 THEN 'ESCALATE'
                WHEN SUM(CASE WHEN policy_action = 'BLOCK' THEN 1 ELSE 0 END) > 0 THEN 'BLOCK'
                WHEN SUM(CASE WHEN policy_action = 'FLAG' THEN 1 ELSE 0 END) > 0 THEN 'FLAG'
                ELSE 'ALLOW'
            END as highest_policy_action
        FROM detection_events
        {where_sql}
        GROUP BY COALESCE(NULLIF(TRIM(session_id), ''), 'unknown_session')
        {having_sql}
        ORDER BY last_event_timestamp DESC, session_id ASC
        LIMIT ? OFFSET ?;
        """

        exec_params = list(where_params) + list(having_params) + [limit, offset]

        with self._lock:
            cursor = self._conn.cursor()
            try:
                cursor.execute(sql, exec_params)
                rows = cursor.fetchall()
                results: List[Dict[str, Any]] = []
                for row in rows:
                    first_ts = float(row["first_event_timestamp"])
                    last_ts = float(row["last_event_timestamp"])
                    duration = max(0.0, round(last_ts - first_ts, 2))
                    max_risk = round(float(row["max_risk_score"]), 1)
                    results.append({
                        "session_id": str(row["session_id"]),
                        "client_ip": str(row["client_ip"]),
                        "authenticated_user": str(row["authenticated_user"]),
                        "first_event_timestamp": first_ts,
                        "last_event_timestamp": last_ts,
                        "session_duration": duration,
                        "total_events": int(row["total_events"]),
                        "max_risk_score": max_risk,
                        "highest_policy_action": str(row["highest_policy_action"]),
                        "allow_count": int(row["allow_count"]),
                        "flag_count": int(row["flag_count"]),
                        "block_count": int(row["block_count"]),
                        "escalate_count": int(row["escalate_count"]),
                    })
                return tuple(results)
            finally:
                cursor.close()

    def count_sessions(
        self,
        client_ip: Optional[str] = None,
        min_risk: Optional[float] = None,
        action: Optional[Union[PolicyAction, str]] = None,
    ) -> int:
        """
        Count total distinct sessions matching given filter criteria.
        """
        if self._closed:
            raise RuntimeError("Repository is closed")

        where_clauses: List[str] = []
        where_params: List[Any] = []

        if client_ip is not None and str(client_ip).strip():
            where_clauses.append("client_ip = ?")
            where_params.append(str(client_ip).strip())

        where_sql = (" WHERE " + " AND ".join(where_clauses)) if where_clauses else ""

        having_clauses: List[str] = []
        having_params: List[Any] = []

        if min_risk is not None:
            having_clauses.append("MAX(risk_score) >= ?")
            having_params.append(float(min_risk))

        if action is not None and str(action).strip():
            act_val = action.value if isinstance(action, PolicyAction) else str(action).strip().upper()
            having_clauses.append("""
                CASE
                    WHEN SUM(CASE WHEN policy_action = 'ESCALATE' THEN 1 ELSE 0 END) > 0 THEN 'ESCALATE'
                    WHEN SUM(CASE WHEN policy_action = 'BLOCK' THEN 1 ELSE 0 END) > 0 THEN 'BLOCK'
                    WHEN SUM(CASE WHEN policy_action = 'FLAG' THEN 1 ELSE 0 END) > 0 THEN 'FLAG'
                    ELSE 'ALLOW'
                END = ?
            """)
            having_params.append(act_val)

        having_sql = (" HAVING " + " AND ".join(having_clauses)) if having_clauses else ""

        sql = f"""
        SELECT COUNT(*) as session_count FROM (
            SELECT 1
            FROM detection_events
            {where_sql}
            GROUP BY COALESCE(NULLIF(TRIM(session_id), ''), 'unknown_session')
            {having_sql}
        );
        """
        exec_params = list(where_params) + list(having_params)

        with self._lock:
            cursor = self._conn.cursor()
            try:
                cursor.execute(sql, exec_params)
                row = cursor.fetchone()
                return int(row["session_count"]) if row and row["session_count"] else 0
            finally:
                cursor.close()

    def get_session_timeline(
        self,
        session_id: str,
        limit: int = 100,
        offset: int = 0,
    ) -> Tuple[StoredEvent, ...]:
        """
        Retrieve chronological detection events for a specific session timeline.

        Enforces deterministic ordering (timestamp ASC, id ASC) to resolve ties.

        Args:
            session_id: SSH session identifier. If 'unknown_session', matches null/empty IDs.
            limit: Maximum events to retrieve (1 to 500).
            offset: Number of events to skip (>= 0).

        Returns:
            Tuple of StoredEvents in strict chronological order.
        """
        if self._closed:
            raise RuntimeError("Repository is closed")

        if offset < 0:
            raise ValueError(f"offset must be non-negative, got {offset}")
        limit = max(1, min(500, int(limit)))

        sid = str(session_id).strip()
        if sid == "unknown_session":
            where_sql = "WHERE (session_id IS NULL OR TRIM(session_id) = '')"
            params: List[Any] = []
        else:
            where_sql = "WHERE session_id = ?"
            params = [sid]

        sql = f"""
        SELECT * FROM detection_events
        {where_sql}
        ORDER BY timestamp ASC, id ASC
        LIMIT ? OFFSET ?;
        """
        params.extend([limit, offset])

        with self._lock:
            cursor = self._conn.cursor()
            try:
                cursor.execute(sql, params)
                rows = cursor.fetchall()
                return tuple(_row_to_stored_event(row) for row in rows)
            finally:
                cursor.close()

    def count_session_events(self, session_id: str) -> int:
        """Count total events for a specific session."""
        if self._closed:
            raise RuntimeError("Repository is closed")

        sid = str(session_id).strip()
        if sid == "unknown_session":
            sql = "SELECT COUNT(*) as count FROM detection_events WHERE (session_id IS NULL OR TRIM(session_id) = '');"
            params: List[Any] = []
        else:
            sql = "SELECT COUNT(*) as count FROM detection_events WHERE session_id = ?;"
            params = [sid]

        with self._lock:
            cursor = self._conn.cursor()
            try:
                cursor.execute(sql, params)
                row = cursor.fetchone()
                return int(row["count"]) if row and row["count"] else 0
            finally:
                cursor.close()

    def delete_events_by_session_id(self, session_id: str) -> int:
        """Delete all events associated with a specific session ID."""
        if self._closed:
            raise RuntimeError("Repository is closed")

        sql = "DELETE FROM detection_events WHERE session_id = ?;"
        with self._lock:
            cursor = self._conn.cursor()
            try:
                cursor.execute("BEGIN IMMEDIATE;")
                sealed = cursor.execute(
                    """SELECT 1 FROM detection_events
                       WHERE session_id = ? AND event_hash IS NOT NULL LIMIT 1;""",
                    (session_id,),
                ).fetchone()
                if sealed:
                    raise ValueError(
                        "Cannot delete sealed events; doing so would break the integrity chain"
                    )
                cursor.execute(sql, (session_id,))
                deleted = cursor.rowcount
                cursor.execute("COMMIT;")
                return deleted
            except Exception:
                if self._conn.in_transaction:
                    cursor.execute("ROLLBACK;")
                raise
            finally:
                cursor.close()

    def clear_all_events(self) -> int:
        """Clear all events from storage. Primarily for testing and clean resets."""
        if self._closed:
            raise RuntimeError("Repository is closed")

        sql = "DELETE FROM detection_events;"
        with self._lock:
            cursor = self._conn.cursor()
            try:
                cursor.execute("BEGIN IMMEDIATE;")
                sealed = cursor.execute(
                    "SELECT 1 FROM detection_events WHERE event_hash IS NOT NULL LIMIT 1;"
                ).fetchone()
                if sealed:
                    raise ValueError(
                        "Cannot clear sealed events; doing so would erase the integrity history"
                    )
                cursor.execute(sql)
                deleted = cursor.rowcount
                cursor.execute("COMMIT;")
                return deleted
            except Exception:
                if self._conn.in_transaction:
                    cursor.execute("ROLLBACK;")
                raise
            finally:
                cursor.close()

    def get_stats(self) -> Dict[str, Any]:
        """
        Compute aggregated dashboard statistics directly from SQLite events.

        Returns actual database statistics without fabricating any metrics.
        """
        if self._closed:
            raise RuntimeError("Repository is closed")

        sql_summary = """
        SELECT
            COUNT(*) as total_events,
            COALESCE(AVG(risk_score), 0.0) as avg_risk_score,
            COALESCE(SUM(CASE WHEN policy_action = 'BLOCK' THEN 1 ELSE 0 END), 0) as block_count,
            COALESCE(SUM(CASE WHEN policy_action = 'ESCALATE' THEN 1 ELSE 0 END), 0) as escalate_count,
            COALESCE(SUM(CASE WHEN policy_action = 'FLAG' THEN 1 ELSE 0 END), 0) as flag_count,
            COALESCE(SUM(CASE WHEN policy_action = 'ALLOW' THEN 1 ELSE 0 END), 0) as allow_count,
            MAX(timestamp) as latest_timestamp
        FROM detection_events;
        """
        sql_categories = "SELECT matched_rule_ids, policy_action FROM detection_events;"

        with self._lock:
            cursor = self._conn.cursor()
            try:
                cursor.execute(sql_summary)
                row = cursor.fetchone()

                total_events = int(row["total_events"]) if row and row["total_events"] else 0
                avg_risk_score = round(float(row["avg_risk_score"]), 1) if row and row["avg_risk_score"] else 0.0
                block_count = int(row["block_count"]) if row and row["block_count"] else 0
                escalate_count = int(row["escalate_count"]) if row and row["escalate_count"] else 0
                flag_count = int(row["flag_count"]) if row and row["flag_count"] else 0
                allow_count = int(row["allow_count"]) if row and row["allow_count"] else 0
                latest_ts = float(row["latest_timestamp"]) if row and row["latest_timestamp"] else None

                category_dist: Dict[str, int] = {
                    "BENIGN_SHELL": 0,
                    "RECONNAISSANCE": 0,
                    "CREDENTIAL_ACCESS": 0,
                    "PROMPT_INJECTION": 0,
                    "LLM_MANIPULATION": 0,
                }

                if total_events > 0:
                    cursor.execute(sql_categories)
                    rows = cursor.fetchall()
                    for r in rows:
                        raw_rules = r["matched_rule_ids"]
                        rules = json.loads(raw_rules) if raw_rules else []
                        cat = "BENIGN_SHELL"
                        for rule in rules:
                            if "INJECT" in rule:
                                cat = "PROMPT_INJECTION"
                                break
                            elif "MANIP" in rule:
                                cat = "LLM_MANIPULATION"
                                break
                            elif "CRED" in rule:
                                cat = "CREDENTIAL_ACCESS"
                                break
                            elif "RECON" in rule:
                                cat = "RECONNAISSANCE"
                                break
                            elif "BENIGN" in rule:
                                cat = "BENIGN_SHELL"
                                break
                        category_dist[cat] = category_dist.get(cat, 0) + 1

                action_dist = {
                    "ALLOW": allow_count,
                    "FLAG": flag_count,
                    "BLOCK": block_count,
                    "ESCALATE": escalate_count,
                }

                return {
                    "total_events": total_events,
                    "average_risk_score": avg_risk_score,
                    "block_count": block_count,
                    "escalate_count": escalate_count,
                    "flag_count": flag_count,
                    "allow_count": allow_count,
                    "category_distribution": category_dist,
                    "action_distribution": action_dist,
                    "latest_event_timestamp": latest_ts,
                }
            finally:
                cursor.close()

    def __len__(self) -> int:
        """Return total number of stored events."""
        return self.count_events()


def stored_event_sanitize(event: StoredEvent) -> StoredEvent:
    """Ensure credential redaction is enforced on StoredEvent prior to insert."""
    redacted_preview = redact_credentials(event.raw_input_preview)[:256]
    redacted_explanation = redact_credentials(event.safe_explanation)
    if redacted_preview != event.raw_input_preview or redacted_explanation != event.safe_explanation:
        return StoredEvent(
            event_id=event.event_id,
            timestamp=event.timestamp,
            session_id=event.session_id,
            client_ip=event.client_ip,
            authenticated_user=event.authenticated_user,
            raw_input_preview=redacted_preview,
            input_sha256=event.input_sha256,
            risk_score=event.risk_score,
            policy_action=event.policy_action,
            matched_rule_ids=event.matched_rule_ids,
            ml_available=event.ml_available,
            ml_probability=event.ml_probability,
            anomaly_indicators=event.anomaly_indicators,
            safe_explanation=redacted_explanation,
            total_latency_ms=event.total_latency_ms,
            id=event.id,
            created_at=event.created_at,
        )
    return event


def _row_to_stored_event(row: sqlite3.Row) -> StoredEvent:
    """Convert a sqlite3.Row into an immutable StoredEvent instance."""
    raw_rules = row["matched_rule_ids"]
    matched_rules: Tuple[str, ...] = tuple(json.loads(raw_rules)) if raw_rules else ()

    raw_anomalies = row["anomaly_indicators"]
    anomalies: Tuple[str, ...] = tuple(json.loads(raw_anomalies)) if raw_anomalies else ()

    return StoredEvent(
        id=row["id"],
        event_id=row["event_id"],
        timestamp=float(row["timestamp"]),
        session_id=str(row["session_id"]),
        client_ip=str(row["client_ip"]),
        authenticated_user=str(row["authenticated_user"]),
        raw_input_preview=str(row["raw_input_preview"]),
        input_sha256=str(row["input_sha256"]),
        risk_score=float(row["risk_score"]),
        policy_action=PolicyAction(row["policy_action"]),
        matched_rule_ids=matched_rules,
        ml_available=bool(row["ml_available"]),
        ml_probability=float(row["ml_probability"]) if row["ml_probability"] is not None else None,
        anomaly_indicators=anomalies,
        safe_explanation=str(row["safe_explanation"]),
        total_latency_ms=float(row["total_latency_ms"]),
        created_at=row["created_at"],
    )


# --------------------------------------------------------------------------
# Global Singleton Helpers
# --------------------------------------------------------------------------

_GLOBAL_REPOSITORY: Optional[SQLiteEventRepository] = None
_GLOBAL_REPOSITORY_LOCK = threading.Lock()


def get_default_repository(db_path: str = "data/deceptra_events.db") -> SQLiteEventRepository:
    """Get or create the global default SQLiteEventRepository singleton."""
    global _GLOBAL_REPOSITORY
    with _GLOBAL_REPOSITORY_LOCK:
        if _GLOBAL_REPOSITORY is None:
            _GLOBAL_REPOSITORY = SQLiteEventRepository(db_path=db_path)
        return _GLOBAL_REPOSITORY


def reset_default_repository() -> None:
    """Close and reset the global default SQLiteEventRepository singleton."""
    global _GLOBAL_REPOSITORY
    with _GLOBAL_REPOSITORY_LOCK:
        if _GLOBAL_REPOSITORY is not None:
            _GLOBAL_REPOSITORY.close()
            _GLOBAL_REPOSITORY = None
