"""SQLite-backed store-and-forward FIFO ring buffer for IIoT edge telemetry."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


@dataclass(frozen=True, slots=True)
class BufferedMessage:
    """Represents a persisted telemetry message awaiting broker acknowledgement."""

    id: int
    topic: str
    payload: str
    created_at: str


class StoreAndForwardBuffer:
    """Persistent SQLite FIFO ring buffer for surviving MQTT broker outages.

    Messages are persisted in insertion order (`id ASC`), peeked in batches, and
    deleted only after explicit acknowledgement (`ack_batch`). When the queue
    exceeds `max_messages`, the oldest unacknowledged entries are pruned so local
    edge storage stays bounded.
    """

    def __init__(self, db_path: str | Path, max_messages: int = 10_000) -> None:
        if max_messages < 1:
            raise ValueError("max_messages must be >= 1")

        self.db_path = str(db_path)
        self.max_messages = max_messages
        self._lock = threading.RLock()

        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)

        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._initialize_schema()

    def _initialize_schema(self) -> None:
        with self._lock:
            if self.db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL;")
                self._conn.execute("PRAGMA synchronous=NORMAL;")
            with self._conn:
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS buffered_messages (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        topic TEXT NOT NULL,
                        payload TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    );
                    """
                )

    def enqueue(self, topic: str, payload: str | Mapping[str, Any]) -> int:
        """Persist a message at the tail of the FIFO queue and prune excess rows."""
        if not topic:
            raise ValueError("topic must be a non-empty string")

        serialized_payload = (
            payload
            if isinstance(payload, str)
            else json.dumps(payload, separators=(",", ":"), sort_keys=True)
        )
        created_at = datetime.now(timezone.utc).isoformat()

        with self._lock:
            with self._conn:
                cursor = self._conn.execute(
                    """
                    INSERT INTO buffered_messages (topic, payload, created_at)
                    VALUES (?, ?, ?);
                    """,
                    (topic, serialized_payload, created_at),
                )
                row_id = int(cursor.lastrowid)
                self._prune_excess_locked()
        return row_id

    def _prune_excess_locked(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) AS cnt FROM buffered_messages;").fetchone()
        total = int(row["cnt"]) if row is not None else 0
        excess = total - self.max_messages
        if excess <= 0:
            return 0

        cursor = self._conn.execute(
            """
            DELETE FROM buffered_messages
            WHERE id IN (
                SELECT id FROM buffered_messages
                ORDER BY id ASC
                LIMIT ?
            );
            """,
            (excess,),
        )
        return int(cursor.rowcount)

    def peek_batch(self, limit: int = 50) -> list[BufferedMessage]:
        """Return up to `limit` oldest messages without removing them."""
        if limit <= 0:
            return []

        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, topic, payload, created_at
                FROM buffered_messages
                ORDER BY id ASC
                LIMIT ?;
                """,
                (limit,),
            ).fetchall()

        return [
            BufferedMessage(
                id=int(row["id"]),
                topic=str(row["topic"]),
                payload=str(row["payload"]),
                created_at=str(row["created_at"]),
            )
            for row in rows
        ]

    def ack_batch(self, ids: Sequence[int]) -> int:
        """Delete acknowledged message IDs from the buffer and return deleted count."""
        unique_ids = [int(msg_id) for msg_id in dict.fromkeys(ids)]
        if not unique_ids:
            return 0

        deleted = 0
        chunk_size = 500
        with self._lock:
            with self._conn:
                for start in range(0, len(unique_ids), chunk_size):
                    chunk = unique_ids[start : start + chunk_size]
                    placeholders = ",".join("?" for _ in chunk)
                    cursor = self._conn.execute(
                        f"DELETE FROM buffered_messages WHERE id IN ({placeholders});",
                        chunk,
                    )
                    deleted += int(cursor.rowcount)
        return deleted

    def pending_count(self) -> int:
        """Return the number of unacknowledged messages currently stored."""
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS cnt FROM buffered_messages;").fetchone()
            return int(row["cnt"]) if row is not None else 0

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    def __enter__(self) -> StoreAndForwardBuffer:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
