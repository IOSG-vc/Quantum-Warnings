"""SQLite state: cursors, dedupe keys, the alert log and source health."""

from __future__ import annotations

import json
import os
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS seen (ns TEXT NOT NULL, item TEXT NOT NULL, ts REAL NOT NULL, PRIMARY KEY (ns, item));
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL, severity TEXT NOT NULL, trigger TEXT NOT NULL,
    title TEXT NOT NULL, body TEXT NOT NULL, source TEXT NOT NULL,
    key TEXT NOT NULL, url TEXT, delivered INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS alerts_ts ON alerts (ts);
CREATE TABLE IF NOT EXISTS health (
    name TEXT PRIMARY KEY, last_ok REAL, last_error TEXT, last_error_ts REAL,
    failures INTEGER NOT NULL DEFAULT 0, alerted INTEGER NOT NULL DEFAULT 0
);
"""


class Store:
    def __init__(self, path: str):
        if path != ":memory:":
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)

    def close(self) -> None:
        self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.db.close()

    # key/value
    def get(self, key: str, default=None):
        row = self.db.execute("SELECT value FROM kv WHERE key = ?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def set(self, key: str, value) -> None:
        self.db.execute("INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)", (key, json.dumps(value)))
        self.db.commit()

    # dedupe
    def seen(self, ns: str, item: str) -> bool:
        return self.db.execute("SELECT 1 FROM seen WHERE ns = ? AND item = ?", (ns, item)).fetchone() is not None

    def mark_seen(self, ns: str, item: str) -> bool:
        """Mark an item seen. Returns True if it was new."""
        cur = self.db.execute("INSERT OR IGNORE INTO seen (ns, item, ts) VALUES (?, ?, ?)", (ns, item, time.time()))
        self.db.commit()
        return cur.rowcount == 1

    def prune_seen(self, older_than_days: int = 180) -> None:
        self.db.execute("DELETE FROM seen WHERE ts < ?", (time.time() - older_than_days * 86400,))
        self.db.commit()

    # alerts
    def add_alert(self, a, delivered: bool) -> None:
        self.db.execute(
            "INSERT INTO alerts (ts, severity, trigger, title, body, source, key, url, delivered) VALUES (?,?,?,?,?,?,?,?,?)",
            (a.ts, a.severity, a.trigger, a.title, a.body, a.source, a.key, a.url, int(delivered)),
        )
        self.db.commit()

    def alerts_since(self, ts: float) -> list[sqlite3.Row]:
        self.db.row_factory = sqlite3.Row
        try:
            return self.db.execute("SELECT * FROM alerts WHERE ts >= ? ORDER BY ts", (ts,)).fetchall()
        finally:
            self.db.row_factory = None

    def alerts_after(self, alert_id: int) -> list[sqlite3.Row]:
        self.db.row_factory = sqlite3.Row
        try:
            return self.db.execute("SELECT * FROM alerts WHERE id > ? ORDER BY id", (alert_id,)).fetchall()
        finally:
            self.db.row_factory = None

    def max_alert_id(self) -> int:
        return self.db.execute("SELECT COALESCE(MAX(id), 0) FROM alerts").fetchone()[0]

    # health
    def health_ok(self, name: str) -> tuple[int, bool]:
        """Record success. Returns (previous failure count, whether a failure alert had been sent)."""
        row = self.db.execute("SELECT failures, alerted FROM health WHERE name = ?", (name,)).fetchone()
        self.db.execute(
            "INSERT INTO health (name, last_ok, failures, alerted) VALUES (?, ?, 0, 0) "
            "ON CONFLICT(name) DO UPDATE SET last_ok = excluded.last_ok, failures = 0, alerted = 0",
            (name, time.time()),
        )
        self.db.commit()
        return (row[0], bool(row[1])) if row else (0, False)

    def health_fail(self, name: str, error: str) -> int:
        self.db.execute(
            "INSERT INTO health (name, last_error, last_error_ts, failures) VALUES (?, ?, ?, 1) "
            "ON CONFLICT(name) DO UPDATE SET last_error = excluded.last_error, "
            "last_error_ts = excluded.last_error_ts, failures = failures + 1",
            (name, error[:500], time.time()),
        )
        self.db.commit()
        return self.db.execute("SELECT failures FROM health WHERE name = ?", (name,)).fetchone()[0]

    def health_mark_alerted(self, name: str) -> None:
        self.db.execute("UPDATE health SET alerted = 1 WHERE name = ?", (name,))
        self.db.commit()

    def health_all(self) -> list[tuple]:
        return self.db.execute(
            "SELECT name, last_ok, last_error, last_error_ts, failures FROM health ORDER BY name"
        ).fetchall()
