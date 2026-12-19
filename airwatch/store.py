"""SQLite storage for alerts, access points and baseline state."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from typing import Any

from .models import AccessPoint, Alert, SEVERITIES

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    source TEXT NOT NULL,
    type TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '{}',
    acknowledged INTEGER NOT NULL DEFAULT 0,
    acked_ts REAL
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_ack ON alerts(acknowledged, severity);

CREATE TABLE IF NOT EXISTS aps (
    bssid TEXT PRIMARY KEY,
    ssid TEXT NOT NULL DEFAULT '',
    security TEXT NOT NULL DEFAULT 'Unknown',
    channel INTEGER,
    last_rssi INTEGER,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    seen_count INTEGER NOT NULL DEFAULT 1,
    known INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_aps_ssid ON aps(ssid);
CREATE INDEX IF NOT EXISTS idx_aps_last_seen ON aps(last_seen DESC);

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def _load_details(raw: Any) -> dict:
    if not raw:
        return {}
    if isinstance(raw, dict):
        return raw
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


class Store:
    """Thread-safe SQLite wrapper. Use path ':memory:' for tests."""

    def __init__(self, path: str) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            parent = os.path.dirname(os.path.abspath(self.path))
            if parent:
                os.makedirs(parent, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False, timeout=15.0)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            if self.path != ":memory:":
                try:
                    self._conn.execute("PRAGMA journal_mode=WAL")
                except sqlite3.DatabaseError:
                    pass
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    # ── alerts ──────────────────────────────────────────────────────────
    def add_alert(self, alert: Alert) -> Alert:
        with self._lock:
            cur = self._conn.execute(
                """INSERT INTO alerts
                   (ts, source, type, severity, title, summary, details, acknowledged)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    float(alert.ts),
                    alert.source,
                    alert.type,
                    alert.severity,
                    alert.title,
                    alert.summary,
                    json.dumps(alert.details or {}, sort_keys=True),
                    1 if alert.acknowledged else 0,
                ),
            )
            self._conn.commit()
            alert.id = int(cur.lastrowid)
        return alert

    def _row_to_alert(self, row: sqlite3.Row) -> Alert:
        return Alert(
            id=int(row["id"]),
            ts=float(row["ts"]),
            source=row["source"],
            type=row["type"],
            severity=row["severity"],
            title=row["title"],
            summary=row["summary"],
            details=_load_details(row["details"]),
            acknowledged=bool(row["acknowledged"]),
            acked_ts=(float(row["acked_ts"]) if row["acked_ts"] is not None else None),
        )

    def list_alerts(
        self,
        limit: int = 100,
        since_id: int | None = None,
        severity: str | None = None,
        unacked_only: bool = False,
    ) -> list[Alert]:
        limit = max(1, min(int(limit or 100), 1000))
        clauses = []
        params: list[Any] = []
        if since_id is not None:
            clauses.append("id > ?")
            params.append(int(since_id))
        if severity:
            clauses.append("severity = ?")
            params.append(str(severity).lower())
        if unacked_only:
            clauses.append("acknowledged = 0")
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = "SELECT * FROM alerts%s ORDER BY id DESC LIMIT ?" % where
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [self._row_to_alert(row) for row in rows]

    def get_alert(self, alert_id: int) -> Alert | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM alerts WHERE id = ?", (int(alert_id),)
            ).fetchone()
        return self._row_to_alert(row) if row else None

    def ack_alert(self, alert_id: int, ts: float | None = None) -> bool:
        when = time.time() if ts is None else float(ts)
        with self._lock:
            cur = self._conn.execute(
                "UPDATE alerts SET acknowledged = 1, acked_ts = ? "
                "WHERE id = ? AND acknowledged = 0",
                (when, int(alert_id)),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def ack_all(self, ts: float | None = None) -> int:
        when = time.time() if ts is None else float(ts)
        with self._lock:
            cur = self._conn.execute(
                "UPDATE alerts SET acknowledged = 1, acked_ts = ? "
                "WHERE acknowledged = 0",
                (when,),
            )
            self._conn.commit()
            return int(cur.rowcount)

    def alert_summary(self) -> dict[str, Any]:
        by_severity = {s: {"total": 0, "unacked": 0} for s in SEVERITIES}
        with self._lock:
            rows = self._conn.execute(
                """SELECT severity, COUNT(*) AS total,
                          SUM(CASE WHEN acknowledged = 0 THEN 1 ELSE 0 END) AS unacked
                   FROM alerts GROUP BY severity"""
            ).fetchall()
            total = self._conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            unacked = self._conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE acknowledged = 0"
            ).fetchone()[0]
            latest = self._conn.execute(
                "SELECT * FROM alerts WHERE acknowledged = 0 "
                "ORDER BY id DESC LIMIT 1"
            ).fetchone()
        for row in rows:
            sev = row["severity"]
            if sev in by_severity:
                by_severity[sev] = {
                    "total": int(row["total"] or 0),
                    "unacked": int(row["unacked"] or 0),
                }
        unacked_attack = sum(
            by_severity[s]["unacked"] for s in ("medium", "high", "critical")
        )
        return {
            "total": int(total or 0),
            "unacked": int(unacked or 0),
            "unacked_attack": int(unacked_attack or 0),
            "by_severity": by_severity,
            "latest_unacked": self._row_to_alert(latest).to_dict() if latest else None,
        }

    def prune_alerts(self, keep: int = 5000) -> int:
        keep = max(100, int(keep))
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM alerts WHERE id NOT IN "
                "(SELECT id FROM alerts ORDER BY id DESC LIMIT ?)",
                (keep,),
            )
            self._conn.commit()
            return int(cur.rowcount or 0)

    # ── access points ───────────────────────────────────────────────────
    def upsert_ap(self, ap: AccessPoint) -> None:
        with self._lock:
            self._conn.execute(
                """INSERT INTO aps
                   (bssid, ssid, security, channel, last_rssi, first_seen,
                    last_seen, seen_count, known)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(bssid) DO UPDATE SET
                     ssid = excluded.ssid,
                     security = excluded.security,
                     channel = excluded.channel,
                     last_rssi = excluded.last_rssi,
                     last_seen = excluded.last_seen,
                     seen_count = excluded.seen_count,
                     known = MAX(aps.known, excluded.known)""",
                (
                    ap.bssid,
                    ap.ssid or "",
                    ap.security or "Unknown",
                    ap.channel,
                    ap.last_rssi,
                    float(ap.first_seen),
                    float(ap.last_seen),
                    int(ap.seen_count),
                    1 if ap.known else 0,
                ),
            )
            self._conn.commit()

    def _row_to_ap(self, row: sqlite3.Row) -> AccessPoint:
        return AccessPoint(
            bssid=row["bssid"],
            ssid=row["ssid"],
            security=row["security"],
            channel=row["channel"],
            first_seen=float(row["first_seen"]),
            last_seen=float(row["last_seen"]),
            known=bool(row["known"]),
            seen_count=int(row["seen_count"] or 0),
            last_rssi=row["last_rssi"],
        )

    def list_aps(self, limit: int | None = 200, known: bool | None = None) -> list[AccessPoint]:
        clauses = []
        params: list[Any] = []
        if known is not None:
            clauses.append("known = ?")
            params.append(1 if known else 0)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = "SELECT * FROM aps%s ORDER BY last_seen DESC" % where
        if limit is not None:
            sql += " LIMIT ?"
            params.append(max(1, int(limit)))
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [self._row_to_ap(row) for row in rows]

    def get_ap(self, bssid: str) -> AccessPoint | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM aps WHERE bssid = ?", (bssid.lower(),)
            ).fetchone()
        return self._row_to_ap(row) if row else None

    def known_bssids_for_ssid(self, ssid: str) -> list[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT bssid FROM aps WHERE known = 1 AND ssid = ?",
                (ssid or "",),
            ).fetchall()
        return [row["bssid"] for row in rows]

    def reset_baseline(self) -> None:
        with self._lock:
            self._conn.execute("UPDATE aps SET known = 0")
            self._conn.execute(
                "DELETE FROM meta WHERE key IN ('baseline_ready', 'baseline_learning_until')"
            )
            self._conn.commit()

    # ── meta ────────────────────────────────────────────────────────────
    def get_meta(self, key: str, default: str | None = None) -> str | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM meta WHERE key = ?", (key,)
            ).fetchone()
        return row["value"] if row else default

    def set_meta(self, key: str, value: Any) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO meta (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, str(value)),
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.commit()
            except Exception:
                pass
            finally:
                try:
                    self._conn.close()
                except Exception:
                    pass

    def __del__(self):
        try:
            self._conn.close()
        except Exception:
            pass
