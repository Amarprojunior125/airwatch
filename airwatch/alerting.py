"""Alert de-duplication and emission."""

from __future__ import annotations

import threading
import time
from typing import Callable

from .attacks import annotate_details
from .models import Alert, SEVERITY_RANK
from .store import Store

DEFAULT_COOLDOWNS = {
    "info": 300.0,
    "low": 120.0,
    "medium": 60.0,
    "high": 30.0,
    "critical": 15.0,
}


class AlertEmitter:
    """Creates alerts, applies per-key cooldowns and stores them."""

    def __init__(
        self,
        store: Store,
        on_alert: Callable[[Alert], None] | None = None,
        clock: Callable[[], float] = time.time,
        cooldowns: dict[str, float] | None = None,
        annotate: Callable[[Alert], None] | None = None,
    ) -> None:
        self.store = store
        self.on_alert = on_alert
        self.annotate = annotate
        self.clock = clock
        self.cooldowns = dict(DEFAULT_COOLDOWNS)
        if cooldowns:
            self.cooldowns.update(cooldowns)
        self._last: dict[str, tuple[float, int]] = {}
        self._lock = threading.RLock()

    def emit(
        self,
        *,
        source: str,
        type: str,
        severity: str,
        title: str,
        summary: str,
        key: str,
        details: dict | None = None,
        ts: float | None = None,
    ) -> Alert | None:
        severity = (severity or "info").lower()
        rank = SEVERITY_RANK.get(severity, 0)
        now = self.clock() if ts is None else float(ts)
        with self._lock:
            previous = self._last.get(key)
            if previous is not None:
                last_ts, last_rank = previous
                cooldown = self.cooldowns.get(severity, 60.0)
                elapsed = now - last_ts
                if 0 <= elapsed < cooldown and rank <= last_rank:
                    return None
            self._last[key] = (now, rank)
            details = dict(details or {})
            annotate_details(type, details)
            alert = Alert(
                ts=now,
                source=source,
                type=type,
                severity=severity,
                title=title,
                summary=summary,
                details=details,
            )
            if self.annotate is not None:
                try:
                    self.annotate(alert)
                except Exception:
                    # AI annotation is optional; it must never stop an alert.
                    pass
            self.store.add_alert(alert)
            if self.on_alert is not None:
                try:
                    self.on_alert(alert)
                except Exception:
                    # Alert delivery must never stop detection.
                    pass
            return alert

    def reset(self) -> None:
        with self._lock:
            self._last.clear()
