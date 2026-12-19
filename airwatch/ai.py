"""Very small on-device adaptive controller for Air Watch.

This is not a language model and it does not use the cloud. It is a tiny
online learner and policy controller that:

* builds a coarse radio-place fingerprint from nearby Wi-Fi BSSIDs and
  hashed BLE addresses,
* learns a small set of places and detects when the fingerprint moves to a
  different place,
* changes the Wi-Fi channel-hop speed for moving vs. still use,
* briefly holds the Wi-Fi radio on a suspicious channel after an alert, and
* adds a priority/novelty label to alerts without hiding or suppressing any
  detection.

The fingerprint is only relative. The Pi 4 has no GPS, so "Place 1" is a
label for a radio environment, not a street address or map coordinate.
"""

from __future__ import annotations

import hashlib
import json
import math
import threading
import time
from collections import deque
from typing import Any, Callable

from .config import AIConfig
from .models import (
    Alert,
    BleAdvertisement,
    SEVERITY_RANK,
    WiFiFrame,
)
from .store import Store

PLACES_META_KEY = "ai_places_v1"
MAX_PLACE_TOKENS = 400
MAX_OBSERVATION_TOKENS = 4000


class TinyAIController:
    """Online place learner and scanner policy controller."""

    def __init__(
        self,
        cfg: AIConfig,
        store: Store | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.cfg = cfg
        self.store = store
        self.clock = clock
        self._lock = threading.RLock()
        self._observations: dict[str, deque[tuple[float, int]]] = {}
        self._first_obs: float | None = None
        self._places: dict[int, dict[str, Any]] = {}
        self._next_place_id = 1
        self._active_place_id: int | None = None
        self._motion = "learning"
        self._confidence = 0.0
        self._last_eval: float | None = None
        self._token_count = 0
        self._focus_channel: int | None = None
        self._focus_until = 0.0
        self._last_focus_request: dict[int, float] = {}
        self._rule_seen: dict[str, int] = {}
        self._last_action = "Waiting for radio fingerprint"
        self._last_action_ts: float | None = None
        self._dirty = False
        self._last_persist = 0.0
        self._load_places()

    # ── persistence ─────────────────────────────────────────────────────
    def _load_places(self) -> None:
        if self.store is None:
            return
        try:
            raw = self.store.get_meta(PLACES_META_KEY)
        except Exception:
            return
        if not raw:
            return
        try:
            data = json.loads(raw)
        except (TypeError, ValueError):
            return
        if not isinstance(data, dict):
            return
        raw_places = data.get("places")
        if not isinstance(raw_places, list):
            return
        loaded: dict[int, dict[str, Any]] = {}
        for item in raw_places[: max(1, int(self.cfg.max_places))]:
            if not isinstance(item, dict):
                continue
            try:
                place_id = int(item.get("id"))
            except (TypeError, ValueError):
                continue
            if place_id <= 0:
                continue
            raw_tokens = item.get("tokens")
            if not isinstance(raw_tokens, dict):
                continue
            tokens: dict[str, float] = {}
            for token, rssi in raw_tokens.items():
                if not isinstance(token, str):
                    continue
                try:
                    value = float(rssi)
                except (TypeError, ValueError):
                    continue
                if math.isfinite(value):
                    tokens[token] = value
                if len(tokens) >= MAX_PLACE_TOKENS:
                    break
            if not tokens:
                continue
            try:
                last_seen = float(item.get("last_seen") or 0.0)
            except (TypeError, ValueError):
                last_seen = 0.0
            loaded[place_id] = {
                "id": place_id,
                "tokens": tokens,
                "last_seen": last_seen,
            }
        if loaded:
            self._places = loaded
            self._next_place_id = max(
                int(data.get("next_id") or 1), max(loaded) + 1
            )
            self._last_action = "Loaded %d known place(s)" % len(loaded)

    def _save_places(self, now: float) -> None:
        if self.store is None:
            return
        payload = {
            "places": [
                {
                    "id": int(place_id),
                    "tokens": {k: round(float(v), 1) for k, v in place["tokens"].items()},
                    "last_seen": float(place["last_seen"]),
                }
                for place_id, place in sorted(self._places.items())
            ],
            "next_id": int(self._next_place_id),
        }
        try:
            self.store.set_meta(
                PLACES_META_KEY, json.dumps(payload, separators=(",", ":"))
            )
            self._dirty = False
            self._last_persist = now
        except Exception:
            # Learning must never stop because storage is temporarily busy.
            pass

    # ── observations ────────────────────────────────────────────────────
    def observe_wifi(self, frame: WiFiFrame) -> None:
        if not self.cfg.enabled:
            return
        if frame.frame_type != 0 or frame.subtype not in (5, 8):
            return
        bssid = (frame.bssid or frame.addr2 or "").lower()
        if not bssid or bssid == "ff:ff:ff:ff:ff:ff":
            return
        rssi = frame.rssi if frame.rssi is not None else -70
        self._observe("w:" + bssid, rssi, frame.ts)

    def observe_ble(self, ad: BleAdvertisement) -> None:
        if not self.cfg.enabled:
            return
        address = (ad.address or "").lower()
        if not address or address == "unknown":
            return
        digest = hashlib.sha1(address.encode("utf-8")).hexdigest()[:12]
        rssi = ad.rssi if ad.rssi is not None else -70
        self._observe("b:" + digest, rssi, ad.ts)

    def _observe(self, token: str, rssi: int, ts: float | None) -> None:
        with self._lock:
            now = self.clock() if ts is None else float(ts)
            bucket = self._observations.get(token)
            if bucket is None:
                bucket = deque(maxlen=8)
                self._observations[token] = bucket
            bucket.append((now, int(rssi)))
            if self._first_obs is None or now < self._first_obs:
                self._first_obs = now
            if len(self._observations) > MAX_OBSERVATION_TOKENS:
                self._trim_observations(self.clock())
                if len(self._observations) > MAX_OBSERVATION_TOKENS:
                    newest = sorted(
                        self._observations,
                        key=lambda key: self._observations[key][-1][0],
                    )
                    for key in newest[: len(newest) // 2]:
                        self._observations.pop(key, None)

    def _trim_observations(self, now: float) -> None:
        cutoff = now - self.cfg.sample_seconds
        for token in list(self._observations):
            bucket = self._observations[token]
            while bucket and bucket[0][0] < cutoff:
                bucket.popleft()
            if not bucket:
                self._observations.pop(token, None)

    def _fingerprint(self) -> dict[str, float]:
        current: dict[str, float] = {}
        for token, bucket in self._observations.items():
            if not bucket:
                continue
            current[token] = sum(rssi for _, rssi in bucket) / len(bucket)
        return current

    # ── place learning ──────────────────────────────────────────────────
    @staticmethod
    def _similarity(a: dict[str, float], b: dict[str, float]) -> float:
        if not a or not b:
            return 0.0
        common = len(a.keys() & b.keys())
        return common / math.sqrt(len(a) * len(b))

    def _place_label(self, place_id: int | None) -> str:
        return "Place %d" % place_id if place_id is not None else "Unknown"

    def _allocate_place(self, now: float, current: dict[str, float]) -> int:
        if len(self._places) >= max(1, int(self.cfg.max_places)):
            victim = min(self._places, key=lambda pid: self._places[pid]["last_seen"])
            self._places.pop(victim, None)
            if self._active_place_id == victim:
                self._active_place_id = None
        place_id = self._next_place_id
        self._next_place_id += 1
        tokens = dict(list(current.items())[:MAX_PLACE_TOKENS])
        self._places[place_id] = {
            "id": place_id,
            "tokens": tokens,
            "last_seen": now,
        }
        return place_id

    def _evaluate(self, now: float) -> None:
        self._last_eval = now
        current = self._fingerprint()
        self._token_count = len(current)
        if not current:
            if self._motion != "learning":
                self._motion = "unknown"
            self._confidence = 0.0
            self._last_action = "No Wi-Fi/BLE landmarks in range"
            self._last_action_ts = now
            return

        best_id: int | None = None
        best_score = 0.0
        for place_id, place in self._places.items():
            score = self._similarity(current, place["tokens"])
            if score > best_score:
                best_id = place_id
                best_score = score

        previous = self._active_place_id
        if best_id is not None and best_score >= self.cfg.place_similarity:
            place = self._places[best_id]
            for token, rssi in current.items():
                old = place["tokens"].get(token)
                place["tokens"][token] = (
                    float(rssi) if old is None else float(old * 0.65 + rssi * 0.35)
                )
                while len(place["tokens"]) > MAX_PLACE_TOKENS:
                    # Bound memory if a place sees a very busy area over time.
                    oldest = next(iter(place["tokens"]))
                    if oldest == token:
                        break
                    place["tokens"].pop(oldest, None)
            place["last_seen"] = now
            self._active_place_id = best_id
            self._confidence = best_score
            if previous is not None and previous != best_id:
                self._motion = "moving"
                self._last_action = "Moved to %s" % self._place_label(best_id)
                self._last_action_ts = now
            else:
                self._motion = "stationary"
                if previous is None:
                    self._last_action = "At %s" % self._place_label(best_id)
                    self._last_action_ts = now
            self._dirty = True
            return

        is_first_place = not self._places
        new_id = self._allocate_place(now, current)
        self._active_place_id = new_id
        self._confidence = best_score
        self._motion = "stationary" if is_first_place else "moving"
        action = (
            "Learned %s" if is_first_place else "New place: %s"
        ) % self._place_label(new_id)
        self._last_action = action
        self._last_action_ts = now
        self._dirty = True

    # ── control ─────────────────────────────────────────────────────────
    def tick(self, now: float | None = None) -> dict[str, Any]:
        """Advance evaluation and return the current AI snapshot/policy."""
        now = self.clock() if now is None else float(now)
        with self._lock:
            self._trim_observations(now)
            if self._first_obs is not None and (now - self._first_obs) >= self.cfg.sample_seconds:
                if self._last_eval is None or (now - self._last_eval) >= self.cfg.evaluate_seconds:
                    self._evaluate(now)
            if self._focus_channel is not None and now >= self._focus_until:
                self._focus_channel = None
                self._focus_until = 0.0
            if self._dirty and (now - self._last_persist) >= 30.0:
                self._save_places(now)
            return self._snapshot_locked(now)

    def _score_alert(self, alert: Alert, now: float) -> dict[str, Any]:
        place_id = self._active_place_id
        place_key = str(place_id) if place_id is not None else "none"
        rule_key = "%s@%s" % (alert.type, place_key)
        seen = int(self._rule_seen.get(rule_key, 0))
        self._rule_seen[rule_key] = seen + 1
        if seen == 0:
            novelty = "new"
        elif seen < self.cfg.rule_novelty_count:
            novelty = "rare"
        else:
            novelty = "common"
        severity_base = SEVERITY_RANK.get(alert.severity, 0) / 4.0
        novelty_bonus = {"new": 0.30, "rare": 0.18, "common": 0.04}[novelty]
        motion_bonus = 0.12 if self._motion == "moving" else 0.0
        priority = round(min(1.0, 0.58 * severity_base + novelty_bonus + motion_bonus), 2)
        return {
            "place_id": place_id,
            "place": self._place_label(place_id),
            "place_confidence": round(self._confidence, 2),
            "motion": self._motion,
            "novelty": novelty,
            "seen_at_place": seen,
            "priority": priority,
            "note": "Priority ranks alerts only; it never suppresses them.",
        }

    def annotate_alert(self, alert: Alert) -> dict[str, Any]:
        """Attach AI context to an alert before it is stored."""
        if not isinstance(alert.details, dict):
            alert.details = {}
        with self._lock:
            info = self._score_alert(alert, self.clock())
            alert.details["ai"] = info
            return info

    def on_alert(self, alert: Alert) -> dict[str, Any]:
        """Return a scanner action for an alert (currently channel focus)."""
        with self._lock:
            now = self.clock()
            if not isinstance(alert.details, dict):
                alert.details = {}
            if "ai" not in alert.details:
                alert.details["ai"] = self._score_alert(alert, now)
            channel = alert.details.get("channel")
            if (
                channel is None
                or SEVERITY_RANK.get(alert.severity, 0) < SEVERITY_RANK["medium"]
                or self.cfg.focus_seconds <= 0
            ):
                return {}
            try:
                ch = int(channel)
            except (TypeError, ValueError):
                return {}
            if not (1 <= ch <= 177):
                return {}
            last = self._last_focus_request.get(ch, -1e9)
            same_channel = self._focus_channel == ch
            changed_channel = (not same_channel) and (now - last) >= 1.0
            cooled_down = (now - last) >= self.cfg.focus_cooldown_seconds
            if not (cooled_down or changed_channel):
                return {}
            self._focus_channel = ch
            self._focus_until = now + self.cfg.focus_seconds
            self._last_focus_request[ch] = now
            self._last_action = "Focus ch %d (%s)" % (ch, alert.type)
            self._last_action_ts = now
            return {"focus_channel": ch, "focus_until": self._focus_until}

    def reset_places(self) -> None:
        """Forget all learned places and start learning again."""
        with self._lock:
            now = self.clock()
            self._places.clear()
            self._next_place_id = 1
            self._active_place_id = None
            self._motion = "learning"
            self._confidence = 0.0
            self._rule_seen.clear()
            self._observations.clear()
            self._first_obs = None
            self._last_eval = None
            self._token_count = 0
            self._focus_channel = None
            self._focus_until = 0.0
            self._last_action = "Places cleared; learning again"
            self._last_action_ts = now
            self._dirty = False
            self._save_places(now)

    def _snapshot_locked(self, now: float) -> dict[str, Any]:
        focus_active = (
            self._focus_channel
            if self._focus_channel is not None and now < self._focus_until
            else None
        )
        remaining = max(0.0, self._focus_until - now) if focus_active is not None else 0.0
        hop_ms = (
            self.cfg.moving_hop_interval_ms
            if self._motion == "moving"
            else self.cfg.stationary_hop_interval_ms
        )
        return {
            "enabled": bool(self.cfg.enabled),
            "mode": self._motion,
            "place_id": self._active_place_id,
            "place": self._place_label(self._active_place_id),
            "places_known": len(self._places),
            "confidence": round(self._confidence, 2),
            "fingerprint_tokens": self._token_count,
            "last_action": self._last_action,
            "last_action_ts": self._last_action_ts,
            "positioning": "Wi-Fi/BLE radio fingerprint only; no GPS",
            "policy": {
                "hop_interval_ms": hop_ms,
                "focus_channel": focus_active,
                "focus_until": self._focus_until if focus_active is not None else 0.0,
                "focus_remaining_seconds": round(remaining, 2),
            },
        }

    def flush(self, now: float | None = None) -> None:
        """Persist learned places (called during clean shutdown)."""
        now = self.clock() if now is None else float(now)
        with self._lock:
            self._save_places(now)

    def snapshot(self, now: float | None = None) -> dict[str, Any]:
        now = self.clock() if now is None else float(now)
        with self._lock:
            return self._snapshot_locked(now)
