"""Wi-Fi attack and anomaly detector.

The detector is passive. It never sends frames and never stores data payloads.
"""

from __future__ import annotations

import time
from collections import Counter, deque
from typing import Callable

from ..alerting import AlertEmitter
from ..config import WiFiConfig
from ..models import AccessPoint, Alert, WiFiFrame
from ..store import Store
from ..util import is_broadcast, is_group


class WiFiDetector:
    def __init__(
        self,
        cfg: WiFiConfig,
        store: Store,
        emitter: AlertEmitter,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.cfg = cfg
        self.store = store
        self.emitter = emitter
        self.clock = clock
        maxlen = max(100, int(cfg.max_window_events))
        self._deauth: deque = deque(maxlen=maxlen)
        self._disassoc: deque = deque(maxlen=maxlen)
        self._auth: deque = deque(maxlen=maxlen)
        self._assoc: deque = deque(maxlen=maxlen)
        self._probe_req: deque = deque(maxlen=maxlen)
        self._probe_resp: deque = deque(maxlen=maxlen)
        self._control: deque = deque(maxlen=maxlen)
        self._rts: deque = deque(maxlen=maxlen)
        self._action: deque = deque(maxlen=maxlen)
        self._frag: deque = deque(maxlen=maxlen)
        self._mgmt: deque = deque(maxlen=maxlen)
        self._auth_anom: deque = deque(maxlen=maxlen)
        self._beacon_events: deque = deque(maxlen=maxlen)
        self._ssid_events: dict[str, deque] = {}
        self._probe_resp_events: dict[str, deque] = {}
        self._aps: dict[str, AccessPoint] = {
            ap.bssid: ap for ap in store.list_aps(limit=None)
        }
        self._aps_saved: dict[str, float] = {}
        self._baseline_ready = store.get_meta("baseline_ready") == "1"
        try:
            self._learning_until = float(store.get_meta("baseline_learning_until") or 0)
        except (TypeError, ValueError):
            self._learning_until = 0.0
        self._learning_started = 0.0
        self.stats = {
            "frames_total": 0,
            "management": 0,
            "control": 0,
            "data": 0,
            "other": 0,
            "beacons": 0,
            "probe_requests": 0,
            "probe_responses": 0,
            "deauth": 0,
            "disassoc": 0,
            "auth": 0,
            "assoc": 0,
            "action": 0,
            "last_frame_ts": None,
            "last_mgmt_ts": None,
        }
        now = self.clock()
        if not self._baseline_ready and self._learning_until > now:
            self._learning_started = now
        elif not self._baseline_ready:
            if cfg.baseline_learn_seconds > 0:
                self.start_learning(cfg.baseline_learn_seconds)
            else:
                self._baseline_ready = True
                store.set_meta("baseline_ready", "1")
        elif self._learning_until and self._learning_until <= now:
            self._finish_learning()

    # ── baseline ────────────────────────────────────────────────────────
    def start_learning(self, seconds: float | None = None) -> float:
        secs = float(self.cfg.baseline_learn_seconds if seconds is None else seconds)
        now = self.clock()
        self._learning_started = now
        if secs <= 0:
            self._finish_learning()
            return 0.0
        self._learning_until = now + secs
        self._baseline_ready = False
        self.store.set_meta("baseline_ready", "0")
        self.store.set_meta("baseline_learning_until", self._learning_until)
        return self._learning_until

    def _finish_learning(self) -> None:
        self._learning_until = 0.0
        self._baseline_ready = True
        self.store.set_meta("baseline_learning_until", "0")
        self.store.set_meta("baseline_ready", "1")

    def _check_learning(self, now: float) -> bool:
        if self._learning_until and now >= self._learning_until:
            self._finish_learning()
        return now < self._learning_until

    def mark_known(self, bssid: str, ssid: str, security: str = "WPA2",
                   channel: int | None = 6, ts: float | None = None) -> None:
        now = self.clock() if ts is None else float(ts)
        bssid = bssid.lower()
        ap = self._aps.get(bssid)
        if ap is None:
            ap = AccessPoint(
                bssid=bssid, ssid=ssid, security=security, channel=channel,
                first_seen=now, last_seen=now, known=True, seen_count=1,
            )
        else:
            ap.ssid = ssid
            ap.security = security
            ap.channel = channel
            ap.known = True
            ap.last_seen = now
        self._aps[bssid] = ap
        self.store.upsert_ap(ap)
        self._aps_saved[bssid] = now

    # ── main entry ──────────────────────────────────────────────────────
    def handle_frame(self, frame: WiFiFrame) -> None:
        now = frame.ts if frame.ts is not None else self.clock()
        self.stats["frames_total"] += 1
        self.stats["last_frame_ts"] = now
        if frame.frame_type == 0:
            self.stats["management"] += 1
            self.stats["last_mgmt_ts"] = now
        elif frame.frame_type == 1:
            self.stats["control"] += 1
        elif frame.frame_type == 2:
            self.stats["data"] += 1
        else:
            self.stats["other"] += 1

        if frame.is_ctrl:
            self._handle_control(frame, now)
            return
        if not frame.is_mgmt:
            return
        self._check_mgmt_activity(frame, now)
        subtype = frame.subtype
        if subtype == 8:
            self.stats["beacons"] += 1
            self._handle_beacon(frame, now)
            self._check_beacon_flood(frame, now)
        elif subtype == 5:
            self.stats["probe_responses"] += 1
            self._handle_probe_response(frame, now)
        elif subtype == 4:
            self.stats["probe_requests"] += 1
            self._handle_probe_request(frame, now)
        elif subtype == 12:
            self.stats["deauth"] += 1
            self._handle_deauth(frame, now)
        elif subtype == 10:
            self.stats["disassoc"] += 1
            self._handle_disassoc(frame, now)
        elif subtype == 11:
            self.stats["auth"] += 1
            self._handle_auth(frame, now)
        elif subtype in (0, 2):
            self.stats["assoc"] += 1
            self._handle_assoc(frame, now)
        elif subtype in (13, 14):
            self.stats["action"] += 1
            self._handle_action(frame, now)

    # ── helpers ─────────────────────────────────────────────────────────
    def _emit(self, **kwargs) -> Alert | None:
        return self.emitter.emit(source="wifi", **kwargs)

    @staticmethod
    def _prune(events: deque, cutoff: float) -> None:
        while events and events[0][0] < cutoff:
            events.popleft()

    def _handle_control(self, frame: WiFiFrame, now: float) -> None:
        if not self.cfg.emit_control_flood:
            return
        self._control.append((now,))
        self._prune(self._control, now - self.cfg.control_window_seconds)
        if len(self._control) >= self.cfg.control_alert_count:
            self._emit(
                type="wifi_control_flood",
                severity="medium",
                title="Wi-Fi control frame flood",
                summary="%d control frames in %.0fs. Possible wireless interference or DoS."
                % (len(self._control), self.cfg.control_window_seconds),
                key="wifi_control_flood",
                details={
                    "count": len(self._control),
                    "window_seconds": self.cfg.control_window_seconds,
                },
                ts=now,
            )
        # RTS frames are subtype 11. A flood of RTS is a classic virtual-carrier
        # jamming / DoS pattern and is easier to flag as its own attack type.
        if frame.subtype == 11:
            self._rts.append((now, frame.addr2))
            self._prune(self._rts, now - self.cfg.rts_window_seconds)
            count = len(self._rts)
            if count >= self.cfg.rts_alert_count:
                severity = "high" if count >= self.cfg.rts_high_count else "medium"
                self._emit(
                    type="wifi_rts_flood",
                    severity=severity,
                    title="Wi-Fi RTS frame flood",
                    summary="%d RTS frames in %.0fs from %d source(s). Possible channel jamming."
                    % (count, self.cfg.rts_window_seconds,
                       len({e[1] for e in self._rts if e[1]})),
                    key="wifi_rts_flood",
                    details={
                        "count": count,
                        "window_seconds": self.cfg.rts_window_seconds,
                        "unique_sources": len({e[1] for e in self._rts if e[1]}),
                        "sources": Counter(e[1] for e in self._rts if e[1]).most_common(5),
                        "channel": frame.channel,
                    },
                    ts=now,
                )

    def _check_mgmt_activity(self, frame: WiFiFrame, now: float) -> None:
        # General management frame flood.
        self._mgmt.append((now, frame.addr2))
        self._prune(self._mgmt, now - self.cfg.mgmt_window_seconds)
        count = len(self._mgmt)
        if count >= self.cfg.mgmt_alert_count:
            severity = "high" if count >= self.cfg.mgmt_high_count else "medium"
            self._emit(
                type="wifi_mgmt_flood",
                severity=severity,
                title="Wi-Fi management frame flood",
                summary="%d management frames in %.0fs from %d source(s)."
                % (count, self.cfg.mgmt_window_seconds,
                   len({e[1] for e in self._mgmt if e[1]})),
                key="wifi_mgmt_flood",
                details={
                    "count": count,
                    "window_seconds": self.cfg.mgmt_window_seconds,
                    "unique_sources": len({e[1] for e in self._mgmt if e[1]}),
                    "sources": Counter(e[1] for e in self._mgmt if e[1]).most_common(5),
                },
                ts=now,
            )
        # Fragmented management frames (More Fragments flag or fragment > 0).
        # FragAttacks-style tools often use fragmented management frames.
        if (frame.flags & 0x04) or frame.fragment:
            self._frag.append((now, frame.addr2, frame.fragment))
            self._prune(self._frag, now - self.cfg.frag_window_seconds)
            frag_count = len(self._frag)
            if frag_count >= self.cfg.frag_alert_count:
                severity = "high" if frag_count >= self.cfg.frag_high_count else "medium"
                self._emit(
                    type="wifi_fragmented_mgmt",
                    severity=severity,
                    title="Fragmented Wi-Fi management frames",
                    summary="%d fragmented management frames in %.0fs from %d source(s)."
                    % (frag_count, self.cfg.frag_window_seconds,
                       len({e[1] for e in self._frag if e[1]})),
                    key="wifi_fragmented_mgmt",
                    details={
                        "count": frag_count,
                        "window_seconds": self.cfg.frag_window_seconds,
                        "unique_sources": len({e[1] for e in self._frag if e[1]}),
                        "sources": Counter(e[1] for e in self._frag if e[1]).most_common(5),
                        "last_fragment": frame.fragment,
                        "channel": frame.channel,
                    },
                    ts=now,
                )

    def _handle_action(self, frame: WiFiFrame, now: float) -> None:
        self._action.append((now, frame.addr2, frame.category))
        self._prune(self._action, now - self.cfg.action_window_seconds)
        count = len(self._action)
        if count < self.cfg.action_alert_count:
            return
        severity = "high" if count >= self.cfg.action_high_count else "medium"
        categories = Counter(e[2] for e in self._action if e[2] is not None)
        self._emit(
            type="wifi_action_flood",
            severity=severity,
            title="Wi-Fi action frame flood",
            summary="%d action frames in %.0fs from %d source(s)."
            % (count, self.cfg.action_window_seconds,
               len({e[1] for e in self._action if e[1]})),
            key="wifi_action_flood",
            details={
                "count": count,
                "window_seconds": self.cfg.action_window_seconds,
                "unique_sources": len({e[1] for e in self._action if e[1]}),
                "sources": Counter(e[1] for e in self._action if e[1]).most_common(5),
                "categories": dict(categories),
                "channel": frame.channel,
                "rssi": frame.rssi,
            },
            ts=now,
        )

    def _handle_deauth(self, frame: WiFiFrame, now: float) -> None:
        entry = (now, frame.addr2, frame.addr1, frame.bssid, frame.reason_code)
        self._deauth.append(entry)
        self._prune(self._deauth, now - self.cfg.deauth_window_seconds)
        count = len(self._deauth)
        broadcast_count = sum(1 for e in self._deauth if is_broadcast(e[2]))
        is_bcast = frame.is_broadcast_dest

        if broadcast_count and is_bcast:
            self._emit(
                type="wifi_deauth_broadcast",
                severity="high",
                title="Broadcast deauth frame detected",
                summary="A deauth frame was sent to all stations from %s." % (frame.addr2 or "unknown"),
                key="wifi_deauth_broadcast",
                details={
                    "source": frame.addr2,
                    "target": frame.addr1,
                    "bssid": frame.bssid,
                    "reason": frame.reason_code,
                    "reason_text": frame.reason_text,
                    "rssi": frame.rssi,
                    "channel": frame.channel,
                },
                ts=now,
            )

        # A single source that deauths several different targets in the window is
        # a stronger sign of a spoofed deauth attack than a client leaving.
        targets_by_source: dict[str, set[str]] = {}
        for entry in self._deauth:
            if entry[1] and entry[2]:
                targets_by_source.setdefault(entry[1], set()).add(entry[2])
        for src, src_targets in targets_by_source.items():
            if len(src_targets) >= self.cfg.deauth_spoof_targets:
                self._emit(
                    type="wifi_deauth_spoof",
                    severity="high",
                    title="Possible spoofed deauth source",
                    summary="%s sent deauth frames to %d different targets in %.0fs."
                    % (src, len(src_targets), self.cfg.deauth_window_seconds),
                    key="wifi_deauth_spoof:%s" % src,
                    details={
                        "source": src,
                        "unique_targets": len(src_targets),
                        "targets": sorted(src_targets)[:10],
                        "window_seconds": self.cfg.deauth_window_seconds,
                        "reason_code": frame.reason_code,
                        "reason_text": frame.reason_text,
                        "bssid": frame.bssid,
                        "channel": frame.channel,
                        "rssi": frame.rssi,
                    },
                    ts=now,
                )

        severity = None
        if count >= self.cfg.deauth_high_count:
            severity = "critical"
            title = "Wi-Fi deauth flood"
        elif count >= self.cfg.deauth_alert_count:
            severity = "high"
            title = "Wi-Fi deauth burst"
        if severity is None:
            return
        sources = Counter(e[1] for e in self._deauth if e[1])
        targets = Counter(e[2] for e in self._deauth if e[2])
        reasons = sorted({e[4] for e in self._deauth if e[4] is not None})
        self._emit(
            type="wifi_deauth",
            severity=severity,
            title=title,
            summary="%d deauth frames in %.0fs from %d source(s)."
            % (count, self.cfg.deauth_window_seconds, len(sources)),
            key="wifi_deauth",
            details={
                "count": count,
                "window_seconds": self.cfg.deauth_window_seconds,
                "unique_sources": len(sources),
                "unique_targets": len(targets),
                "sources": sources.most_common(5),
                "targets": targets.most_common(5),
                "broadcast_count": broadcast_count,
                "reason_codes": reasons,
                "recent": [
                    {"ts": e[0], "source": e[1], "target": e[2], "bssid": e[3], "reason": e[4]}
                    for e in list(self._deauth)[-5:]
                ],
            },
            ts=now,
        )

    def _handle_disassoc(self, frame: WiFiFrame, now: float) -> None:
        self._disassoc.append((now, frame.addr2, frame.addr1, frame.bssid, frame.reason_code))
        self._prune(self._disassoc, now - self.cfg.disassoc_window_seconds)
        if frame.is_broadcast_dest:
            self._emit(
                type="wifi_disassoc_broadcast",
                severity="high",
                title="Broadcast disassociation frame detected",
                summary="A disassociation frame was sent to all stations from %s."
                % (frame.addr2 or "unknown"),
                key="wifi_disassoc_broadcast",
                details={
                    "source": frame.addr2,
                    "target": frame.addr1,
                    "bssid": frame.bssid,
                    "reason": frame.reason_code,
                    "reason_text": frame.reason_text,
                    "rssi": frame.rssi,
                    "channel": frame.channel,
                },
                ts=now,
            )
        count = len(self._disassoc)
        if count < self.cfg.disassoc_alert_count:
            return
        severity = "critical" if count >= self.cfg.disassoc_high_count else "high"
        sources = Counter(e[1] for e in self._disassoc if e[1])
        self._emit(
            type="wifi_disassoc",
            severity=severity,
            title="Wi-Fi disassociation flood",
            summary="%d disassociation frames in %.0fs from %d source(s)."
            % (count, self.cfg.disassoc_window_seconds, len(sources)),
            key="wifi_disassoc",
            details={
                "count": count,
                "window_seconds": self.cfg.disassoc_window_seconds,
                "unique_sources": len(sources),
                "sources": sources.most_common(5),
                "reason_codes": sorted({e[4] for e in self._disassoc if e[4] is not None}),
            },
            ts=now,
        )

    def _handle_auth(self, frame: WiFiFrame, now: float) -> None:
        alg = frame.extra.get("auth_alg") if isinstance(frame.extra, dict) else None
        anomalous = (
            (frame.auth_seq is not None and frame.auth_seq > 4)
            or (alg is not None and alg not in (0, 1, 3))
        )
        if anomalous:
            self._auth_anom.append((now, frame.addr2, frame.auth_seq, alg))
            self._prune(self._auth_anom, now - self.cfg.auth_window_seconds)
            anom_count = len(self._auth_anom)
            if anom_count >= self.cfg.auth_alert_count:
                self._emit(
                    type="wifi_auth_anomaly",
                    severity="medium",
                    title="Abnormal Wi-Fi authentication frames",
                    summary="%d authentication frames with unusual algorithm or sequence in %.0fs."
                    % (anom_count, self.cfg.auth_window_seconds),
                    key="wifi_auth_anomaly",
                    details={
                        "count": anom_count,
                        "window_seconds": self.cfg.auth_window_seconds,
                        "unique_sources": len({e[1] for e in self._auth_anom if e[1]}),
                        "sources": Counter(e[1] for e in self._auth_anom if e[1]).most_common(5),
                        "last_auth_alg": alg,
                        "last_auth_seq": frame.auth_seq,
                        "channel": frame.channel,
                    },
                    ts=now,
                )
        # Count authentication requests, not responses.
        if frame.auth_seq not in (None, 1):
            return
        self._auth.append((now, frame.addr2, frame.bssid))
        self._prune(self._auth, now - self.cfg.auth_window_seconds)
        count = len(self._auth)
        if count < self.cfg.auth_alert_count:
            return
        unique_sources = len({e[1] for e in self._auth if e[1]})
        severity = "critical" if count >= self.cfg.auth_high_count else "high"
        self._emit(
            type="wifi_auth_flood",
            severity=severity,
            title="Wi-Fi authentication flood",
            summary="%d auth requests in %.0fs from %d source(s). Possible association flood attack."
            % (count, self.cfg.auth_window_seconds, unique_sources),
            key="wifi_auth_flood",
            details={
                "count": count,
                "window_seconds": self.cfg.auth_window_seconds,
                "unique_sources": unique_sources,
                "sources": Counter(e[1] for e in self._auth if e[1]).most_common(5),
            },
            ts=now,
        )

    def _handle_assoc(self, frame: WiFiFrame, now: float) -> None:
        self._assoc.append((now, frame.addr2, frame.bssid, frame.subtype))
        self._prune(self._assoc, now - self.cfg.assoc_window_seconds)
        count = len(self._assoc)
        if count < self.cfg.assoc_alert_count:
            return
        unique_sources = len({e[1] for e in self._assoc if e[1]})
        severity = "critical" if count >= self.cfg.assoc_high_count else "high"
        self._emit(
            type="wifi_assoc_flood",
            severity=severity,
            title="Wi-Fi association flood",
            summary="%d association requests in %.0fs from %d source(s)."
            % (count, self.cfg.assoc_window_seconds, unique_sources),
            key="wifi_assoc_flood",
            details={
                "count": count,
                "window_seconds": self.cfg.assoc_window_seconds,
                "unique_sources": unique_sources,
                "sources": Counter(e[1] for e in self._assoc if e[1]).most_common(5),
            },
            ts=now,
        )

    def _handle_probe_request(self, frame: WiFiFrame, now: float) -> None:
        self._probe_req.append((now, frame.addr2))
        self._prune(self._probe_req, now - self.cfg.probe_window_seconds)
        count = len(self._probe_req)
        unique_sources = len({e[1] for e in self._probe_req if e[1]})
        severity = None
        if count >= self.cfg.probe_high_count:
            severity = "high"
            title = "Wi-Fi probe request flood"
        elif count >= self.cfg.probe_alert_count and unique_sources >= self.cfg.probe_unique_sources:
            severity = "medium"
            title = "Wi-Fi probe request burst"
        if severity is None:
            return
        self._emit(
            type="wifi_probe_flood",
            severity=severity,
            title=title,
            summary="%d probe requests in %.0fs from %d source(s). Possible Wi-Fi scan or probe flood."
            % (count, self.cfg.probe_window_seconds, unique_sources),
            key="wifi_probe_flood",
            details={
                "count": count,
                "window_seconds": self.cfg.probe_window_seconds,
                "unique_sources": unique_sources,
            },
            ts=now,
        )

    def _handle_beacon(self, frame: WiFiFrame, now: float) -> None:
        self._observe_ap(frame, now, "beacon")
        bssid = (frame.bssid or frame.addr2 or "").lower()
        ssid = (frame.ssid or "").strip()
        if not bssid or not ssid or is_broadcast(bssid):
            return
        events = self._ssid_events.setdefault(bssid, deque(maxlen=500))
        events.append((now, ssid))
        self._prune(events, now - self.cfg.ssid_flood_window_seconds)
        unique = sorted({e[1] for e in events})
        if len(unique) >= self.cfg.ssid_flood_count:
            self._emit(
                type="wifi_ssid_flood",
                severity="high",
                title="SSID flood from one access point",
                summary="%s advertised %d different network names in %.0fs. Possible rogue AP or SSID flood."
                % (bssid, len(unique), self.cfg.ssid_flood_window_seconds),
                key="wifi_ssid_flood:%s" % bssid,
                details={
                    "bssid": bssid,
                    "unique_ssids": len(unique),
                    "sample_ssids": unique[:15],
                    "window_seconds": self.cfg.ssid_flood_window_seconds,
                },
                ts=now,
            )

    def _handle_probe_response(self, frame: WiFiFrame, now: float) -> None:
        self._probe_resp.append((now, frame.addr2))
        self._prune(self._probe_resp, now - self.cfg.probe_resp_window_seconds)
        count = len(self._probe_resp)
        if count >= self.cfg.probe_resp_alert_count:
            severity = "high" if count >= self.cfg.probe_resp_high_count else "medium"
            self._emit(
                type="wifi_probe_response_flood",
                severity=severity,
                title="Wi-Fi probe response flood",
                summary="%d probe responses in %.0fs from %d source(s)."
                % (count, self.cfg.probe_resp_window_seconds,
                   len({e[1] for e in self._probe_resp if e[1]})),
                key="wifi_probe_response_flood",
                details={
                    "count": count,
                    "window_seconds": self.cfg.probe_resp_window_seconds,
                    "unique_sources": len({e[1] for e in self._probe_resp if e[1]}),
                    "sources": Counter(e[1] for e in self._probe_resp if e[1]).most_common(5),
                    "channel": frame.channel,
                },
                ts=now,
            )
        if is_group(frame.addr1):
            self._emit(
                type="wifi_probe_response_spoof",
                severity="medium",
                title="Spoofed probe response to group address",
                summary="%s sent a probe response to %s. Valid probe responses are unicast."
                % (frame.addr2 or "unknown", frame.addr1),
                key="wifi_probe_response_spoof:%s" % (frame.addr2 or "unknown").lower(),
                details={
                    "source": frame.addr2,
                    "target": frame.addr1,
                    "bssid": frame.bssid,
                    "ssid": frame.ssid,
                    "channel": frame.channel,
                    "rssi": frame.rssi,
                },
                ts=now,
            )
        bssid = (frame.bssid or frame.addr2 or "").lower()
        ssid = (frame.ssid or "").strip()
        if not bssid or not ssid or is_broadcast(bssid):
            return
        events = self._probe_resp_events.setdefault(bssid, deque(maxlen=500))
        events.append((now, ssid))
        self._prune(events, now - self.cfg.karma_window_seconds)
        unique = sorted({e[1] for e in events})
        if len(unique) >= self.cfg.karma_ssid_count:
            self._emit(
                type="wifi_karma",
                severity="high",
                title="Possible Karma / rogue access point",
                summary="%s sent probe responses for %d different SSIDs in %.0fs."
                % (bssid, len(unique), self.cfg.karma_window_seconds),
                key="wifi_karma:%s" % bssid,
                details={
                    "bssid": bssid,
                    "unique_ssids": len(unique),
                    "sample_ssids": unique[:15],
                    "window_seconds": self.cfg.karma_window_seconds,
                    "channel": frame.channel,
                    "rssi": frame.rssi,
                },
                ts=now,
            )

    def _check_beacon_flood(self, frame: WiFiFrame, now: float) -> None:
        bssid = (frame.bssid or frame.addr2 or "").lower()
        ssid = (frame.ssid or "").strip()
        self._beacon_events.append((now, bssid, ssid))
        self._prune(self._beacon_events, now - self.cfg.beacon_flood_window_seconds)
        unique_ssids = {e[2] for e in self._beacon_events if e[2]}
        if len(unique_ssids) >= self.cfg.beacon_flood_ssid_count:
            bssids = {e[1] for e in self._beacon_events if e[1]}
            self._emit(
                type="wifi_beacon_flood",
                severity="medium",
                title="Wi-Fi beacon / SSID flood",
                summary="%d different SSIDs seen in %.0fs across %d access point(s)."
                % (len(unique_ssids), self.cfg.beacon_flood_window_seconds, len(bssids)),
                key="wifi_beacon_flood",
                details={
                    "unique_ssids": len(unique_ssids),
                    "unique_bssids": len(bssids),
                    "beacon_count": len(self._beacon_events),
                    "window_seconds": self.cfg.beacon_flood_window_seconds,
                    "sample_ssids": sorted(unique_ssids)[:15],
                },
                ts=now,
            )

    def _observe_ap(self, frame: WiFiFrame, now: float, label: str) -> None:
        bssid = (frame.bssid or frame.addr2 or "").lower()
        if not bssid or is_broadcast(bssid):
            return
        ssid = (frame.ssid or "").strip()
        hidden = not ssid
        security = frame.security or "Unknown"
        channel = frame.channel
        rssi = frame.rssi
        learning = self._check_learning(now)
        existing = self._aps.get(bssid)
        changed = False

        if existing is not None:
            known = existing.known
            if (
                existing.channel is not None
                and channel is not None
                and existing.channel != channel
                and (now - existing.last_seen) <= self.cfg.bssid_conflict_window_seconds
            ):
                self._emit(
                    type="wifi_bssid_conflict",
                    severity="medium",
                    title="Same Wi-Fi BSSID seen on two channels",
                    summary="%s (%s) was on channel %s and is now on channel %s."
                    % (bssid, existing.ssid or "<hidden>", existing.channel, channel),
                    key="wifi_bssid_conflict:%s" % bssid,
                    details={
                        "bssid": bssid,
                        "ssid": existing.ssid,
                        "old_channel": existing.channel,
                        "new_channel": channel,
                        "window_seconds": self.cfg.bssid_conflict_window_seconds,
                        "rssi": rssi,
                    },
                    ts=now,
                )
            if not hidden and existing.ssid and existing.ssid != ssid:
                self._emit(
                    type="wifi_bssid_rename",
                    severity="medium",
                    title="Access point changed network name",
                    summary="%s was %s and now advertises %s." % (bssid, existing.ssid, ssid),
                    key="wifi_bssid_rename:%s" % bssid,
                    details={
                        "bssid": bssid,
                        "old_ssid": existing.ssid,
                        "new_ssid": ssid,
                        "channel": channel,
                        "rssi": rssi,
                    },
                    ts=now,
                )
            elif not hidden:
                old_sec = existing.security or "Unknown"
                if old_sec not in ("Open", "WEP", "Unknown") and security in ("Open", "WEP"):
                    self._emit(
                        type="wifi_security_downgrade",
                        severity="high",
                        title="Wi-Fi security downgraded",
                        summary="%s (%s) changed from %s to %s." % (existing.ssid, bssid, old_sec, security),
                        key="wifi_security_downgrade:%s" % bssid,
                        details={
                            "bssid": bssid,
                            "ssid": existing.ssid,
                            "old_security": old_sec,
                            "new_security": security,
                            "channel": channel,
                        },
                        ts=now,
                    )
                elif "WPA3" in old_sec and "WPA3" not in security and security not in ("Open", "WEP"):
                    self._emit(
                        type="wifi_wpa3_downgrade",
                        severity="medium",
                        title="Wi-Fi WPA3 downgraded",
                        summary="%s (%s) changed from %s to %s." % (existing.ssid, bssid, old_sec, security),
                        key="wifi_wpa3_downgrade:%s" % bssid,
                        details={
                            "bssid": bssid,
                            "ssid": existing.ssid,
                            "old_security": old_sec,
                            "new_security": security,
                            "channel": channel,
                        },
                        ts=now,
                    )
            if hidden and existing.ssid:
                stored_ssid = existing.ssid
            else:
                stored_ssid = ssid
            if existing.ssid != stored_ssid or existing.security != security or existing.channel != channel:
                changed = True
            existing.ssid = stored_ssid
            existing.security = security
            existing.channel = channel
            existing.last_rssi = rssi
            existing.last_seen = now
            existing.seen_count += 1
            ap = existing
        else:
            known_match_bssids: list[str] = []
            known_secs: set[str] = set()
            if not hidden:
                for other in self._aps.values():
                    if other.known and other.ssid == ssid:
                        known_match_bssids.append(other.bssid)
                        known_secs.add(other.security or "Unknown")
            clone_detected = False
            if not learning and not hidden and known_match_bssids:
                clone_detected = True
                downgrade = security in ("Open", "WEP") and any(
                    s not in ("Open", "WEP", "Unknown") for s in known_secs
                )
                known_rssis = [
                    other.last_rssi
                    for other in self._aps.values()
                    if other.known and other.ssid == ssid and other.last_rssi is not None
                ]
                best_known_rssi = max(known_rssis) if known_rssis else None
                stronger = (
                    best_known_rssi is not None
                    and rssi is not None
                    and (rssi - best_known_rssi) >= self.cfg.evil_twin_rssi_delta
                )
                evil = downgrade or stronger
                if evil:
                    reasons = []
                    if downgrade:
                        reasons.append("security is weaker")
                    if stronger:
                        reasons.append("signal is stronger than the known access point")
                    self._emit(
                        type="wifi_evil_twin",
                        severity="high",
                        title="Possible evil twin access point",
                        summary=("Network '%s' is advertised by %s (%s) and %s. "
                                 "Known hardware: %s."
                                 % (ssid, bssid, security, " and ".join(reasons),
                                    ", ".join(known_match_bssids[:3]))),
                        key="wifi_clone:%s:%s" % (ssid, bssid),
                        details={
                            "ssid": ssid,
                            "new_bssid": bssid,
                            "known_bssids": known_match_bssids[:10],
                            "known_security": sorted(known_secs),
                            "new_security": security,
                            "channel": channel,
                            "rssi": rssi,
                            "best_known_rssi": best_known_rssi,
                            "downgrade": downgrade,
                            "stronger": stronger,
                        },
                        ts=now,
                    )
                else:
                    self._emit(
                        type="wifi_clone_ap",
                        severity="medium",
                        title="Possible clone Wi-Fi / rogue AP",
                        summary=("Network '%s' seen from new hardware address %s. "
                                 "Known hardware: %s. Could be a clone or Wi-Fi extender."
                                 % (ssid, bssid, ", ".join(known_match_bssids[:3]))),
                        key="wifi_clone:%s:%s" % (ssid, bssid),
                        details={
                            "ssid": ssid,
                            "new_bssid": bssid,
                            "known_bssids": known_match_bssids[:10],
                            "known_security": sorted(known_secs),
                            "new_security": security,
                            "channel": channel,
                            "rssi": rssi,
                            "best_known_rssi": best_known_rssi,
                            "downgrade": downgrade,
                            "stronger": stronger,
                        },
                        ts=now,
                    )
            if learning or not self._baseline_ready:
                known = True
            else:
                known = False
                if not clone_detected and self.cfg.alert_new_access_point and not hidden:
                    self._emit(
                        type="wifi_new_ap",
                        severity="info",
                        title="New access point seen",
                        summary="SSID '%s' on channel %s (%s, %s)." % (ssid, channel or "?", bssid, security),
                        key="wifi_new_ap:%s" % bssid,
                        details={
                            "ssid": ssid,
                            "bssid": bssid,
                            "security": security,
                            "channel": channel,
                            "rssi": rssi,
                        },
                        ts=now,
                    )
            ap = AccessPoint(
                bssid=bssid,
                ssid="" if hidden else ssid,
                security=security,
                channel=channel,
                first_seen=now,
                last_seen=now,
                known=known,
                seen_count=1,
                last_rssi=rssi,
            )
            if learning and not self._baseline_ready:
                ap.known = True
            self._aps[bssid] = ap
            changed = True

        if not hidden and security == "WEP":
            self._emit(
                type="wifi_wep_ap",
                severity="low",
                title="WEP Wi-Fi network detected",
                summary="Network '%s' (%s) uses WEP. WEP encryption is broken." % (ssid, bssid),
                key="wifi_wep_ap:%s" % bssid,
                details={
                    "ssid": ssid,
                    "bssid": bssid,
                    "security": security,
                    "channel": channel,
                    "rssi": rssi,
                },
                ts=now,
            )

        last_saved = self._aps_saved.get(bssid, 0.0)
        if changed or now - last_saved >= self.cfg.ap_update_interval_seconds:
            self.store.upsert_ap(ap)
            self._aps_saved[bssid] = now

    # ── snapshots ───────────────────────────────────────────────────────
    def snapshot(self) -> dict:
        now = self.clock()
        learning = self._check_learning(now)
        return {
            "stats": dict(self.stats),
            "unique_aps": len(self._aps),
            "known_aps": sum(1 for ap in self._aps.values() if ap.known),
            "baseline_ready": self._baseline_ready,
            "learning": bool(learning),
            "learning_remaining_seconds": max(0.0, self._learning_until - now) if learning else 0.0,
        }
