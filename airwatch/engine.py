"""Air Watch engine: connects detectors, sources, web, LCD and storage."""

from __future__ import annotations

import logging
import threading
import time
from pathlib import Path
from typing import Callable

from . import __app_name__, __version__
from .ai import TinyAIController
from .llm_controller import LLMController
from .alerting import AlertEmitter
from .ble.detector import BLEDetector
from .ble.source import BLESource
from .config import Config
from .demo import DemoSource
from .models import Alert, BleAdvertisement, WiFiFrame
from .store import Store
from .wifi.detector import WiFiDetector
from .wifi.source import WiFiSource

LOG = logging.getLogger("airwatch.engine")


class AirWatchEngine:
    def __init__(self, cfg: Config, store: Store | None = None) -> None:
        self.cfg = cfg
        self.data_dir = cfg.data_path()
        if store is None:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            db_path = self.data_dir / "airwatch.db"
            store = Store(str(db_path))
        self.store = store
        self._lock = threading.RLock()
        self._alert_listeners: list[Callable[[Alert], None]] = []
        self._last_alert: Alert | None = None
        self._started_at: float | None = None
        self._stop_event = threading.Event()
        self.ai: TinyAIController | None = None
        if cfg.ai.enabled:
            if cfg.ai.backend == "llm":
                self.ai = LLMController(cfg.ai, self.store)
            else:
                self.ai = TinyAIController(cfg.ai, self.store)
        self.emitter = AlertEmitter(
            self.store,
            on_alert=self._on_alert,
            annotate=self._annotate_alert if self.ai is not None else None,
        )
        self.wifi_detector: WiFiDetector | None = None
        self.ble_detector: BLEDetector | None = None
        if cfg.wifi.enabled:
            self.wifi_detector = WiFiDetector(cfg.wifi, self.store, self.emitter)
        if cfg.ble.enabled:
            self.ble_detector = BLEDetector(cfg.ble, self.store, self.emitter)
        self.wifi_source: WiFiSource | None = None
        self.ble_source: BLESource | None = None
        self.demo_source: DemoSource | None = None
        self.web_server = None
        self.lcd = None
        self._running = False

    # ── lifecycle ───────────────────────────────────────────────────────
    def add_alert_listener(self, callback: Callable[[Alert], None]) -> None:
        self._alert_listeners.append(callback)

    def _annotate_alert(self, alert: Alert) -> None:
        if self.ai is not None:
            self.ai.annotate_alert(alert)

    def _on_alert(self, alert: Alert) -> None:
        action: dict = {}
        if self.ai is not None:
            try:
                action = self.ai.on_alert(alert)
            except Exception:
                LOG.exception("Tiny AI alert handler failed")
        if action.get("focus_channel") is not None and self.wifi_source is not None:
            self.wifi_source.apply_runtime_policy(
                focus_channel=action.get("focus_channel"),
                focus_until=action.get("focus_until"),
            )
        with self._lock:
            self._last_alert = alert
        for callback in list(self._alert_listeners):
            try:
                callback(alert)
            except Exception:
                LOG.exception("Alert listener failed")

    def _ai_tick(self) -> dict | None:
        if self.ai is None:
            return None
        snapshot = self.ai.tick()
        if self.wifi_source is not None:
            policy = snapshot.get("policy") or {}
            try:
                self.wifi_source.apply_runtime_policy(
                    hop_interval_ms=policy.get("hop_interval_ms"),
                    focus_channel=policy.get("focus_channel"),
                    focus_until=policy.get("focus_until") if policy.get("focus_channel") else None,
                )
            except Exception:
                LOG.exception("Could not apply tiny AI scanner policy")
        return snapshot

    def start(
        self,
        *,
        sources: bool = True,
        web: bool | None = None,
        lcd: bool | None = None,
    ) -> None:
        if self._running:
            return
        self._stop_event.clear()
        self._started_at = time.time()
        self._running = True
        if sources:
            if self.cfg.general.demo:
                self.demo_source = DemoSource(self)
                self.demo_source.start()
            else:
                if self.wifi_detector is not None:
                    self.wifi_source = WiFiSource(
                        self.cfg.general.interface,
                        self.cfg.wifi,
                        self.handle_wifi_frame,
                    )
                    self.wifi_source.start()
                if self.ble_detector is not None:
                    self.ble_source = BLESource(self.cfg.ble, self.handle_ble_advertisement)
                    self.ble_source.start()
        want_web = self.cfg.web.enabled if web is None else web
        if want_web:
            self._start_web()
        want_lcd = self.cfg.lcd.enabled if lcd is None else lcd
        if want_lcd:
            self._start_lcd()

    def request_stop(self) -> None:
        """Ask run_forever() to stop cleanly (used by signals and LCD KEY3)."""
        self._stop_event.set()

    def run_forever(self) -> None:
        self.start()
        try:
            while not self._stop_event.wait(0.5):
                try:
                    self._ai_tick()
                except Exception:
                    LOG.exception("Tiny AI tick failed")
        except KeyboardInterrupt:
            LOG.info("Stopping Air Watch")
        finally:
            self.shutdown()

    def shutdown(self) -> None:
        self._stop_event.set()
        if self.demo_source is not None:
            self.demo_source.stop()
            self.demo_source = None
        if self.wifi_source is not None:
            self.wifi_source.stop()
            self.wifi_source = None
        if self.ble_source is not None:
            self.ble_source.stop()
            self.ble_source = None
        if self.lcd is not None:
            try:
                self.lcd.stop()
            except Exception:
                LOG.exception("Could not stop LCD")
            self.lcd = None
        if self.web_server is not None:
            try:
                self.web_server.stop()
            except Exception:
                LOG.exception("Could not stop web server")
            self.web_server = None
        if self.ai is not None:
            try:
                self.ai.flush()
            except Exception:
                LOG.exception("Could not save tiny AI places")
        if self._running:
            try:
                self.store.close()
            except Exception:
                pass
        self._running = False

    # ── service creation ────────────────────────────────────────────────
    def _start_web(self) -> None:
        from .web.server import WebServer

        if self.web_server is not None:
            return
        try:
            self.web_server = WebServer(self, self.cfg.web.host, self.cfg.web.port)
            self.web_server.start()
            LOG.info("Dashboard: http://%s:%d", self._display_host(), self.cfg.web.port)
        except Exception as exc:
            LOG.error("Could not start web dashboard: %s", exc)
            self.web_server = None

    def _display_host(self) -> str:
        return "127.0.0.1" if self.cfg.web.host in ("0.0.0.0", "::") else self.cfg.web.host

    def _start_lcd(self) -> None:
        from .ui.lcd import LCDController

        if self.lcd is not None:
            return
        try:
            self.lcd = LCDController(self, self.cfg.lcd)
            self.lcd.start()
        except Exception as exc:
            LOG.error("Could not start LCD UI: %s", exc)
            self.lcd = None

    # ── frame / advert entry points ─────────────────────────────────────
    def handle_wifi_frame(self, frame: WiFiFrame) -> None:
        if self.ai is not None:
            try:
                self.ai.observe_wifi(frame)
            except Exception:
                LOG.exception("Tiny AI Wi-Fi observation failed")
        if self.wifi_detector is not None:
            self.wifi_detector.handle_frame(frame)

    def handle_ble_advertisement(self, ad: BleAdvertisement) -> None:
        if self.ai is not None:
            try:
                self.ai.observe_ble(ad)
            except Exception:
                LOG.exception("Tiny AI BLE observation failed")
        if self.ble_detector is not None:
            self.ble_detector.handle_advertisement(ad)

    # ── actions ─────────────────────────────────────────────────────────
    def ack_alerts(self, alert_id: int | None = None) -> dict:
        if alert_id is None:
            self.store.ack_all()
        else:
            self.store.ack_alert(int(alert_id))
        return self.store.alert_summary()

    def start_baseline_learning(self, seconds: float | None = None) -> dict:
        if self.wifi_detector is None:
            return {"learning": False, "error": "Wi-Fi detector is disabled"}
        until = self.wifi_detector.start_learning(seconds)
        return {
            "learning": True,
            "until": until,
            "remaining_seconds": max(0.0, until - time.time()) if until else 0.0,
        }

    def reset_ai_places(self) -> dict:
        if self.ai is None:
            return {"ok": False, "error": "Tiny AI is disabled", "ai": {"enabled": False}}
        self.ai.reset_places()
        return {"ok": True, "ai": self.ai.snapshot()}

    def reset_baseline(self) -> dict:
        self.store.reset_baseline()
        # Reload in-memory AP state for the running detector.
        if self.wifi_detector is not None:
            self.wifi_detector._aps = {}
            self.wifi_detector._aps_saved = {}
            self.wifi_detector._baseline_ready = False
            self.wifi_detector._learning_until = 0.0
            self.wifi_detector.start_learning(self.cfg.wifi.baseline_learn_seconds)
        return {"ok": True, "learning": True}

    def get_alerts(self, limit: int = 100, since_id: int | None = None,
                   severity: str | None = None, unacked_only: bool = False) -> list[Alert]:
        return self.store.list_alerts(
            limit=limit, since_id=since_id, severity=severity,
            unacked_only=unacked_only,
        )

    def get_aps(self, limit: int = 200, known: bool | None = None) -> list[dict]:
        return [ap.to_dict() for ap in self.store.list_aps(limit=limit, known=known)]

    def get_ble_devices(self, limit: int = 100) -> list[dict]:
        if self.ble_detector is None:
            return []
        return self.ble_detector.list_devices(limit)

    # ── status ──────────────────────────────────────────────────────────
    def get_status(self) -> dict:
        now = time.time()
        ai_state = self._ai_tick()
        if ai_state is None:
            ai_state = {
                "enabled": False,
                "mode": "off",
                "place": "Off",
                "places_known": 0,
                "confidence": 0.0,
                "fingerprint_tokens": 0,
                "last_action": "Tiny AI is disabled",
                "positioning": "disabled",
                "policy": {
                    "hop_interval_ms": self.cfg.ai.stationary_hop_interval_ms,
                    "focus_channel": None,
                    "focus_remaining_seconds": 0.0,
                },
            }
        summary = self.store.alert_summary()
        wifi_section: dict = {"enabled": self.wifi_detector is not None}
        if self.wifi_detector is not None:
            snap = self.wifi_detector.snapshot()
            wifi_section.update({
                "stats": snap["stats"],
                "unique_aps": snap["unique_aps"],
                "known_aps": snap["known_aps"],
                "baseline_ready": snap["baseline_ready"],
                "learning": snap["learning"],
                "learning_remaining_seconds": snap["learning_remaining_seconds"],
            })
        else:
            wifi_section.update({"stats": {}, "unique_aps": 0, "known_aps": 0,
                                 "baseline_ready": False, "learning": False,
                                 "learning_remaining_seconds": 0.0})
        if self.wifi_source is not None:
            wifi_section["source"] = self.wifi_source.snapshot()
        elif self.demo_source is not None:
            wifi_section["source"] = self.demo_source.snapshot()
        else:
            wifi_section["source"] = {"ready": False, "stopped": True, "iface": self.cfg.general.interface,
                                      "channel": None, "hopping": False, "frames": 0,
                                      "parse_errors": 0, "last_frame_ts": None, "error": None,
                                      "monitor_mode": self.cfg.wifi.monitor_mode}
        ble_section: dict = {"enabled": self.ble_detector is not None}
        if self.ble_detector is not None:
            snap = self.ble_detector.snapshot()
            ble_section.update({
                "stats": snap["stats"],
                "family_counts": snap["family_counts"],
                "device_count": snap["device_count"],
            })
        else:
            ble_section.update({"stats": {}, "family_counts": {}, "device_count": 0})
        if self.ble_source is not None:
            ble_section["source"] = self.ble_source.snapshot()
        elif self.demo_source is not None:
            ble_section["source"] = self.demo_source.snapshot()
        else:
            ble_section["source"] = {"ready": False, "stopped": True,
                                     "scanning_mode": self.cfg.ble.scanning_mode,
                                     "advertisements": 0, "last_ad_ts": None, "error": None}
        lcd_state = {"enabled": self.cfg.lcd.enabled, "available": False, "status": "disabled"}
        if self.lcd is not None:
            lcd_state = self.lcd.snapshot()
        web_state = {"enabled": self.web_server is not None,
                     "host": self.cfg.web.host, "port": self.cfg.web.port}
        if self.web_server is not None:
            web_state["running"] = True
        last_alert = None
        if self._last_alert is not None:
            last_alert = self._last_alert.to_dict()
        return {
            "app": __app_name__,
            "version": __version__,
            "now": now,
            "uptime_seconds": max(0.0, now - self._started_at) if self._started_at else 0.0,
            "demo": self.cfg.general.demo,
            "interface": self.cfg.general.interface,
            "wifi": wifi_section,
            "ble": ble_section,
            "alerts": summary,
            "last_alert": last_alert,
            "ai": ai_state,
            "lcd": lcd_state,
            "web": web_state,
        }
