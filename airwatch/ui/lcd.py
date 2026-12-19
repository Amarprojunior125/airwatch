"""LCD HAT controller: buttons, alert wake-up and page rendering."""

from __future__ import annotations

import logging
import subprocess
import threading
import time
from typing import Callable

from ..config import LCDConfig
from ..models import Alert, SEVERITY_RANK
from .render import render_page

LOG = logging.getLogger("airwatch.lcd")

PINS = {
    "UP": 6, "DOWN": 19, "LEFT": 5, "RIGHT": 26,
    "OK": 13, "KEY1": 21, "KEY2": 20, "KEY3": 16,
}
PAGE_COUNT = 4


class LCDController:
    def __init__(self, engine, cfg: LCDConfig) -> None:
        self.engine = engine
        self.cfg = cfg
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.state = {
            "enabled": True,
            "available": False,
            "status": "starting",
            "error": None,
            "page": 0,
        }
        self._jump_to_alert = False
        self._alert_index = 0
        self._dirty = True

    def snapshot(self) -> dict:
        with self._lock:
            return dict(self.state)

    def _set_state(self, **changes) -> None:
        with self._lock:
            self.state.update(changes)

    def _on_alert(self, alert: Alert) -> None:
        # Wake the screen for attacks, not for info/low noise.
        if SEVERITY_RANK.get(alert.severity, 0) >= SEVERITY_RANK["medium"]:
            with self._lock:
                self._jump_to_alert = True
                self._alert_index = 0
                self._dirty = True

    def start(self) -> None:
        if self.thread and self.thread.is_alive():
            return
        try:
            self.engine.add_alert_listener(self._on_alert)
        except Exception:
            pass
        self.stop_event.clear()
        self.thread = threading.Thread(target=self._run, name="airwatch-lcd", daemon=True)
        self.thread.start()

    def stop(self, timeout: float = 4.0) -> None:
        self.stop_event.set()
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=timeout)
        self._set_state(available=False, status="stopped")

    def _schedule_launcher(self) -> None:
        try:
            delay = max(0.0, float(self.cfg.launcher_delay_seconds))
            subprocess.Popen(
                [
                    "/usr/bin/systemd-run", "--quiet", "--collect",
                    "--on-active=%.2f" % delay,
                    "/usr/bin/systemctl", "start", "lcd-launcher.service",
                ],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except Exception as exc:
            LOG.warning("Could not schedule launcher: %s", exc)

    def _run(self) -> None:
        try:
            import RPi.GPIO as GPIO
            from ..hardware import LCD_1in44
        except Exception as exc:
            LOG.warning("LCD hardware is not available: %s", exc)
            self._set_state(available=False, status="unavailable", error=str(exc))
            return

        lcd = None
        exit_requested = False
        try:
            GPIO.setmode(GPIO.BCM)
            GPIO.setwarnings(False)
            for pin in PINS.values():
                GPIO.setup(pin, GPIO.IN, pull_up_down=GPIO.PUD_UP)
            lcd = LCD_1in44.LCD()
            lcd.LCD_Init(LCD_1in44.SCAN_DIR_DFT)
            lcd.LCD_Clear()
            self._set_state(available=True, status="running", error=None)
            LOG.info("LCD UI started")

            page = 0
            alert_index = 0
            prev = {name: 1 for name in PINS}
            last_press = 0.0
            last_press_name = None
            last_draw = 0.0
            dirty = True

            def read_buttons():
                nonlocal last_press, last_press_name
                now_buttons = {name: GPIO.input(pin) for name, pin in PINS.items()}
                events = []
                pressed = [name for name in PINS if prev[name] == 1 and now_buttons[name] == 0]
                prev.update(now_buttons)
                if pressed:
                    now = time.monotonic()
                    name = pressed[0]
                    if name == last_press_name and (now - last_press) < 0.18:
                        return events
                    last_press = now
                    last_press_name = name
                    events.append(name)
                return events

            while not self.stop_event.is_set():
                for event in read_buttons():
                    if event == "KEY3":
                        if self.cfg.exit_to_launcher:
                            exit_requested = True
                            self.stop_event.set()
                            self.engine.request_stop()
                        break
                    if event in ("LEFT", "RIGHT"):
                        page = (page + (1 if event == "RIGHT" else -1)) % PAGE_COUNT
                        dirty = True
                    elif event in ("UP", "DOWN"):
                        if page == 1:
                            # Scrolling happens after the alert list is loaded below.
                            alert_index += -1 if event == "UP" else 1
                            dirty = True
                        else:
                            page = (page + (-1 if event == "UP" else 1)) % PAGE_COUNT
                            dirty = True
                    elif event == "KEY2":
                        page = 0
                        dirty = True
                    elif event in ("KEY1", "OK"):
                        try:
                            alerts = self.engine.get_alerts(limit=30)
                            if page == 1 and alerts:
                                idx = max(0, min(alert_index, len(alerts) - 1))
                                self.engine.ack_alerts(alerts[idx].id)
                                alert_index = 0
                            else:
                                self.engine.ack_alerts(None)
                        except Exception:
                            LOG.exception("Could not acknowledge alerts")
                        dirty = True

                now = time.monotonic()
                with self._lock:
                    jump = self._jump_to_alert
                    if jump:
                        self._jump_to_alert = False
                        page = 1
                        alert_index = 0
                        dirty = True
                if dirty or (now - last_draw) >= self.cfg.refresh_seconds:
                    status = self.engine.get_status()
                    alerts = self.engine.get_alerts(limit=30)
                    if page == 1 and alerts:
                        alert_index = alert_index % len(alerts)
                    else:
                        alert_index = 0
                    img = render_page(status, page, [a.to_dict() for a in alerts], alert_index)
                    lcd.LCD_ShowImage(img, 0, 0)
                    last_draw = now
                    dirty = False
                    with self._lock:
                        self.state["page"] = page
                time.sleep(0.04)
        except Exception as exc:
            LOG.exception("LCD UI error")
            self._set_state(available=False, status="error", error=str(exc))
        finally:
            try:
                if lcd is not None:
                    lcd.LCD_Init(LCD_1in44.SCAN_DIR_DFT)
                    lcd.LCD_Clear()
            except Exception:
                pass
            try:
                GPIO.cleanup()
            except Exception:
                pass
            if exit_requested:
                self._schedule_launcher()
            self._set_state(available=False, status="stopped", error=None)
            LOG.info("LCD UI stopped")
