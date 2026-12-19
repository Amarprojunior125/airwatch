"""Hardware-free demo source that feeds safe synthetic events to the engine."""

from __future__ import annotations

import threading
import time

from .models import BleAdvertisement, WiFiFrame

HOME_BSSID = "aa:bb:cc:dd:ee:01"
NEIGHBOUR_BSSID = "aa:bb:cc:dd:ee:10"
CLONE_BSSID = "aa:bb:cc:dd:ee:02"
ROGUE_SSID_BSSID = "aa:bb:cc:dd:ee:03"
DEMO_CLIENT = "11:22:33:44:55:66"


class DemoSource:
    """Replays normal traffic plus deauth, clone AP, SSID flood and BLE spam."""

    def __init__(self, engine) -> None:
        self.engine = engine
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.state = {
            "ready": False,
            "stopped": False,
            "demo": True,
            "phase": "starting",
            "channel": 6,
            "hopping": False,
            "frames": 0,
            "advertisements": 0,
        }

    def snapshot(self) -> dict:
        with self._lock:
            return dict(self.state)

    def _set_phase(self, phase: str) -> None:
        with self._lock:
            self.state["phase"] = phase

    def start(self) -> None:
        detector = self.engine.wifi_detector
        if detector is not None:
            # Finish any baseline learning, then seed two known home networks.
            detector.start_learning(0)
            now = time.time()
            detector.mark_known(HOME_BSSID, "HomeNet", "WPA2", 6, ts=now)
            detector.mark_known(NEIGHBOUR_BSSID, "Neighbour_5G", "WPA2", 36, ts=now)
        self.thread = threading.Thread(target=self._run, name="airwatch-demo", daemon=True)
        self.thread.start()

    def stop(self, timeout: float = 3.0) -> None:
        self.stop_event.set()
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=timeout)
        with self._lock:
            self.state.update(ready=False, stopped=True, phase="stopped")

    # ── synthetic events ───────────────────────────────────────────────
    def _beacon(self, bssid: str, ssid: str, channel: int, security: str, rssi: int = -45) -> WiFiFrame:
        return WiFiFrame(
            ts=time.time(), frame_type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff",
            addr2=bssid, addr3=bssid, ssid=ssid, security=security,
            channel=channel, rssi=rssi,
        )

    def _deauth(self, source: str, target: str, bssid: str, reason: int = 7) -> WiFiFrame:
        return WiFiFrame(
            ts=time.time(), frame_type=0, subtype=12, addr1=target,
            addr2=source, addr3=bssid, reason_code=reason, rssi=-38, channel=6,
        )

    def _send_beacon(self, *args, **kwargs) -> None:
        self.engine.handle_wifi_frame(self._beacon(*args, **kwargs))
        with self._lock:
            self.state["frames"] += 1

    def _send_deauth(self, *args, **kwargs) -> None:
        self.engine.handle_wifi_frame(self._deauth(*args, **kwargs))
        with self._lock:
            self.state["frames"] += 1

    def _send_ble(self, address: str, manufacturer_data: dict, name: str | None = None) -> None:
        ad = BleAdvertisement(
            ts=time.time(), address=address, name=name, rssi=-42,
            manufacturer_data=manufacturer_data,
        )
        self.engine.handle_ble_advertisement(ad)
        with self._lock:
            self.state["advertisements"] += 1

    def _sleep(self, seconds: float) -> bool:
        return self.stop_event.wait(seconds)

    def _run(self) -> None:
        with self._lock:
            self.state.update(ready=True, stopped=False)
        try:
            self._set_phase("normal")
            for _ in range(3):
                self._send_beacon(HOME_BSSID, "HomeNet", 6, "WPA2", -44)
                self._send_beacon(NEIGHBOUR_BSSID, "Neighbour_5G", 36, "WPA2", -72)
                if self._sleep(0.7):
                    return

            while not self.stop_event.is_set():
                # 1. Deauth burst
                self._set_phase("deauth burst")
                for i in range(6):
                    self._send_deauth("aa:bb:cc:dd:ee:99", DEMO_CLIENT, HOME_BSSID, reason=7)
                    if self._sleep(0.08):
                        return
                if self._sleep(2.0):
                    return

                # 2. Clone Wi-Fi with security downgrade
                self._set_phase("clone Wi-Fi")
                for _ in range(3):
                    self._send_beacon(CLONE_BSSID, "HomeNet", 6, "Open", -30)
                    if self._sleep(0.3):
                        return
                if self._sleep(2.5):
                    return

                # 3. Apple BLE popup spam from rotating addresses
                self._set_phase("BLE spam")
                payload = b"\x07\x19\x01" + b"\x20" * 22
                for i in range(26):
                    addr = "de:ad:be:ef:00:%02x" % (i % 8)
                    self._send_ble(addr, {0x004C: payload}, name="AirPods Pro")
                    if self._sleep(0.03):
                        return
                if self._sleep(2.5):
                    return

                # 4. SSID flood from one BSSID
                self._set_phase("SSID flood")
                for i in range(6):
                    self._send_beacon(ROGUE_SSID_BSSID, "FreeWiFi_%d" % (i + 1), 11, "Open", -35)
                    if self._sleep(0.25):
                        return
                if self._sleep(2.5):
                    return

                # 5. Generic BLE flood
                self._set_phase("BLE flood")
                for i in range(85):
                    addr = "c0:ff:ee:00:%02x:%02x" % (i // 16, i % 16)
                    self._send_ble(addr, {0xFFFF: b"\x01\x02\x03\x04"})
                    if self._sleep(0.015):
                        return
                self._set_phase("normal")
                if self._sleep(5.0):
                    return
        finally:
            with self._lock:
                self.state.update(ready=False, stopped=True)
