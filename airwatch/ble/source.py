"""BLE scanner thread using Bleak (BlueZ on Raspberry Pi)."""

from __future__ import annotations

import asyncio
import logging
import os
import shutil
import subprocess
import threading
import time
from typing import Callable

from ..config import BLEConfig
from ..models import BleAdvertisement

LOG = logging.getLogger("airwatch.ble")


def _find_tool(name: str, fallbacks: tuple[str, ...]) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for candidate in fallbacks:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def ensure_bluetooth_ready() -> None:
    """Bring the first Bluetooth adapter up if the tools are available."""
    rfkill = _find_tool("rfkill", ("/usr/sbin/rfkill", "/sbin/rfkill", "/usr/bin/rfkill"))
    hciconfig = _find_tool("hciconfig", ("/usr/bin/hciconfig", "/usr/sbin/hciconfig"))
    if rfkill:
        try:
            subprocess.run([rfkill, "unblock", "bluetooth"], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass
    if hciconfig:
        try:
            subprocess.run([hciconfig, "hci0", "up"], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass


class BLESource:
    """Runs Bleak in a private asyncio loop and retries on adapter errors."""

    def __init__(
        self,
        cfg: BLEConfig,
        on_advertisement: Callable[[BleAdvertisement], None],
        on_status: Callable[[dict], None] | None = None,
    ) -> None:
        self.cfg = cfg
        self.on_advertisement = on_advertisement
        self.on_status = on_status
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.state = {
            "ready": False,
            "stopped": False,
            "scanning_mode": cfg.scanning_mode,
            "advertisements": 0,
            "last_ad_ts": None,
            "error": None,
        }

    def _status(self, **changes) -> None:
        with self._lock:
            self.state.update(changes)
            snapshot = dict(self.state)
        if self.on_status is not None:
            try:
                self.on_status(snapshot)
            except Exception:
                pass

    def snapshot(self) -> dict:
        with self._lock:
            return dict(self.state)

    def start(self) -> None:
        if self.thread and self.thread.is_alive():
            return
        self.stop_event.clear()
        self.thread = threading.Thread(target=self._thread_main, name="airwatch-ble", daemon=True)
        self.thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self.stop_event.set()
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=timeout)

    def _thread_main(self) -> None:
        ensure_bluetooth_ready()
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            while not self.stop_event.is_set():
                try:
                    loop.run_until_complete(self._scan_until_stopped())
                except Exception as exc:
                    LOG.error("BLE scanner error: %s", exc)
                    self._status(ready=False, error=str(exc))
                    if self.stop_event.wait(max(1.0, self.cfg.retry_seconds)):
                        break
                    ensure_bluetooth_ready()
                else:
                    if self.stop_event.is_set():
                        break
        finally:
            try:
                loop.close()
            except Exception:
                pass
            self._status(ready=False, stopped=True, error=None)
            LOG.info("BLE scanner stopped")

    async def _scan_until_stopped(self) -> None:
        from bleak import BleakScanner

        mode = self.cfg.scanning_mode

        def make_scanner(scan_mode: str):
            return BleakScanner(
                detection_callback=self._on_detection,
                scanning_mode=scan_mode,
            )

        scanner = None
        try:
            scanner = make_scanner(mode)
            await scanner.start()
        except Exception:
            if mode != "passive":
                raise
            LOG.warning("Passive BLE scan failed; retrying in active mode")
            mode = "active"
            scanner = make_scanner(mode)
            await scanner.start()
        self._status(ready=True, error=None, scanning_mode=mode)
        LOG.info("BLE scan started (%s mode)", mode)
        try:
            while not self.stop_event.is_set():
                await asyncio.sleep(0.25)
        finally:
            try:
                await scanner.stop()
            except Exception:
                pass
            self._status(ready=False)

    def _on_detection(self, device, advertisement_data) -> None:
        try:
            address = getattr(device, "address", None) or getattr(advertisement_data, "address", None) or "unknown"
            name = getattr(advertisement_data, "local_name", None) or getattr(device, "name", None)
            manufacturer_data: dict[int, bytes] = {}
            raw_manufacturer = getattr(advertisement_data, "manufacturer_data", None) or {}
            for company_id, data in raw_manufacturer.items():
                try:
                    manufacturer_data[int(company_id)] = bytes(data)
                except (TypeError, ValueError):
                    continue
            service_data: dict[str, bytes] = {}
            raw_service = getattr(advertisement_data, "service_data", None) or {}
            for uuid, data in raw_service.items():
                try:
                    service_data[str(uuid).lower()] = bytes(data)
                except (TypeError, ValueError):
                    continue
            service_uuids = [str(u).lower() for u in (getattr(advertisement_data, "service_uuids", None) or [])]
            rssi = getattr(advertisement_data, "rssi", None)
            if rssi is None:
                rssi = getattr(device, "rssi", None)
            tx_power = getattr(advertisement_data, "tx_power", None)
            ad = BleAdvertisement(
                ts=time.time(),
                address=str(address),
                name=name,
                rssi=rssi,
                manufacturer_data=manufacturer_data,
                service_data=service_data,
                service_uuids=service_uuids,
                tx_power=tx_power,
            )
            now = ad.ts
            self._status(advertisements=self.state["advertisements"] + 1, last_ad_ts=now)
            self.on_advertisement(ad)
        except Exception:
            LOG.exception("BLE advertisement handler failed")
