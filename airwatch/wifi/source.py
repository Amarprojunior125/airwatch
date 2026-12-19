"""Monitor-mode interface setup and passive Wi-Fi capture loop."""

from __future__ import annotations

import logging
import os
import re
import select
import shutil
import socket
import subprocess
import threading
import time
from typing import Callable

from ..config import WiFiConfig
from ..util import channel_to_freq
from .frames import parse_80211

LOG = logging.getLogger("airwatch.wifi")
ETH_P_ALL = 0x0003


class MonitorInterfaceError(RuntimeError):
    pass


class MonitorInterface:
    """Switch one wireless interface into monitor mode and restore it on stop."""

    def __init__(self, iface: str, restore: bool = True) -> None:
        self.iface = iface
        self.restore = restore
        self.original_type: str | None = None
        self.changed = False
        self.current_channel: int | None = None
        self._iw: str | None = None
        self._nmcli: str | None = None
        self._nm_changed = False

    def _find_iw(self) -> str:
        if self._iw:
            return self._iw
        iw = shutil.which("iw")
        if not iw:
            for candidate in ("/usr/sbin/iw", "/sbin/iw", "/usr/bin/iw"):
                if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                    iw = candidate
                    break
        if not iw:
            raise MonitorInterfaceError(
                "iw is not installed. Install it with: sudo apt install iw"
            )
        self._iw = iw
        return iw

    def _run(self, args: list[str], check: bool = True, timeout: float = 6.0) -> subprocess.CompletedProcess:
        try:
            result = subprocess.run(
                args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, timeout=timeout,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise MonitorInterfaceError("Command failed: %s (%s)" % (" ".join(args), exc)) from exc
        if check and result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip()
            raise MonitorInterfaceError(
                "Command failed: %s (exit %d)%s"
                % (" ".join(args), result.returncode, (": " + detail) if detail else "")
            )
        return result

    def info(self) -> dict:
        iw = self._find_iw()
        result = self._run([iw, "dev", self.iface, "info"])
        text = result.stdout or ""
        type_match = re.search(r"^\s*type\s+(\w+)", text, re.MULTILINE)
        channel_match = re.search(r"^\s*channel\s+(\d+)", text, re.MULTILINE)
        return {
            "type": type_match.group(1) if type_match else None,
            "channel": int(channel_match.group(1)) if channel_match else None,
        }

    def _release_network_manager(self) -> None:
        """Tell NetworkManager to stop driving this adapter before monitor mode."""
        nmcli = shutil.which("nmcli")
        if not nmcli:
            for candidate in ("/usr/bin/nmcli", "/usr/sbin/nmcli"):
                if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                    nmcli = candidate
                    break
        self._nmcli = nmcli
        self._nm_changed = False
        if not nmcli:
            return
        result = self._run([nmcli, "-g", "GENERAL.NM-MANAGED", "device", "show", self.iface], check=False)
        if result.returncode != 0:
            return
        managed = (result.stdout or "").strip().lower()
        if managed not in ("yes", "true", "1"):
            return
        result = self._run([nmcli, "device", "set", self.iface, "managed", "no"], check=False)
        if result.returncode == 0:
            self._nm_changed = True
            LOG.info("NetworkManager released %s for monitor mode", self.iface)
        else:
            LOG.warning("Could not set %s unmanaged in NetworkManager: %s", self.iface,
                        (result.stderr or result.stdout or "").strip())

    def _restore_network_manager(self) -> None:
        if not self._nm_changed or not self._nmcli:
            return
        try:
            result = self._run([self._nmcli, "device", "set", self.iface, "managed", "yes"], check=False)
            if result.returncode == 0:
                LOG.info("NetworkManager now manages %s again", self.iface)
            else:
                LOG.warning("Could not return %s to NetworkManager: %s", self.iface,
                            (result.stderr or result.stdout or "").strip())
        finally:
            self._nm_changed = False

    def enable(self) -> None:
        iw = self._find_iw()
        info = self.info()
        self.original_type = info.get("type") or "managed"
        if self.original_type == "monitor":
            self.changed = False
            return
        self._release_network_manager()
        try:
            self._run(["ip", "link", "set", self.iface, "down"])
            self._run(["ip", "addr", "flush", "dev", self.iface], check=False)
            self._run([iw, "dev", self.iface, "set", "type", "monitor"])
            self._run(["ip", "link", "set", self.iface, "up"])
        except Exception:
            self._run(["ip", "link", "set", self.iface, "up"], check=False)
            self._restore_network_manager()
            raise
        self.changed = True
        LOG.info("Interface %s switched from %s to monitor mode", self.iface, self.original_type)

    def disable(self) -> None:
        if not self.changed or not self.restore:
            return
        iw = self._find_iw()
        target = self.original_type or "managed"
        try:
            self._run(["ip", "link", "set", self.iface, "down"], check=False)
            self._run([iw, "dev", self.iface, "set", "type", target])
            self._run(["ip", "link", "set", self.iface, "up"])
            LOG.info("Interface %s restored to %s mode", self.iface, target)
        except MonitorInterfaceError as exc:
            LOG.warning("Could not restore %s: %s", self.iface, exc)
        finally:
            self._restore_network_manager()
            self.changed = False
            self.current_channel = None

    def set_channel(self, channel: int) -> None:
        iw = self._find_iw()
        freq = channel_to_freq(channel)
        # Frequency form works for both bands on mt76 and most mac80211 drivers.
        result = self._run([iw, "dev", self.iface, "set", "freq", str(freq), "HT20"], check=False)
        if result.returncode != 0:
            result = self._run([iw, "dev", self.iface, "set", "channel", str(channel)], check=False)
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip()
            raise MonitorInterfaceError(
                "Could not tune %s to channel %d: %s" % (self.iface, channel, detail)
            )
        self.current_channel = channel


class WiFiSource:
    """Background capture thread. Calls on_frame(WiFiFrame) for each parsed frame."""

    def __init__(
        self,
        iface: str,
        cfg: WiFiConfig,
        on_frame: Callable,
        on_status: Callable[[dict], None] | None = None,
        monitor: MonitorInterface | None = None,
    ) -> None:
        self.iface = iface
        self.cfg = cfg
        self.on_frame = on_frame
        self.on_status = on_status
        self.monitor = monitor or MonitorInterface(iface, restore=cfg.restore_interface)
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._control_lock = threading.Lock()
        self._hop_interval_override_ms: int | None = None
        self._focus_channel: int | None = None
        self._focus_until_mono: float = 0.0
        self._focus_until_wall: float = 0.0
        self.state = {
            "ready": False,
            "stopped": False,
            "iface": iface,
            "channel": None,
            "hopping": False,
            "focusing": False,
            "focus_channel": None,
            "frames": 0,
            "parse_errors": 0,
            "last_frame_ts": None,
            "error": None,
            "monitor_mode": cfg.monitor_mode,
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

    def channels(self) -> list[int]:
        if self.cfg.lock_channel:
            return [int(self.cfg.lock_channel)]
        result: list[int] = []
        if "2.4" in self.cfg.bands:
            result.extend(self.cfg.channels_24)
        if "5" in self.cfg.bands:
            result.extend(self.cfg.channels_5)
        seen = set()
        unique = []
        for channel in result:
            if channel not in seen:
                seen.add(channel)
                unique.append(channel)
        return unique

    def apply_runtime_policy(
        self,
        *,
        hop_interval_ms: int | None = None,
        focus_channel: int | None = None,
        focus_until: float | None = None,
    ) -> None:
        """Apply a tiny-AI scanner policy without restarting capture."""
        with self._control_lock:
            if hop_interval_ms is not None:
                try:
                    ms = int(hop_interval_ms)
                except (TypeError, ValueError):
                    ms = None
                if ms is not None:
                    self._hop_interval_override_ms = max(50, min(5000, ms))
            if focus_channel is None or not focus_until:
                self._focus_channel = None
                self._focus_until_mono = 0.0
                self._focus_until_wall = 0.0
                return
            try:
                channel = int(focus_channel)
                until = float(focus_until)
            except (TypeError, ValueError):
                return
            remaining = until - time.time()
            if remaining <= 0:
                if self._focus_channel == channel:
                    self._focus_channel = None
                    self._focus_until_mono = 0.0
                    self._focus_until_wall = 0.0
                return
            if self._focus_channel != channel or abs(self._focus_until_wall - until) > 0.25:
                self._focus_channel = channel
                self._focus_until_mono = time.monotonic() + remaining
                self._focus_until_wall = until

    def start(self) -> None:
        if self.thread and self.thread.is_alive():
            return
        self.stop_event.clear()
        self.thread = threading.Thread(target=self._run, name="airwatch-wifi", daemon=True)
        self.thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self.stop_event.set()
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=timeout)

    def _run(self) -> None:
        sock = None
        error = None
        try:
            if self.cfg.monitor_mode:
                self.monitor.enable()
            channels = self.channels()
            if not channels:
                raise MonitorInterfaceError("No Wi-Fi channels are configured")
            failed: set[int] = set()

            def try_tune(channel: int) -> bool:
                try:
                    self.monitor.set_channel(channel)
                    return True
                except MonitorInterfaceError as exc:
                    failed.add(channel)
                    LOG.warning("Skipping channel %d: %s", channel, exc)
                    return False

            initial = None
            for candidate in list(channels):
                if try_tune(candidate):
                    initial = candidate
                    break
            channels = [c for c in channels if c not in failed]
            if initial is None or not channels:
                raise MonitorInterfaceError("No usable Wi-Fi channel found")
            index = channels.index(initial)
            hopping = len(channels) > 1 and not self.cfg.lock_channel
            self._status(channel=initial, hopping=hopping, ready=True, error=None)
            LOG.info(
                "Listening on %s, channel %d%s",
                self.iface, initial, " (hopping)" if hopping else "",
            )
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
            sock.bind((self.iface, 0))
            sock.setblocking(False)
            current_channel = initial
            hop_interval = max(0.05, self.cfg.hop_interval_ms / 1000.0)
            next_hop = time.monotonic() + hop_interval
            focusing_status = False
            while not self.stop_event.is_set():
                now_mono = time.monotonic()
                with self._control_lock:
                    hop_override = self._hop_interval_override_ms
                    focus_channel = self._focus_channel
                    focus_until_mono = self._focus_until_mono
                hop_interval = max(
                    0.05,
                    (hop_override if hop_override is not None else self.cfg.hop_interval_ms) / 1000.0,
                )
                focus_active = (
                    focus_channel
                    if focus_channel is not None and now_mono < focus_until_mono
                    else None
                )
                if focus_channel is not None and focus_active is None:
                    with self._control_lock:
                        if self._focus_channel == focus_channel and time.monotonic() >= self._focus_until_mono:
                            self._focus_channel = None
                            self._focus_until_mono = 0.0
                            self._focus_until_wall = 0.0
                if focus_active is not None and focus_active != current_channel:
                    if focus_active in channels and try_tune(focus_active):
                        current_channel = focus_active
                        index = channels.index(focus_active)
                    else:
                        # The AI asked for a channel we cannot tune; resume normal scanning.
                        if focus_active in channels:
                            channels.remove(focus_active)
                        with self._control_lock:
                            if self._focus_channel == focus_active:
                                self._focus_channel = None
                                self._focus_until_mono = 0.0
                                self._focus_until_wall = 0.0
                        focus_active = None
                        if len(channels) <= 1:
                            hopping = False
                if not channels:
                    raise MonitorInterfaceError("No usable Wi-Fi channel remains")
                if focus_active is not None and not focusing_status:
                    focusing_status = True
                    self._status(channel=current_channel, focusing=True, focus_channel=focus_active)
                elif focus_active is None and focusing_status:
                    focusing_status = False
                    self._status(focusing=False, focus_channel=None)
                    next_hop = time.monotonic()
                if focus_active is None and next_hop - now_mono > hop_interval:
                    # Let a faster AI hop setting take effect on the next hop.
                    next_hop = now_mono + hop_interval
                try:
                    readable, _, _ = select.select([sock], [], [], 0.25)
                except (OSError, ValueError):
                    if self.stop_event.is_set():
                        break
                    raise
                if readable:
                    try:
                        packet, _addr = sock.recvfrom(65535)
                    except BlockingIOError:
                        packet = b""
                    except OSError as exc:
                        if self.stop_event.is_set():
                            break
                        raise
                    if packet:
                        # The packet socket also taps outgoing network-stack
                        # Ethernet frames. Real monitor frames start with a
                        # Radiotap version byte of 0.
                        if packet[0] != 0:
                            continue
                        now = time.time()
                        frame = parse_80211(packet, ts=now, has_radiotap=True)
                        if frame is not None:
                            self._status(frames=self.state["frames"] + 1, last_frame_ts=now)
                            try:
                                self.on_frame(frame)
                            except Exception:
                                LOG.exception("Wi-Fi frame handler failed")
                        else:
                            self._status(parse_errors=self.state["parse_errors"] + 1)
                if focus_active is None and hopping and time.monotonic() >= next_hop:
                    # Drop channels the adapter/regulatory domain rejects and keep going.
                    tried = 0
                    tuned = False
                    while channels and tried < len(channels):
                        index = (index + 1) % len(channels)
                        channel = channels[index]
                        if try_tune(channel):
                            tuned = True
                            break
                        channels.pop(index)
                        index = (index - 1) % len(channels) if channels else 0
                        tried += 1
                    if not channels:
                        raise MonitorInterfaceError("No usable Wi-Fi channel remains")
                    if len(channels) <= 1:
                        hopping = False
                    if tuned:
                        current_channel = channels[index]
                        self._status(channel=current_channel, hopping=hopping)
                    next_hop = time.monotonic() + hop_interval
        except Exception as exc:
            error = str(exc)
            LOG.error("Wi-Fi monitor error: %s", exc)
            self._status(ready=False, error=error)
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            if self.cfg.monitor_mode:
                self.monitor.disable()
            self._status(ready=False, stopped=True, hopping=False, error=error)
            LOG.info("Wi-Fi monitor stopped")
