"""Small shared helpers for Air Watch."""

from __future__ import annotations

import math
import time


def now() -> float:
    return time.time()


def addr_to_str(raw: bytes) -> str:
    return ":".join("%02x" % b for b in raw[:6])


def is_broadcast(addr: str) -> bool:
    return (addr or "").lower() == "ff:ff:ff:ff:ff:ff"


def is_group(addr: str) -> bool:
    try:
        first = int((addr or "").split(":")[0], 16)
    except (ValueError, IndexError):
        return False
    return bool(first & 0x01)


def is_random_ble_address(addr: str) -> bool:
    """True for a random/private BLE address (locally administered bit set)."""
    try:
        first = int((addr or "").split(":")[0], 16)
    except (ValueError, IndexError):
        return False
    return bool(first & 0x02)


def channel_to_freq(channel: int) -> int:
    if channel == 14:
        return 2484
    if 1 <= channel <= 13:
        return 2407 + channel * 5
    if 32 <= channel <= 177:
        return 5000 + channel * 5
    raise ValueError("Unsupported Wi-Fi channel: %r" % channel)


def freq_to_channel(freq: int | None) -> int | None:
    if not freq:
        return None
    if freq == 2484:
        return 14
    if 2412 <= freq <= 2472:
        return (freq - 2407) // 5
    if 5000 <= freq <= 5895:
        return (freq - 5000) // 5
    return None


def format_duration(seconds: float) -> str:
    try:
        seconds = max(0, int(seconds))
    except (TypeError, ValueError):
        return "--"
    days, seconds = divmod(seconds, 86400)
    hours, seconds = divmod(seconds, 3600)
    minutes, seconds = divmod(seconds, 60)
    if days:
        return "%dd %02dh %02dm" % (days, hours, minutes)
    if hours:
        return "%dh %02dm" % (hours, minutes)
    if minutes:
        return "%dm %02ds" % (minutes, seconds)
    return "%ds" % seconds


def format_clock(ts: float | None) -> str:
    if not ts:
        return "--:--:--"
    return time.strftime("%H:%M:%S", time.localtime(ts))


def truncate(text: str, size: int) -> str:
    text = "" if text is None else str(text)
    if len(text) <= size:
        return text
    return text[: max(0, size - 1)] + "…"


def safe_int(value, default=None):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def safe_float(value, default=0.0):
    try:
        result = float(value)
    except (TypeError, ValueError):
        return default
    return result if math.isfinite(result) else default
