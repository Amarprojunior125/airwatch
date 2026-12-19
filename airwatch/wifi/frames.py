"""Minimal passive 802.11 parser.

Only management and control headers are inspected. Data payloads are never
parsed or stored.
"""

from __future__ import annotations

import struct
import time

from ..models import WiFiFrame
from ..util import addr_to_str, freq_to_channel, now as _now

# Radiotap field order: (bit, size, alignment). Only the common fields needed
# for signal strength and channel are decoded. Unknown fields stop the walk.
_RADIOTAP_FIELDS = [
    (0, 8, 8),   # TSFT
    (1, 1, 1),   # Flags
    (2, 1, 1),   # Rate
    (3, 4, 2),   # Channel (frequency, flags)
    (4, 2, 2),   # FHSS
    (5, 1, 1),   # Antenna signal
    (6, 1, 1),   # Antenna noise
    (7, 2, 2),   # Lock quality
    (8, 2, 2),   # TX attenuation
    (9, 1, 1),   # dB TX power
    (10, 1, 1),  # Antenna
    (11, 1, 1),  # dB antenna signal
    (12, 1, 1),  # dB antenna noise
    (13, 2, 2),  # RX flags
    (14, 2, 2),  # TX flags
    (15, 1, 1),  # RTS retries
    (16, 1, 1),  # data retries
]


def parse_radiotap(data: bytes) -> tuple[int, int | None, int | None]:
    """Return (header_length, rssi_dbm, frequency_mhz). Raise ValueError if bad."""
    if len(data) < 8 or data[0] != 0:
        raise ValueError("not a radiotap frame")
    rt_len = struct.unpack_from("<H", data, 2)[0]
    if rt_len < 8 or rt_len > len(data):
        raise ValueError("invalid radiotap length")
    present = struct.unpack_from("<I", data, 4)[0]
    nwords = 1
    word = present
    while word & 0x80000000:
        if 4 + 4 * (nwords + 1) > rt_len:
            raise ValueError("truncated radiotap present words")
        word = struct.unpack_from("<I", data, 4 + 4 * nwords)[0]
        nwords += 1
    offset = 8 + 4 * (nwords - 1)
    # Note: offset currently points to the last read word; field area starts
    # after all present words.
    offset = 4 + 4 * nwords
    rssi = None
    freq = None
    for bit, size, align in _RADIOTAP_FIELDS:
        if not (present & (1 << bit)):
            continue
        if align > 1:
            offset = (offset + align - 1) & ~(align - 1)
        if offset + size > rt_len:
            break
        if bit == 3:
            raw_freq = struct.unpack_from("<H", data, offset)[0]
            freq = raw_freq or None
        elif bit == 5:
            rssi = struct.unpack_from("<b", data, offset)[0]
        offset += size
    return rt_len, rssi, freq


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _parse_rsn_akms(rsn: bytes) -> set[int]:
    akms: set[int] = set()
    if len(rsn) < 2:
        return akms
    pos = 2
    if len(rsn) < pos + 4:
        return akms
    pos += 4  # group cipher suite
    if len(rsn) < pos + 2:
        return akms
    pairwise_count = _u16(rsn, pos)
    pos += 2 + 4 * pairwise_count
    if len(rsn) < pos + 2:
        return akms
    akm_count = _u16(rsn, pos)
    pos += 2
    for _ in range(akm_count):
        if len(rsn) < pos + 4:
            break
        oui = rsn[pos:pos + 3]
        suite = rsn[pos + 3]
        if oui == b"\x00\x0f\xac":
            akms.add(suite)
        pos += 4
    return akms


def describe_security(capability: int | None, rsn: bytes | None, wpa: bytes | None) -> str:
    labels: list[str] = []
    if rsn:
        akms = _parse_rsn_akms(rsn)
        wpa3 = akms.intersection({8, 9, 12, 13, 18})
        wpa2 = akms - wpa3
        if wpa3 and wpa2:
            labels.append("WPA2/WPA3")
        elif wpa3:
            labels.append("WPA3")
        else:
            labels.append("WPA2")
    if wpa:
        labels.append("WPA")
    if labels:
        # WPA vendor IE plus RSN is normally WPA/WPA2 transition.
        if len(labels) == 2 and set(labels) == {"WPA2", "WPA"}:
            return "WPA/WPA2"
        return "/".join(labels)
    if capability is None:
        return "Unknown"
    if capability & 0x0010:
        return "WEP"
    return "Open"


def parse_information_elements(data: bytes) -> dict:
    """Parse 802.11 information elements into SSID, channel and security IEs."""
    result: dict = {"ssid": "", "hidden_ssid": True, "channel": None, "rsn": None, "wpa": None}
    pos = 0
    while pos + 2 <= len(data):
        tag = data[pos]
        length = data[pos + 1]
        pos += 2
        if pos + length > len(data):
            break
        value = data[pos:pos + length]
        pos += length
        if tag == 0:
            if length == 0 or not value.strip(b"\x00"):
                result["ssid"] = ""
                result["hidden_ssid"] = True
            else:
                result["ssid"] = value.replace(b"\x00", b"").decode("utf-8", "replace")
                result["hidden_ssid"] = False
        elif tag == 3 and length >= 1:
            result["channel"] = value[0]
        elif tag == 48:
            result["rsn"] = value
        elif tag == 221 and len(value) >= 4:
            if value[:4] == b"\x00\x50\xf2\x01":
                result["wpa"] = value[4:]
    return result


def _parse_mgmt_body(subtype: int, body: bytes) -> dict:
    parsed: dict = {}
    if subtype in (5, 8):  # probe response / beacon
        if len(body) < 12:
            return parsed
        capability = _u16(body, 10)
        ies = parse_information_elements(body[12:])
        parsed.update(ies)
        parsed["security"] = describe_security(capability, ies.get("rsn"), ies.get("wpa"))
    elif subtype == 4:  # probe request
        ies = parse_information_elements(body)
        parsed.update(ies)
    elif subtype in (0, 2):  # association / reassociation request
        if subtype == 0:
            ies_data = body[4:] if len(body) >= 4 else b""
        else:
            ies_data = body[10:] if len(body) >= 10 else b""
        ies = parse_information_elements(ies_data)
        parsed.update(ies)
        if len(body) >= 2:
            parsed["security"] = describe_security(_u16(body, 0), ies.get("rsn"), ies.get("wpa"))
    elif subtype in (1, 3):  # association response
        if len(body) >= 4:
            parsed["status_code"] = _u16(body, 2)
        if len(body) >= 6:
            ies = parse_information_elements(body[6:])
            parsed.update(ies)
    elif subtype in (10, 12):  # disassociation / deauthentication
        if len(body) >= 2:
            parsed["reason_code"] = _u16(body, 0)
    elif subtype == 11:  # authentication
        if len(body) >= 6:
            parsed["auth_alg"] = _u16(body, 0)
            parsed["auth_seq"] = _u16(body, 2)
            parsed["status_code"] = _u16(body, 4)
    elif subtype == 13:  # action
        if len(body) >= 1:
            parsed["category"] = body[0]
    return parsed


def parse_80211(
    data: bytes,
    ts: float | None = None,
    has_radiotap: bool = True,
) -> WiFiFrame | None:
    """Parse one captured frame. Returns None for malformed or unsupported input."""
    if not data:
        return None
    timestamp = _now() if ts is None else float(ts)
    offset = 0
    rssi = None
    freq = None
    rt_len = 0
    if has_radiotap:
        try:
            rt_len, rssi, freq = parse_radiotap(data)
        except (ValueError, struct.error):
            return None
        offset = rt_len
    if offset + 10 > len(data):
        return None
    payload = data[offset:]
    if len(payload) < 10:
        return None
    fc = _u16(payload, 0)
    version = fc & 0x0003
    if version != 0:
        return None
    frame_type = (fc >> 2) & 0x0003
    subtype = (fc >> 4) & 0x000F
    flags = (fc >> 8) & 0xFF
    order = (flags >> 7) & 0x01
    duration = _u16(payload, 2)
    addr1 = addr_to_str(payload[4:10])
    addr2 = addr_to_str(payload[10:16]) if len(payload) >= 16 else ""
    addr3 = addr_to_str(payload[16:22]) if len(payload) >= 22 else ""

    fragment = 0
    if frame_type == 0:
        if len(payload) < 24:
            return None
        seq_word = _u16(payload, 22)
        seq = seq_word >> 4
        fragment = seq_word & 0x000F
        body_offset = 24
        # HT Control may follow the management header when the Order bit is set.
        if order and len(payload) >= 28:
            body_offset = 28
        body = payload[body_offset:]
        extra = _parse_mgmt_body(subtype, body)
    elif frame_type == 1:
        seq = 0
        body_offset = 10
        body = payload[body_offset:] if len(payload) > body_offset else b""
        extra = {}
    elif frame_type == 2:
        if len(payload) < 24:
            return None
        seq_word = _u16(payload, 22)
        seq = seq_word >> 4
        fragment = seq_word & 0x000F
        body_offset = 24
        body = payload[body_offset:] if len(payload) > body_offset else b""
        extra = {}
    else:
        seq = 0
        body_offset = 10
        body = payload[body_offset:] if len(payload) > body_offset else b""
        extra = {}

    channel = extra.get("channel") or freq_to_channel(freq)
    frame = WiFiFrame(
        ts=timestamp,
        frame_type=frame_type,
        subtype=subtype,
        flags=flags,
        duration=duration,
        addr1=addr1,
        addr2=addr2,
        addr3=addr3,
        seq=seq,
        fragment=fragment,
        rssi=rssi,
        channel=channel,
        ssid=extra.get("ssid"),
        security=extra.get("security"),
        reason_code=extra.get("reason_code"),
        status_code=extra.get("status_code"),
        auth_seq=extra.get("auth_seq"),
        category=extra.get("category"),
        body_len=len(body),
        radiotap_len=rt_len,
        extra={k: v for k, v in extra.items() if k not in {
            "ssid", "channel", "security", "reason_code", "status_code", "auth_seq", "category"
        }},
    )
    return frame
