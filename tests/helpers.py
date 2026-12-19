"""Synthetic 802.11 packet builders for tests."""

from __future__ import annotations

import struct

BROADCAST = "ff:ff:ff:ff:ff:ff"


def mac(value: str) -> bytes:
    return bytes(int(part, 16) for part in value.split(":"))


def ie(tag: int, data: bytes) -> bytes:
    return bytes([tag, len(data)]) + data


def rsn_ie(akms=(2,)) -> bytes:
    body = struct.pack("<H", 1)
    body += b"\x00\x0f\xac\x04"  # group cipher: CCMP
    body += struct.pack("<H", 1) + b"\x00\x0f\xac\x04"  # pairwise: CCMP
    body += struct.pack("<H", len(akms))
    for akm in akms:
        body += b"\x00\x0f\xac" + bytes([akm])
    return ie(48, body)


def wpa_ie() -> bytes:
    body = b"\x00\x50\xf2\x01" + struct.pack("<H", 1)
    body += b"\x00\x0f\xac\x04" + struct.pack("<H", 1) + b"\x00\x0f\xac\x04"
    body += struct.pack("<H", 1) + b"\x00\x0f\xac\x02"
    return ie(221, body)


def radiotap(payload: bytes, rssi: int = -50, freq: int = 2437) -> bytes:
    # Present bits: Channel (3) and Antenna signal (5).
    present = (1 << 3) | (1 << 5)
    fields = struct.pack("<HH", freq, 0x00A0) + struct.pack("<b", rssi)
    header_len = 8 + len(fields)
    return struct.pack("<BBHI", 0, 0, header_len, present) + fields + payload


def frame(
    subtype: int,
    frame_type: int = 0,
    addr1: str = BROADCAST,
    addr2: str = "aa:bb:cc:dd:ee:01",
    addr3: str = "aa:bb:cc:dd:ee:01",
    body: bytes = b"",
    flags: int = 0,
    seq: int = 0,
) -> bytes:
    fc = (frame_type << 2) | (subtype << 4) | ((flags & 0xFF) << 8)
    header = struct.pack("<HH", fc, 0)
    header += mac(addr1) + mac(addr2) + mac(addr3)
    header += struct.pack("<H", (seq & 0x0FFF) << 4)
    return header + body


def beacon_bytes(
    ssid: str,
    bssid: str,
    channel: int = 6,
    security: str = "WPA2",
    rssi: int = -45,
    freq: int | None = None,
) -> bytes:
    name = ssid.encode("utf-8")
    ies = ie(0, name) + ie(3, bytes([channel]))
    if security in ("WPA2", "WPA3", "WPA2/WPA3"):
        if security == "WPA2":
            akms = (2,)
        elif security == "WPA3":
            akms = (8,)
        else:
            akms = (2, 8)
        ies += rsn_ie(akms)
    elif security == "WPA":
        ies += wpa_ie()
    capability = 0x0001
    if security in ("WPA2", "WPA3", "WPA2/WPA3", "WPA", "WEP"):
        capability |= 0x0010
    body = b"\x00" * 8 + struct.pack("<HH", 100, capability) + ies
    if freq is None:
        freq = 2437 if channel <= 14 else 5180 + (channel - 36) * 5
    raw = frame(8, addr1=BROADCAST, addr2=bssid, addr3=bssid, body=body)
    return radiotap(raw, rssi=rssi, freq=freq)


def probe_response_bytes(
    ssid: str,
    bssid: str,
    channel: int = 6,
    security: str = "WPA2",
    rssi: int = -45,
) -> bytes:
    ies = ie(0, ssid.encode("utf-8")) + ie(3, bytes([channel]))
    if security in ("WPA2", "WPA3", "WPA2/WPA3"):
        ies += rsn_ie((2,) if security == "WPA2" else ((8,) if security == "WPA3" else (2, 8)))
    capability = 0x0001 | (0x0010 if security != "Open" else 0)
    body = b"\x00" * 8 + struct.pack("<HH", 100, capability) + ies
    raw = frame(5, addr1="11:22:33:44:55:66", addr2=bssid, addr3=bssid, body=body)
    return radiotap(raw, rssi=rssi, freq=2437)


def deauth_bytes(src: str, dst: str, bssid: str, reason: int = 7, rssi: int = -40) -> bytes:
    raw = frame(12, addr1=dst, addr2=src, addr3=bssid, body=struct.pack("<H", reason))
    return radiotap(raw, rssi=rssi, freq=2437)


def probe_request_bytes(src: str, ssid: str = "", rssi: int = -55) -> bytes:
    body = ie(0, ssid.encode("utf-8")) + ie(1, b"\x82\x84")
    raw = frame(4, addr1=BROADCAST, addr2=src, addr3=BROADCAST, body=body)
    return radiotap(raw, rssi=rssi, freq=2437)
