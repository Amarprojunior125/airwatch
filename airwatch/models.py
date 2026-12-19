"""Data models shared by detectors, storage, web and LCD."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITIES = tuple(SEVERITY_RANK)

FRAME_TYPE_NAMES = {0: "management", 1: "control", 2: "data", 3: "extension"}

MGMT_SUBTYPES = {
    0: "association_request",
    1: "association_response",
    2: "reassociation_request",
    3: "reassociation_response",
    4: "probe_request",
    5: "probe_response",
    6: "timing_advertisement",
    7: "reserved",
    8: "beacon",
    9: "atim",
    10: "disassociation",
    11: "authentication",
    12: "deauthentication",
    13: "action",
    14: "action_no_ack",
    15: "reserved",
}

CTRL_SUBTYPES = {
    0: "reserved",
    1: "reserved",
    2: "trigger",
    3: "tack",
    4: "beamforming_report_poll",
    5: "vht_ndp",
    6: "control_wrapper",
    7: "control_wrapper",
    8: "block_ack_request",
    9: "block_ack",
    10: "ps_poll",
    11: "rts",
    12: "cts",
    13: "ack",
    14: "cf_end",
    15: "cf_end_cf_ack",
}

DATA_SUBTYPES = {
    0: "data",
    1: "data_cf_ack",
    2: "data_cf_poll",
    3: "data_cf_ack_cf_poll",
    4: "null",
    5: "cf_ack",
    6: "cf_poll",
    7: "cf_ack_cf_poll",
    8: "qos_data",
    9: "qos_data_cf_ack",
    10: "qos_data_cf_poll",
    11: "qos_data_cf_ack_cf_poll",
    12: "qos_null",
    13: "reserved",
    14: "qos_cf_poll",
    15: "qos_cf_ack_cf_poll",
}

REASON_CODES = {
    1: "unspecified",
    2: "previous authentication invalid",
    3: "station leaving",
    4: "inactivity",
    5: "AP busy",
    6: "class 2 frame from unauthenticated station",
    7: "class 3 frame from unassociated station",
    8: "station leaving BSS",
    9: "station not authenticated",
    15: "4-way handshake timeout",
    16: "group key handshake timeout",
    17: "IE in 4-way handshake different",
    18: "invalid group cipher",
    19: "invalid pairwise cipher",
    20: "invalid AKMP",
    21: "unsupported RSNE version",
    22: "invalid RSNE capabilities",
    23: "802.1X authentication failed",
    24: "cipher suite rejected",
    25: "temporary limited service",
    26: "disassociation due to non-802.11 reason",
}


@dataclass
class WiFiFrame:
    ts: float
    frame_type: int
    subtype: int
    flags: int = 0
    duration: int = 0
    addr1: str = ""
    addr2: str = ""
    addr3: str = ""
    seq: int = 0
    fragment: int = 0
    rssi: int | None = None
    channel: int | None = None
    ssid: str | None = None
    security: str | None = None
    reason_code: int | None = None
    status_code: int | None = None
    auth_seq: int | None = None
    category: int | None = None
    body_len: int = 0
    radiotap_len: int = 0
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def frame_type_name(self) -> str:
        return FRAME_TYPE_NAMES.get(self.frame_type, "unknown")

    @property
    def subtype_name(self) -> str:
        if self.frame_type == 0:
            return MGMT_SUBTYPES.get(self.subtype, "reserved")
        if self.frame_type == 1:
            return CTRL_SUBTYPES.get(self.subtype, "reserved")
        if self.frame_type == 2:
            return DATA_SUBTYPES.get(self.subtype, "reserved")
        return "extension"

    @property
    def is_mgmt(self) -> bool:
        return self.frame_type == 0

    @property
    def is_ctrl(self) -> bool:
        return self.frame_type == 1

    @property
    def is_data(self) -> bool:
        return self.frame_type == 2

    @property
    def bssid(self) -> str:
        return self.addr3 if self.is_mgmt else ""

    @property
    def is_broadcast_dest(self) -> bool:
        return (self.addr1 or "").lower() == "ff:ff:ff:ff:ff:ff"

    @property
    def reason_text(self) -> str:
        if self.reason_code is None:
            return ""
        return REASON_CODES.get(self.reason_code, "reason %s" % self.reason_code)


@dataclass
class AccessPoint:
    bssid: str
    ssid: str
    security: str
    channel: int | None
    first_seen: float
    last_seen: float
    known: bool = False
    seen_count: int = 1
    last_rssi: int | None = None

    @property
    def hidden(self) -> bool:
        return not self.ssid or self.ssid == "<hidden>"

    @property
    def display_ssid(self) -> str:
        return "<hidden>" if self.hidden else self.ssid

    def to_dict(self) -> dict[str, Any]:
        return {
            "bssid": self.bssid,
            "ssid": self.display_ssid,
            "security": self.security,
            "channel": self.channel,
            "rssi": self.last_rssi,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "known": bool(self.known),
            "seen_count": self.seen_count,
            "hidden": self.hidden,
        }


@dataclass
class BleAdvertisement:
    ts: float
    address: str
    name: str | None = None
    rssi: int | None = None
    manufacturer_data: dict[int, bytes] = field(default_factory=dict)
    service_data: dict[str, bytes] = field(default_factory=dict)
    service_uuids: list[str] = field(default_factory=list)
    tx_power: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ts": self.ts,
            "address": self.address,
            "name": self.name,
            "rssi": self.rssi,
            "manufacturer_ids": sorted(self.manufacturer_data),
        }


@dataclass
class BleDevice:
    address: str
    name: str | None
    rssi: int | None
    first_seen: float
    last_seen: float
    ad_count: int = 1
    family: str | None = None
    manufacturer_ids: list[int] = field(default_factory=list)
    service_uuids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "name": self.name,
            "rssi": self.rssi,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "ad_count": self.ad_count,
            "family": self.family,
            "manufacturer_ids": self.manufacturer_ids,
            "service_uuids": self.service_uuids,
        }


@dataclass
class Alert:
    ts: float
    source: str
    type: str
    severity: str
    title: str
    summary: str
    details: dict[str, Any] = field(default_factory=dict)
    acknowledged: bool = False
    acked_ts: float | None = None
    id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "ts": self.ts,
            "source": self.source,
            "type": self.type,
            "severity": self.severity,
            "title": self.title,
            "summary": self.summary,
            "details": self.details,
            "acknowledged": bool(self.acknowledged),
            "acked_ts": self.acked_ts,
        }
