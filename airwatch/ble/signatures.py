"""BLE popup-spam advertisement signatures.

These are detection signatures only. Nothing here transmits BLE data.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from ..models import BleAdvertisement

APPLE_COMPANY_ID = 0x004C
SAMSUNG_COMPANY_ID = 0x0075
MICROSOFT_COMPANY_ID = 0x0006
GOOGLE_COMPANY_ID = 0x00E0
FAST_PAIR_UUID = "fe2c"
EDDYSTONE_UUID = "feaa"
IBEACON_TYPE = 0x02

APPLE_SUBTYPES = {
    0x02: ("apple_ibeacon", "Apple iBeacon", False),
    0x05: ("apple_airdrop", "Apple AirDrop", True),
    0x07: ("apple_proximity_pairing", "Apple proximity pairing", True),
    0x09: ("apple_airplay", "Apple AirPlay", True),
    0x0B: ("apple_magic_switch", "Apple Magic Switch", True),
    0x0C: ("apple_handoff", "Apple Handoff", True),
    0x0D: ("apple_device_action", "Apple device action", True),
    0x0E: ("apple_tethering_target", "Apple tethering target", True),
    0x0F: ("apple_tethering_source", "Apple tethering source", True),
    0x10: ("apple_nearby_action", "Apple Nearby Action", True),
    0x12: ("apple_findmy", "Apple Find My", False),
}


@dataclass(frozen=True)
class BLEMatch:
    family: str
    label: str
    subtype: str
    spam_candidate: bool
    company_id: int | None = None
    uuid: str | None = None


def normalize_uuid(value: str) -> str:
    return (value or "").lower().replace("-", "")


def is_fast_pair_uuid(value: str) -> bool:
    normalized = normalize_uuid(value)
    return normalized == FAST_PAIR_UUID or normalized.startswith("0000" + FAST_PAIR_UUID)


def is_eddystone_uuid(value: str) -> bool:
    normalized = normalize_uuid(value)
    return normalized == EDDYSTONE_UUID or normalized.startswith("0000" + EDDYSTONE_UUID)


def ibeacon_info(ad: BleAdvertisement) -> dict | None:
    """Parse an Apple iBeacon payload if present."""
    data = ad.manufacturer_data.get(APPLE_COMPANY_ID)
    if not data or len(data) < 23:
        return None
    if data[0] != IBEACON_TYPE or data[1] != 0x15:
        return None
    return {
        "uuid": data[2:18].hex(),
        "major": int.from_bytes(data[18:20], "big"),
        "minor": int.from_bytes(data[20:22], "big"),
        "tx_power": int.from_bytes(data[22:23], "big", signed=True),
    }


def spam_alert_type(family: str) -> str:
    """Return a distinct alert type for each popup-spam family."""
    if family.startswith("apple_"):
        return "ble_apple_spam"
    if family == "samsung":
        return "ble_samsung_spam"
    if family == "microsoft_swift_pair":
        return "ble_microsoft_spam"
    if family == "google_fast_pair":
        return "ble_google_spam"
    return "ble_spam"


def payload_hash(ad: BleAdvertisement) -> str:
    """Stable hash of advertisement payload, ignoring address and RSSI."""
    parts: list[bytes] = []
    for company_id in sorted(ad.manufacturer_data):
        parts.append(b"M" + int(company_id).to_bytes(2, "little", signed=False) + bytes(ad.manufacturer_data[company_id]))
    for uuid in sorted(ad.service_data):
        parts.append(b"S" + normalize_uuid(uuid).encode("ascii", "ignore") + bytes(ad.service_data[uuid]))
    for uuid in sorted(ad.service_uuids):
        parts.append(b"U" + normalize_uuid(uuid).encode("ascii", "ignore"))
    if ad.name:
        parts.append(b"N" + ad.name.encode("utf-8", "replace").lower())
    if not parts:
        return ""
    digest = hashlib.sha256(b"|".join(parts)).hexdigest()
    return digest[:16]


def classify_advertisement(ad: BleAdvertisement) -> list[BLEMatch]:
    matches: list[BLEMatch] = []
    seen: set[str] = set()

    def add(match: BLEMatch) -> None:
        # Keep the most specific label for a family but do not duplicate families
        # unless they represent different provider signatures (e.g. uuid vs company).
        key = match.subtype if match.family == "apple_continuity" else match.family
        if key in seen:
            return
        seen.add(key)
        matches.append(match)

    apple_data = ad.manufacturer_data.get(APPLE_COMPANY_ID)
    if apple_data is not None:
        subtype = apple_data[0] if apple_data else None
        if subtype in APPLE_SUBTYPES:
            family, label, candidate = APPLE_SUBTYPES[subtype]
        else:
            family, label, candidate = (
                "apple_continuity",
                "Apple Continuity (type 0x%02x)" % subtype if subtype is not None else "Apple Continuity",
                True,
            )
        add(BLEMatch(family, label, "apple_0x%02x" % subtype if subtype is not None else "apple_unknown",
                     candidate, company_id=APPLE_COMPANY_ID))

    samsung_data = ad.manufacturer_data.get(SAMSUNG_COMPANY_ID)
    if samsung_data is not None:
        add(BLEMatch("samsung", "Samsung proximity advertisement", "samsung",
                     True, company_id=SAMSUNG_COMPANY_ID))

    microsoft_data = ad.manufacturer_data.get(MICROSOFT_COMPANY_ID)
    if microsoft_data is not None:
        add(BLEMatch("microsoft_swift_pair", "Microsoft Swift Pair", "microsoft",
                     True, company_id=MICROSOFT_COMPANY_ID))

    google_data = ad.manufacturer_data.get(GOOGLE_COMPANY_ID)
    if google_data is not None:
        add(BLEMatch("google_fast_pair", "Google Fast Pair", "google_company",
                     True, company_id=GOOGLE_COMPANY_ID))

    for uuid in list(ad.service_uuids) + list(ad.service_data.keys()):
        if is_fast_pair_uuid(uuid):
            add(BLEMatch("google_fast_pair", "Google Fast Pair", "google_uuid",
                         True, uuid=normalize_uuid(uuid)))
            break

    for uuid in list(ad.service_uuids) + list(ad.service_data.keys()):
        if is_eddystone_uuid(uuid):
            add(BLEMatch("eddystone", "Eddystone beacon", "eddystone",
                         False, uuid=normalize_uuid(uuid)))
            break

    return matches
