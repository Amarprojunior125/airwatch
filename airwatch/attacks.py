"""Catalog of attack / alert types used by Air Watch.

Each alert type has a category and a short human label. The catalog is used to
add a stable ``details.category`` and ``details.attack_label`` to stored
alerts, so the dashboard can group and show them clearly.
"""

from __future__ import annotations

from typing import Any

CATEGORY_LABELS = {
    "denial_of_service": "Denial of service",
    "rogue_access_point": "Rogue access point",
    "spoofing": "Spoofing / impersonation",
    "recon": "Scanning / reconnaissance",
    "spam": "Spam",
    "tracking": "Tracking",
    "insecure": "Insecure network",
    "other": "Other",
}

# type -> (category, short label)
ATTACK_CATALOG: dict[str, tuple[str, str]] = {
    # Wi-Fi denial of service
    "wifi_deauth_broadcast": ("denial_of_service", "Broadcast deauth"),
    "wifi_deauth": ("denial_of_service", "Deauth burst / flood"),
    "wifi_disassoc": ("denial_of_service", "Disassociation flood"),
    "wifi_disassoc_broadcast": ("denial_of_service", "Broadcast disassociation"),
    "wifi_auth_flood": ("denial_of_service", "Authentication flood"),
    "wifi_assoc_flood": ("denial_of_service", "Association flood"),
    "wifi_control_flood": ("denial_of_service", "Control frame flood"),
    "wifi_rts_flood": ("denial_of_service", "RTS flood"),
    "wifi_mgmt_flood": ("denial_of_service", "Management frame flood"),
    "wifi_action_flood": ("denial_of_service", "Action frame flood"),
    "wifi_fragmented_mgmt": ("denial_of_service", "Fragmented management frames"),
    "wifi_ssid_flood": ("denial_of_service", "SSID flood"),
    "wifi_beacon_flood": ("denial_of_service", "Beacon / SSID flood"),
    "wifi_probe_response_flood": ("denial_of_service", "Probe response flood"),
    # Wi-Fi rogue AP / impersonation
    "wifi_clone_ap": ("rogue_access_point", "Clone access point"),
    "wifi_evil_twin": ("rogue_access_point", "Evil twin"),
    "wifi_karma": ("rogue_access_point", "Karma / rogue AP"),
    "wifi_bssid_conflict": ("spoofing", "Same BSSID on two channels"),
    "wifi_security_downgrade": ("spoofing", "Security downgrade"),
    "wifi_wpa3_downgrade": ("spoofing", "WPA3 downgrade"),
    "wifi_bssid_rename": ("spoofing", "Network name changed"),
    "wifi_deauth_spoof": ("spoofing", "Spoofed deauth source"),
    "wifi_probe_response_spoof": ("spoofing", "Spoofed probe response"),
    "wifi_auth_anomaly": ("spoofing", "Abnormal authentication frames"),
    # Wi-Fi recon / insecure
    "wifi_probe_flood": ("recon", "Probe request flood"),
    "wifi_new_ap": ("recon", "New access point"),
    "wifi_wep_ap": ("insecure", "WEP network"),
    # BLE spam
    "ble_apple_spam": ("spam", "Apple popup spam"),
    "ble_samsung_spam": ("spam", "Samsung popup spam"),
    "ble_microsoft_spam": ("spam", "Microsoft Swift Pair spam"),
    "ble_google_spam": ("spam", "Google Fast Pair spam"),
    "ble_spam": ("spam", "BLE popup spam"),
    "ble_high_rate": ("spam", "High-rate BLE advertiser"),
    "ble_beacon_flood": ("spam", "BLE beacon flood"),
    # BLE denial of service / spoofing
    "ble_flood": ("denial_of_service", "BLE advertisement flood"),
    "ble_payload_replay": ("spoofing", "BLE payload replay"),
    "ble_address_churn": ("spoofing", "BLE address rotation storm"),
    "ble_name_spoof": ("spoofing", "BLE name impersonation"),
    "ble_ibeacon_clone": ("spoofing", "iBeacon clone / spoof"),
    "ble_eddystone_spam": ("spam", "Eddystone beacon spam"),
    # BLE tracking
    "ble_tracker": ("tracking", "Persistent BLE tracker"),
    "ble_findmy_tracker": ("tracking", "Find My tracker nearby"),
}


def attack_info(alert_type: str) -> dict[str, str] | None:
    """Return category/label info for an alert type, or None if unknown."""
    entry = ATTACK_CATALOG.get(alert_type)
    if entry is None:
        return None
    category, label = entry
    return {
        "category": category,
        "category_label": CATEGORY_LABELS.get(category, category),
        "attack_label": label,
    }


def annotate_details(alert_type: str, details: dict[str, Any]) -> None:
    """Add category and label to alert details when the type is known."""
    if not isinstance(details, dict):
        return
    info = attack_info(alert_type)
    if info is None:
        return
    details.setdefault("category", info["category"])
    details.setdefault("category_label", info["category_label"])
    details.setdefault("attack_label", info["attack_label"])
