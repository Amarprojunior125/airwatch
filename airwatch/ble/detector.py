"""BLE spam and flood detector."""

from __future__ import annotations

import time
from collections import Counter, deque
from typing import Callable

from ..alerting import AlertEmitter
from ..config import BLEConfig
from ..models import Alert, BleAdvertisement, BleDevice
from ..store import Store
from .signatures import (
    BLEMatch,
    classify_advertisement,
    ibeacon_info,
    is_eddystone_uuid,
    payload_hash,
    spam_alert_type,
)


class BLEDetector:
    def __init__(
        self,
        cfg: BLEConfig,
        store: Store,
        emitter: AlertEmitter,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.cfg = cfg
        self.store = store
        self.emitter = emitter
        self.clock = clock
        maxlen = 3000
        self._family_events: dict[str, deque] = {}
        self._payload_events: dict[str, deque] = {}
        self._address_family_events: dict[tuple[str, str], deque] = {}
        self._address_all_events: dict[str, deque] = {}
        self._all_events: deque = deque(maxlen=maxlen)
        self._churn_events: deque = deque(maxlen=maxlen)
        self._name_events: dict[str, deque] = {}
        self._ibeacon_events: dict[str, deque] = {}
        self._eddystone_events: deque = deque(maxlen=maxlen)
        self._beacon_advertisers: dict[str, float] = {}
        self._findmy_state: dict[str, list[float]] = {}
        self._devices: dict[str, BleDevice] = {}
        self._family_seen: Counter = Counter()
        self.stats = {
            "advertisements": 0,
            "devices": 0,
            "last_ad_ts": None,
            "last_spam_family": None,
        }

    def _emit(self, **kwargs) -> Alert | None:
        return self.emitter.emit(source="ble", **kwargs)

    @staticmethod
    def _prune(events: deque, cutoff: float) -> None:
        while events and events[0][0] < cutoff:
            events.popleft()

    def _update_device(self, ad: BleAdvertisement, ts: float, match: BLEMatch | None) -> None:
        address = (ad.address or "unknown").lower()
        device = self._devices.get(address)
        manufacturer_ids = sorted(ad.manufacturer_data)
        uuids = list(dict.fromkeys([u.lower() for u in ad.service_uuids]))
        if device is None:
            device = BleDevice(
                address=address,
                name=ad.name,
                rssi=ad.rssi,
                first_seen=ts,
                last_seen=ts,
                ad_count=1,
                family=match.family if match else None,
                manufacturer_ids=manufacturer_ids,
                service_uuids=uuids,
            )
            self._devices[address] = device
            self.stats["devices"] = len(self._devices)
        else:
            device.ad_count += 1
            device.last_seen = ts
            if ad.name:
                device.name = ad.name
            if ad.rssi is not None:
                device.rssi = ad.rssi
            if match and not device.family:
                device.family = match.family
            device.manufacturer_ids = sorted(set(device.manufacturer_ids).union(manufacturer_ids))
            device.service_uuids = list(dict.fromkeys(device.service_uuids + uuids))
        if len(self._devices) > 5000:
            oldest = sorted(self._devices.values(), key=lambda d: d.last_seen)[:1000]
            for item in oldest:
                self._devices.pop(item.address, None)
            self.stats["devices"] = len(self._devices)

    def handle_advertisement(self, ad: BleAdvertisement) -> None:
        ts = ad.ts if ad.ts is not None else self.clock()
        self.stats["advertisements"] += 1
        self.stats["last_ad_ts"] = ts
        address = (ad.address or "unknown").lower()
        matches = classify_advertisement(ad)
        primary = next((m for m in matches if m.spam_candidate), matches[0] if matches else None)
        self._update_device(ad, ts, primary)
        payload = payload_hash(ad)
        self._check_address_churn(ts, address)
        self._check_name_spoof(ad, ts, address)
        self._check_beacon_attacks(ad, ts, address)
        self._check_trackers(ad, ts, address, matches)

        # Total advertisement rate. A high count from a few fixed addresses is
        # common for legitimate pairing-mode devices; a flood needs either many
        # addresses or high volume across several addresses.
        self._all_events.append((ts, address))
        self._prune(self._all_events, ts - self.cfg.flood_window_seconds)
        total_count = len(self._all_events)
        unique_all = len({e[1] for e in self._all_events})
        flood_unique_with_count = max(3, self.cfg.flood_unique_addresses // 2)
        if unique_all >= self.cfg.flood_unique_addresses or (
            total_count >= self.cfg.flood_alert_count and unique_all >= flood_unique_with_count
        ):
            self._emit(
                type="ble_flood",
                severity="high",
                title="BLE advertisement flood",
                summary="%d BLE adverts from %d addresses in %.0fs."
                % (total_count, unique_all, self.cfg.flood_window_seconds),
                key="ble_flood",
                details={
                    "count": total_count,
                    "unique_addresses": unique_all,
                    "window_seconds": self.cfg.flood_window_seconds,
                },
                ts=ts,
            )

        # Generic high-rate advertiser, even without a known popup signature.
        per_addr = self._address_all_events.setdefault(address, deque(maxlen=500))
        per_addr.append((ts,))
        self._prune(per_addr, ts - self.cfg.address_window_seconds)
        if primary is None and len(per_addr) >= self.cfg.generic_address_alert_count:
            severity = "high" if len(per_addr) >= self.cfg.generic_address_alert_count * 2 else "medium"
            self._emit(
                type="ble_high_rate",
                severity=severity,
                title="High-rate BLE advertiser",
                summary="%s sent %d adverts in %.0fs."
                % (address, len(per_addr), self.cfg.address_window_seconds),
                key="ble_high_rate:%s" % address,
                details={
                    "address": address,
                    "name": ad.name,
                    "count": len(per_addr),
                    "window_seconds": self.cfg.address_window_seconds,
                    "family": primary.family if primary else None,
                    "rssi": ad.rssi,
                },
                ts=ts,
            )

        for match in matches:
            if not match.spam_candidate:
                continue
            self._family_seen[match.family] += 1
            self._check_family_burst(ad, match, ts, address)
            self._check_address_burst(ad, match, ts, address)

        if payload and primary is not None:
            events = self._payload_events.setdefault(payload, deque(maxlen=1000))
            events.append((ts, address, primary.family, primary.label))
            self._prune(events, ts - self.cfg.payload_window_seconds)
            unique_addresses = {e[1] for e in events}
            if (
                len(events) >= self.cfg.payload_repeat_count
                and len(unique_addresses) >= self.cfg.payload_unique_addresses
            ):
                self._emit(
                    type="ble_payload_replay",
                    severity="high",
                    title="BLE spam payload sent from many addresses",
                    summary="The same %s payload was sent by %d addresses in %.0fs."
                    % (primary.label, len(unique_addresses), self.cfg.payload_window_seconds),
                    key="ble_payload:%s" % payload,
                    details={
                        "payload_hash": payload,
                        "family": primary.family,
                        "label": primary.label,
                        "count": len(events),
                        "unique_addresses": len(unique_addresses),
                        "window_seconds": self.cfg.payload_window_seconds,
                        "addresses": sorted(unique_addresses)[:10],
                    },
                    ts=ts,
                )

    def _check_family_burst(self, ad: BleAdvertisement, match: BLEMatch,
                            ts: float, address: str) -> bool:
        events = self._family_events.setdefault(match.family, deque(maxlen=3000))
        events.append((ts, address, match.label))
        self._prune(events, ts - self.cfg.family_window_seconds)
        count = len(events)
        unique = len({e[1] for e in events})
        required_unique = self.cfg.family_unique_addresses
        if match.family == "microsoft_swift_pair":
            # Several home devices can emit Swift Pair at once. Require a wider
            # address spread before calling it spam; rotating spammers use many.
            required_unique = max(required_unique, 6)
        if count < self.cfg.family_alert_count or unique < required_unique:
            return False
        severity = "high" if count >= self.cfg.family_high_count else "medium"
        alert = self._emit(
            type=spam_alert_type(match.family),
            severity=severity,
            title="Possible BLE spam: %s" % match.label,
            summary="%d %s adverts from %d addresses in %.0fs."
            % (count, match.label, unique, self.cfg.family_window_seconds),
            key="ble_family:%s" % match.family,
            details={
                "family": match.family,
                "label": match.label,
                "subtype": match.subtype,
                "count": count,
                "unique_addresses": unique,
                "window_seconds": self.cfg.family_window_seconds,
                "recent_addresses": [e[1] for e in list(events)[-8:]],
                "last_rssi": ad.rssi,
            },
            ts=ts,
        )
        return alert is not None

    def _check_address_burst(self, ad: BleAdvertisement, match: BLEMatch,
                             ts: float, address: str) -> None:
        # Windows PCs and some accessories legitimately emit Swift Pair adverts
        # at a high rate from one address. Treat Swift Pair as spam only when
        # many addresses or repeated payloads are involved.
        if match.family == "microsoft_swift_pair":
            return
        key = (address, match.family)
        events = self._address_family_events.setdefault(key, deque(maxlen=500))
        events.append((ts,))
        self._prune(events, ts - self.cfg.address_window_seconds)
        count = len(events)
        if count < self.cfg.address_alert_count:
            return
        severity = "high" if count >= self.cfg.address_high_count else "medium"
        self._emit(
            type=spam_alert_type(match.family),
            severity=severity,
            title="High-rate BLE popup advertiser",
            summary="%s sent %d %s adverts in %.0fs."
            % (address, count, match.label, self.cfg.address_window_seconds),
            key="ble_addr:%s:%s" % (address, match.family),
            details={
                "address": address,
                "name": ad.name,
                "family": match.family,
                "label": match.label,
                "subtype": match.subtype,
                "count": count,
                "window_seconds": self.cfg.address_window_seconds,
                "rssi": ad.rssi,
            },
            ts=ts,
        )

    # ── additional BLE attack checks ────────────────────────────────────
    def _check_address_churn(self, ts: float, address: str) -> None:
        self._churn_events.append((ts, address))
        self._prune(self._churn_events, ts - self.cfg.address_churn_window_seconds)
        unique = len({e[1] for e in self._churn_events})
        if unique < self.cfg.address_churn_unique:
            return
        self._emit(
            type="ble_address_churn",
            severity="medium",
            title="BLE address rotation storm",
            summary="%d different BLE addresses in %.0fs."
            % (unique, self.cfg.address_churn_window_seconds),
            key="ble_address_churn",
            details={
                "unique_addresses": unique,
                "count": len(self._churn_events),
                "window_seconds": self.cfg.address_churn_window_seconds,
            },
            ts=ts,
        )

    def _check_name_spoof(self, ad: BleAdvertisement, ts: float, address: str) -> None:
        name = (ad.name or "").strip()
        if len(name) < self.cfg.name_spoof_min_length:
            return
        key = name.lower()
        events = self._name_events.setdefault(key, deque(maxlen=500))
        events.append((ts, address))
        self._prune(events, ts - self.cfg.name_spoof_window_seconds)
        unique = {e[1] for e in events}
        if len(unique) < self.cfg.name_spoof_addresses or len(events) < self.cfg.name_spoof_count:
            return
        severity = "high" if len(events) >= self.cfg.name_spoof_count * 2 else "medium"
        self._emit(
            type="ble_name_spoof",
            severity=severity,
            title="Possible BLE name impersonation",
            summary="Name '%s' was advertised by %d different addresses in %.0fs."
            % (name, len(unique), self.cfg.name_spoof_window_seconds),
            key="ble_name_spoof:%s" % key,
            details={
                "name": name,
                "count": len(events),
                "unique_addresses": len(unique),
                "addresses": sorted(unique)[:10],
                "window_seconds": self.cfg.name_spoof_window_seconds,
            },
            ts=ts,
        )

    def _check_beacon_attacks(self, ad: BleAdvertisement, ts: float, address: str) -> None:
        info = ibeacon_info(ad)
        eddystone = any(is_eddystone_uuid(u) for u in ad.service_uuids) or any(
            is_eddystone_uuid(u) for u in ad.service_data
        )
        if info is None and not eddystone:
            return
        # Track one beacon advertiser per address for the overall beacon flood.
        cutoff = ts - self.cfg.beacon_flood_window_seconds
        for key in list(self._beacon_advertisers):
            if self._beacon_advertisers[key] < cutoff:
                self._beacon_advertisers.pop(key, None)
        self._beacon_advertisers[address] = ts
        if len(self._beacon_advertisers) >= self.cfg.beacon_flood_unique_addresses:
            self._emit(
                type="ble_beacon_flood",
                severity="medium",
                title="BLE beacon flood",
                summary="%d different beacon advertisers in %.0fs."
                % (len(self._beacon_advertisers), self.cfg.beacon_flood_window_seconds),
                key="ble_beacon_flood",
                details={
                    "unique_addresses": len(self._beacon_advertisers),
                    "addresses": sorted(self._beacon_advertisers)[:10],
                    "window_seconds": self.cfg.beacon_flood_window_seconds,
                },
                ts=ts,
            )
        if info is not None:
            uuid = info["uuid"]
            events = self._ibeacon_events.setdefault(uuid, deque(maxlen=500))
            events.append((ts, address, info["major"], info["minor"]))
            self._prune(events, ts - self.cfg.ibeacon_window_seconds)
            unique = {e[1] for e in events}
            if (
                len(unique) >= self.cfg.ibeacon_clone_unique_addresses
                and len(events) >= self.cfg.ibeacon_clone_count
            ):
                self._emit(
                    type="ble_ibeacon_clone",
                    severity="high",
                    title="Possible iBeacon clone / spoof",
                    summary="iBeacon UUID %s… was advertised by %d addresses in %.0fs."
                    % (uuid[:12], len(unique), self.cfg.ibeacon_window_seconds),
                    key="ble_ibeacon_clone:%s" % uuid,
                    details={
                        "ibeacon_uuid": uuid,
                        "major": info["major"],
                        "minor": info["minor"],
                        "count": len(events),
                        "unique_addresses": len(unique),
                        "addresses": sorted(unique)[:10],
                        "window_seconds": self.cfg.ibeacon_window_seconds,
                        "rssi": ad.rssi,
                    },
                    ts=ts,
                )
        if eddystone:
            self._eddystone_events.append((ts, address))
            self._prune(self._eddystone_events, ts - self.cfg.beacon_flood_window_seconds)
            unique = {e[1] for e in self._eddystone_events}
            if len(unique) >= self.cfg.eddystone_unique_addresses:
                self._emit(
                    type="ble_eddystone_spam",
                    severity="medium",
                    title="Eddystone beacon spam",
                    summary="%d Eddystone advertisers in %.0fs."
                    % (len(unique), self.cfg.beacon_flood_window_seconds),
                    key="ble_eddystone_spam",
                    details={
                        "unique_addresses": len(unique),
                        "addresses": sorted(unique)[:10],
                        "window_seconds": self.cfg.beacon_flood_window_seconds,
                    },
                    ts=ts,
                )

    def _check_trackers(self, ad: BleAdvertisement, ts: float, address: str,
                        matches: list[BLEMatch]) -> None:
        if any(m.family == "apple_findmy" for m in matches):
            state = self._findmy_state.get(address)
            if state is None:
                self._findmy_state[address] = [ts, 1.0]
            else:
                state[1] += 1
                if (
                    state[1] >= self.cfg.findmy_min_adverts
                    and (ts - state[0]) >= self.cfg.findmy_tracker_seconds
                ):
                    self._emit(
                        type="ble_findmy_tracker",
                        severity="medium",
                        title="Possible Find My tracker following you",
                        summary="%s sent Find My adverts for %.0fs."
                        % (address, ts - state[0]),
                        key="ble_findmy_tracker:%s" % address,
                        details={
                            "address": address,
                            "name": ad.name,
                            "seen_seconds": round(ts - state[0], 1),
                            "count": int(state[1]),
                            "rssi": ad.rssi,
                        },
                        ts=ts,
                    )
        device = self._devices.get(address)
        if device is None:
            return
        age = ts - device.first_seen
        if age < self.cfg.tracker_min_seconds or device.ad_count < self.cfg.tracker_min_adverts:
            return
        self._emit(
            type="ble_tracker",
            severity="medium",
            title="Persistent BLE device / possible tracker",
            summary="%s (%s) has been seen for %.0fs with %d adverts."
            % (address, device.name or "no name", age, device.ad_count),
            key="ble_tracker:%s" % address,
            details={
                "address": address,
                "name": device.name,
                "seen_seconds": round(age, 1),
                "count": device.ad_count,
                "family": device.family,
                "rssi": ad.rssi,
            },
            ts=ts,
        )

    def list_devices(self, limit: int = 100) -> list[dict]:
        devices = sorted(self._devices.values(), key=lambda d: d.last_seen, reverse=True)
        return [d.to_dict() for d in devices[: max(1, int(limit))]]

    def snapshot(self) -> dict:
        return {
            "stats": dict(self.stats),
            "family_counts": dict(self._family_seen),
            "device_count": len(self._devices),
        }
