# Air Watch Detection Rules

Air Watch is passive. It never transmits Wi-Fi or BLE frames. Every rule below is based only on received frames or advertisements.

Each rule has its own alert type and a category. The category is added to `details.category` and the short label to `details.attack_label` (see `airwatch/attacks.py`). Categories: `denial_of_service`, `rogue_access_point`, `spoofing`, `recon`, `spam`, `tracking`, `insecure`.

## Wi-Fi rules

All Wi-Fi windows are rolling deques per detector instance. Frame timestamps come from `time.time()` at capture. A rule fires when its count threshold is reached. Alerts use a per-key cooldown; a higher severity can replace a lower one inside the cooldown.

| Rule / type | Default trigger | Severity | Details | Common false positives |
|---|---|---|---|---|
| `wifi_deauth_broadcast` | A deauth frame addressed to `ff:ff:ff:ff:ff:ff` | high | source, target, BSSID, reason, RSSI, channel | AP shutdown or firmware restart; rare in normal use |
| `wifi_deauth` | 5 deauth frames in 10 s; 15 in 10 s → critical | high / critical | count, window, unique sources/targets, broadcast count, reason codes, last 5 frames | A laptop/phone leaving Wi-Fi can produce 1–2 unicast deauths; a bad AP may produce bursts |
| `wifi_disassoc` | 5 disassociation frames in 10 s; 15 → critical | high / critical | count, window, sources, reason codes | AP reboot or client power save |
| `wifi_disassoc_broadcast` | A disassociation frame addressed to `ff:ff:ff:ff:ff:ff` | high | source, target, BSSID, reason, RSSI, channel | AP shutdown or firmware restart |
| `wifi_deauth_spoof` | One source sends deauth frames to 3+ different targets in 10 s | high | source, unique targets, targets, reason, BSSID, channel, RSSI | A bad AP or controller kicking many clients at once |
| `wifi_auth_anomaly` | 12 authentication frames with unusual algorithm (not 0/1/3) or sequence (above 4) in 5 s | medium | count, sources, last algorithm/sequence, channel | Some old or proprietary APs |
| `wifi_auth_flood` | 12 authentication requests in 5 s; 30 → critical | high / critical | count, sources, window | Many clients reconnecting after an AP reboot |
| `wifi_assoc_flood` | 10 association/reassociation requests in 5 s; 25 → critical | high / critical | count, sources, window | Clients reconnecting after outage |
| `wifi_probe_flood` | 40 probe requests in 5 s from at least 15 sources; 100 → high | medium / high | count, unique sources, window | Crowded room or Wi-Fi scanner app |
| `wifi_probe_response_spoof` | A probe response is sent to a group/broadcast address (only unicast is valid) | medium | source, target, BSSID, SSID, channel, RSSI | Rare; malformed AP firmware |
| `wifi_probe_response_flood` | 100 probe responses in 5 s; 250 → high | medium / high | count, unique sources, window, channel | AP with many clients answering quickly |
| `wifi_control_flood` | 400 control frames in 5 s | medium | count, window | Very busy 2.4 GHz environment; disable with `emit_control_flood = false` |
| `wifi_rts_flood` | 100 RTS control frames (subtype 11) in 5 s; 300 → high | medium / high | count, unique sources, sources, channel | Dense 2.4 GHz traffic; RTS/CTS is normally used only for large frames |
| `wifi_action_flood` | 20 action management frames (subtype 13/14) in 5 s; 50 → high | medium / high | count, unique sources, action categories, channel, RSSI | Some enterprise APs use many action frames |
| `wifi_fragmented_mgmt` | 10 management frames with the More Fragments flag or fragment number above 0 in 5 s; 30 → high | medium / high | count, sources, last fragment, channel | Rare; fragmented management frames are not common in normal traffic |
| `wifi_mgmt_flood` | 500 management frames in 5 s; 1000 → high | medium / high | count, unique sources, sources | Very busy office or event venue |
| `wifi_clone_ap` | Beacon with a known SSID from a BSSID not in the known set for that SSID, with no clear impersonation sign | medium | SSID, new BSSID, known BSSIDs, known/new security, channel, RSSI, downgrade flag, stronger flag | Mesh Wi-Fi, range extenders, routers that use multiple BSSIDs for one SSID |
| `wifi_evil_twin` | Same known SSID on a new BSSID, and either security is weaker (Open/WEP) or the new signal is at least 12 dB stronger than the known AP (`evil_twin_rssi_delta`) | high | SSID, new BSSID, known BSSIDs, known/new security, channel, RSSI, best known RSSI, downgrade, stronger | A nearby router or extender with a stronger signal on the same SSID |
| `wifi_security_downgrade` | Known BSSID changes from WPA/WPA2/WPA3 to Open/WEP | high | BSSID, SSID, old/new security | Router misconfiguration or guest-network change |
| `wifi_wpa3_downgrade` | Known BSSID changes from a WPA3 label to WPA2 (not Open/WEP) | medium | BSSID, SSID, old/new security | Router firmware change or WPA3 compatibility mode |
| `wifi_bssid_conflict` | Same BSSID seen on two different channels within 30 s | medium | BSSID, SSID, old/new channel, window, RSSI | Router channel switch; check if the change repeats |
| `wifi_bssid_rename` | Known BSSID advertises a different non-hidden SSID | medium | BSSID, old/new SSID, channel, RSSI | Router factory reset or SSID rename |
| `wifi_ssid_flood` | One BSSID advertises 5 different non-hidden SSIDs in 5 s | high | BSSID, unique SSIDs, sample SSIDs | Multi-SSID router with many virtual APs (rare) |
| `wifi_karma` | One BSSID sends probe responses for 5 different SSIDs in 5 s | high | BSSID, unique SSIDs, sample SSIDs, channel, RSSI | Some enterprise or test lab APs |
| `wifi_beacon_flood` | 25 different SSIDs seen across all beacons in 5 s | medium | unique SSIDs, unique BSSIDs, beacon count, sample SSIDs | Dense apartment/office with many neighboring networks |
| `wifi_new_ap` | New BSSID after baseline is ready | info | SSID, BSSID, security, channel, RSSI | Neighbor turning on a router, phone hotspot |
| `wifi_wep_ap` | A network advertises WEP security | low | SSID, BSSID, security, channel, RSSI | Old router or IoT device; WEP is broken |

### Baseline behaviour

- First run: `baseline_learn_seconds = 90`. All access points seen during learning are stored as `known = 1`. No new-AP or clone alerts fire during learning.
- After learning: known APs stay known. A new BSSID with an existing SSID triggers `wifi_clone_ap`, or `wifi_evil_twin` (high) if security drops or the signal is much stronger.
- A new BSSID with a new SSID is stored as `known = 0` and emits `wifi_new_ap` (if enabled).
- Relearn with dashboard button or `POST /api/baseline/learn`.
- Reset with `airwatch baseline reset`. Restart the service or start learning in the dashboard to apply immediately.

### Deauth reason codes

The details include the numeric code. Common values:

| Code | Meaning |
|---|---|
| 1 | Unspecified |
| 2 | Previous authentication invalid |
| 3 | Station leaving |
| 4 | Inactivity |
| 5 | AP busy |
| 6 | Class 2 frame from unauthenticated station |
| 7 | Class 3 frame from unassociated station (often used by attack tools) |
| 8 | Station leaving BSS |
| 9 | Station not authenticated |
| 15 | 4-way handshake timeout |
| 16 | Group key handshake timeout |

Reason codes help triage but are not proof of an attack.

### Frame parsing coverage

- Radiotap: length, present words, common fields up to RX/TX flags; RSSI and channel frequency are extracted.
- 802.11 management: association request/response, reassociation request/response, probe request/response, beacon, disassociation, authentication, deauthentication, action.
- Information elements: SSID, DS channel, RSN, WPA vendor IE. RSN AKM suites **2 (PSK), 8 (SAE)** and related types are mapped to WPA2 / WPA3 / WPA2-WPA3 labels. WPA vendor IE is detected separately. Privacy bit without RSN/WPA is labelled WEP.
- Control and data frames are counted for stats only. Data payloads are never read or stored. Frame fragmentation flags and fragment numbers are parsed for the management fragmentation rule.
- Malformed or truncated frames are dropped and counted as parse errors in the source state.

### Attacks that cannot be seen passively

Some attacks need traffic that Air Watch does not inspect (data payloads, encrypted frames, or active probing). These are not detected by design:

- ARP / DNS / SSL stripping spoofing on a network (needs data payloads).
- WPA/WPA2 handshake or PMKID capture (often only one or two frames; not reliable passively).
- WPS PIN brute force or online password guessing (needs active attempts against the AP).
- EAPOL logoff / key reinstallation (KRACK-style) attacks (inside encrypted data frames).
- Client-side attacks such as portal phishing or fake captive portals.
- Wi-Fi 6/7 specific attacks (SAE-PK downgrade, trigger-frame abuse) beyond the generic management/control flood rules.

## BLE rules

BLE detection uses Bleak/BlueZ detection callbacks. Advertisement metadata is parsed: address, name, RSSI, manufacturer data, service data, service UUIDs, TX power. No connections are made.

### Popup signature families

| Family | Detection signature | Labels |
|---|---|---|
| `apple_proximity_pairing` | Company ID `0x004C`, first data byte `0x07` | Apple proximity pairing |
| `apple_airdrop` | Company `0x004C`, type `0x05` | Apple AirDrop |
| `apple_airplay` | Company `0x004C`, type `0x09` | Apple AirPlay |
| `apple_magic_switch` | Company `0x004C`, type `0x0B` | Apple Magic Switch |
| `apple_handoff` | Company `0x004C`, type `0x0C` | Apple Handoff |
| `apple_device_action` | Company `0x004C`, type `0x0D` | Apple device action |
| `apple_tethering_target` / `source` | Company `0x004C`, types `0x0E` / `0x0F` | Apple tethering |
| `apple_nearby_action` | Company `0x004C`, type `0x10` | Apple Nearby Action |
| `apple_continuity` | Company `0x004C`, any other type | Apple Continuity (unclassified) |
| `apple_ibeacon` / `apple_findmy` | Company `0x004C`, types `0x02` / `0x12` | Not counted as popup spam |
| `samsung` | Company ID `0x0075` | Samsung proximity advertisement |
| `microsoft_swift_pair` | Company ID `0x0006` | Microsoft Swift Pair |
| `google_fast_pair` | Company ID `0x00E0` or service UUID `FE2C` | Google Fast Pair |

The byte layout of Android/Windows phone-side implementations varies. Air Watch focuses on the manufacturer/service signatures above and on **rate and payload patterns**, so a new or slightly modified popup spammer that uses a known family is still caught.

### BLE alert rules

Spam alerts use one alert type per vendor family, so each vector is distinct:

| Family group | Alert type |
|---|---|
| `apple_*` popup families (proximity pairing, AirDrop, AirPlay, Magic Switch, Handoff, device action, tethering, Nearby Action) | `ble_apple_spam` |
| `samsung` | `ble_samsung_spam` |
| `microsoft_swift_pair` | `ble_microsoft_spam` |
| `google_fast_pair` | `ble_google_spam` |
| Any other matched family | `ble_spam` |

The `details.family`, `details.label` and `details.subtype` fields still give the exact popup subtype (for example `apple_airdrop`).

| Rule / type | Default trigger | Severity | Details |
|---|---|---|---|
| `ble_apple_spam` / `ble_samsung_spam` / `ble_google_spam` / `ble_microsoft_spam` / `ble_spam` (family burst) | 8 popup adverts from one family in 10 s from 3+ addresses; 25 → high. Microsoft Swift Pair needs 6+ addresses. | medium / high | family, label, subtype, count, unique addresses, window, recent addresses, last RSSI |
| Same types (single address) | 20 popup adverts from the same address+family in 5 s; 40 → high. Microsoft Swift Pair is excluded here and needs many addresses/payload replay. | medium / high | address, name, family, label, subtype, count, window, RSSI |
| `ble_payload_replay` | 4 adverts with the same payload hash from 3+ addresses in 10 s | high | payload hash, family, label, count, unique addresses, addresses |
| `ble_high_rate` | 30 adverts from one address in 5 s; 60 → high, only when no popup signature matches | medium / high | address, name, count, window, family, RSSI |
| `ble_flood` | 80 adverts in 5 s across 15+ addresses, or 30 unique addresses in 5 s | high | count, unique addresses, window |
| `ble_address_churn` | 40 different addresses in 10 s | medium | unique addresses, count, window |
| `ble_name_spoof` | The same device name (3+ characters) from 4+ addresses with 8+ adverts in 10 s; 16+ adverts → high | medium / high | name, count, unique addresses, addresses, window |
| `ble_ibeacon_clone` | The same iBeacon UUID from 3+ addresses with 4+ adverts in 10 s | high | iBeacon UUID, major, minor, count, unique addresses, addresses, window, RSSI |
| `ble_beacon_flood` | 20 different iBeacon/Eddystone advertisers in 5 s | medium | unique addresses, addresses, window |
| `ble_eddystone_spam` | 10 different Eddystone advertisers (service UUID `FEAA`) in 5 s | medium | unique addresses, addresses, window |
| `ble_tracker` | One address is seen for 900 s with 20+ adverts | medium | address, name, seen seconds, count, family, RSSI |
| `ble_findmy_tracker` | An Apple Find My advertiser (type `0x12`) from one address for 120 s with 3+ adverts | medium | address, name, seen seconds, count, RSSI |

Notes:

- A single Apple or Samsung device in pairing mode may advertise often from one address. The single-address rule needs 20 adverts in 5 s and may show a medium alert; this is a “check this” warning, not proof of attack.
- Microsoft Swift Pair from Windows PCs/accessories is common and can be high-rate from a few addresses. Air Watch counts it but treats it as spam only when 6+ addresses or repeated payloads are involved. A live test with three Swift Pair addresses and 103 adverts in 10 s triggered the general 3-address rule; the Swift-specific threshold of 6 removes that false positive.
- Flipper-style BLE spam rotates addresses and repeats popup payloads. The family burst and payload replay rules target that pattern.
- A live test near two Windows Swift Pair devices and Apple devices triggered the old 8-in-5s single-address rule and the old 80-advert flood rule. The tuned rules above remove those false positives while still catching multi-address spam.
- Payload hash includes manufacturer data, service data, service UUIDs and lower-case name. Address, RSSI and time are excluded.
- Generic high-rate and flood rules catch BLE spam that does not match a known family.
- iBeacon tracking needs Apple manufacturer data type `0x02` with length `0x15`. Eddystone uses service UUID `FEAA`. Both still work through the generic flood rules.
- Tracker rules are time-based heuristics. A long-running earbud or smart watch near the Pi can trigger `ble_tracker`; treat it as “check this”.
- BLE connection attacks (GATT fuzzing, pairing brute force, connection flooding) need an active BLE connection. Air Watch only scans advertisements and never connects, so these are not detected.
- If passive scanning fails on the adapter, the BLE source retries with active scanning and records the mode in the dashboard.

## Alert behaviour

- Severity order: `info` < `low` < `medium` < `high` < `critical`.
- Cooldowns: info 300 s, low 120 s, medium 60 s, high 30 s, critical 15 s per alert key.
- A higher severity for the same key bypasses the cooldown (for example, a high deauth burst becomes critical).
- `unacked_attack` counts unacknowledged medium/high/critical alerts. Info alerts do not mark the LCD as attacked.
- Acknowledging marks alerts as read; it does not delete them.
- Alerts are pruned in the store by `prune_alerts` when called directly; the current service keeps the last 5000 if pruning is triggered by a future maintenance command. The DB is small enough for normal use.
- The AI controller adds `details.ai` before storage: `place`, `motion`, `novelty`, `seen_at_place`, `priority` (0-1), `controller` (`llm` or `rules`), `policy_action` and a note. Priority only ranks alerts for the dashboard; it never changes severity, blocks a rule, or suppresses an alert. When the controller chooses `FOCUS` or `HUNT` after a recent alert with a channel, it asks the scanner to briefly hold that channel for `ai.focus_seconds` (4 s by default), unless `wifi.lock_channel` is set. Alerts also add reward to the controller's learned action values.

## Tuning advice

- If clone alerts fire for your own mesh/extender, let them stay in the baseline, or add a known allowlist in a future version. Updating the baseline with **Learn baseline** while the extender is on will mark its BSSID known.
- If BLE popup alerts fire when you open your earbuds case, that is a single-address medium warning. Increase `address_alert_count` to 30 and `family_alert_count` to 12 if it is too noisy.
- For a quieter apartment, set `alert_new_access_point = false`; clone/attack alerts still work.
- For focused testing, set `lock_channel = 6` and `bands = ["2.4"]` so the adapter stays on your network's channel.
- If CPU load is high, raise `hop_interval_ms` to 500 and `bands = ["2.4"]`.
