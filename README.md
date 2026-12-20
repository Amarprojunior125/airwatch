![Air Watch banner](docs/banner.png)

# Air Watch

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Raspberry%20Pi%204-C51A4A?logo=raspberrypi&logoColor=white)
![AI](https://img.shields.io/badge/AI-100%25%20offline-39ff14)
![Telemetry](https://img.shields.io/badge/telemetry-none-111111)
![License](https://img.shields.io/badge/license-MIT-yellow)

[![Live page](https://img.shields.io/badge/live%20page-amarprojunior125.github.io-39ff14?style=for-the-badge)](https://amarprojunior125.github.io/airwatch/)
[![GitHub stars](https://img.shields.io/github/stars/Amarprojunior125/airwatch?style=for-the-badge&logo=github&color=39ff14)](https://github.com/Amarprojunior125/airwatch/stargazers)
[![Release](https://img.shields.io/github/v/release/Amarprojunior125/airwatch?style=for-the-badge&color=39ff14)](https://github.com/Amarprojunior125/airwatch/releases)
[![Last commit](https://img.shields.io/github/last-commit/Amarprojunior125/airwatch?style=for-the-badge&color=39ff14)](https://github.com/Amarprojunior125/airwatch/commits/main)

**AI-assisted passive Wi-Fi and BLE attack watcher for Raspberry Pi + Waveshare 1.44" LCD HAT.**

Air Watch listens to the air around the Pi. It looks for Wi-Fi attack frames and BLE popup spam, then shows the alert on the LCD, on a local web dashboard, and in a SQLite history. It never sends frames, never jams, never joins a network, and never stores data payloads.

Its main feature is a **tiny offline AI controller**. A local language model, plus a small learned value table, decides how the radio scans, learns radio "places", detects movement, and ranks alerts. It runs fully on the Pi with no cloud and no GPS, and it gets better as it watches.

> Air Watch flags **unusual radio activity**, not people. It cannot prove that a person is a hacker. A Wi-Fi extender, mesh node, busy apartment or pairing-mode earbuds can trigger a warning. Treat every alert as “check this”, not “caught someone”.

If Air Watch is useful to you, star the repo or share the [live landing page](https://amarprojunior125.github.io/airwatch/).
Press and creators: the [press kit](docs/press-kit.md) has a one-liner, key facts, assets and demo steps.

## Contents

- [Screenshots](#screenshots)
- [Features](#features)
- [Requirements](#requirements)
- [Quick start (no hardware)](#quick-start-no-hardware)
- [Install on the Pi](#install-on-the-pi)
- [Diagnose](#diagnose)
- [Configuration](#configuration)
- [LCD pages and buttons](#lcd-pages-and-buttons)
- [Web dashboard](#web-dashboard)
- [AI controller: local LLM and radio places](#ai-controller-local-llm-and-radio-places)
- [Detection summary](#detection-summary)
- [Tests](#tests)
- [Known limits and safety](#known-limits-and-safety)
- [Project layout](#project-layout)
- [More docs](#more-docs)

## Screenshots

Web dashboard (demo mode). Each alert shows its AI priority, place, and motion:

![Air Watch web dashboard](docs/dashboard.png)

LCD HAT screens (rendered preview):

![Air Watch LCD screens](docs/lcd-preview.png)

## Features

- **Tiny offline AI controller — the core feature**:
  - **Local language model**: SmolLM2-135M (about 105 MB) runs on the Pi through llama.cpp. It reads the radio state and picks one control action: `STEADY`, `SWEEP`, `FOCUS` or `HUNT`.
  - **Learns from results**: a Q-learning value table in SQLite rewards actions that find more alerts (weighted by severity) and new places. A clearly better learned action can override the model.
  - **Radio places and movement**: builds a fingerprint from nearby Wi-Fi and hashed BLE addresses, learns coarse places, and marks the device still or moving.
  - **Adaptive scanning**: changes channel-hop speed and briefly focuses on suspicious channels.
  - **AI alert ranking**: adds place, motion, novelty and a 0–1 priority to each alert. Ranking never hides or drops an alert.
  - **Fully offline**: no cloud, no GPS, no telemetry. If the model or package is missing, the controller falls back to its rules automatically.
- **Wi-Fi monitor mode** on a USB adapter (default `wlan1`, tested with MediaTek MT7612U).
- **Wi-Fi denial-of-service detection**: broadcast/unicast deauth, broadcast disassociation, deauth spoofing, auth/assoc floods, abnormal auth frames, probe floods, control/management/action/probe-response/RTS floods, fragmented management frames.
- **Wi-Fi rogue AP and impersonation detection**: clone AP, evil twin (security downgrade or stronger signal), Karma, BSSID conflict (same BSSID on two channels), security downgrade, WPA3 downgrade, BSSID rename, spoofed probe response, SSID flood, beacon flood.
- **Wi-Fi network flags**: WEP network, new access point.
- **Baseline learning**: learns known access points on first run, then marks new hardware as `new`.
- **BLE spam detection by vendor**: Apple popup spam, Samsung popup spam, Microsoft Swift Pair spam, Google Fast Pair spam, generic popup spam, high-rate advertisers, advertisement floods, address rotation storms and name impersonation.
- **BLE beacon and tracking detection**: iBeacon clone/spoof, iBeacon/Eddystone beacon flood, Eddystone spam, persistent BLE tracker, Apple Find My tracker.
- **LCD alerts** on the 128x128 Waveshare HAT: status, alert list, Wi-Fi page, BLE page, button ack, auto-jump to urgent alert.
- **Web dashboard** at `http://<pi-ip>:8077/`: live status, alert feed, access points, BLE devices, ack buttons, baseline learning.
- **No hardware needed for testing**: `--demo` replays deauth, clone Wi-Fi, BLE spam and flood events.
- **Everything local**: SQLite in `/var/lib/airwatch`, no cloud, no telemetry.

## Requirements

- Raspberry Pi 4 (Pi 5 may work but is not tested).
- Raspberry Pi OS (Debian 13 trixie, arm64 tested) with Python 3.11+.
- Waveshare 1.44" LCD HAT (ST7735S, 128x128) for LCD output. The web dashboard works without it.
- USB Wi-Fi adapter supported by `mac80211`/`mt76` that can enter monitor mode, configured as `wlan1`.
- Built-in Bluetooth `hci0` for BLE detection.
- Root for raw capture, `iw`, GPIO and Bluetooth.

Python packages: `bleak`, `Pillow`, `numpy`, `spidev`, `RPi.GPIO` (the last four are standard on Pi OS / Vertex installs). No `scapy` dependency is needed at runtime.

Optional for the LLM controller: `llama-cpp-python` and one small GGUF model file (default `SmolLM2-135M-Instruct-Q4_K_M.gguf`, about 105 MB). If the package or model is missing, the controller falls back to its rule policy automatically. Install both with `sudo bash install.sh --with-llm` or `bash bin/get-model.sh`.

## Quick start (no hardware)

Run the demo on a laptop or Pi without touching `wlan1`:

```bash
cd airwatch
PYTHONPATH=. python3 -m airwatch run --demo --no-lcd --data-dir ./demo-data
```

Open `http://127.0.0.1:8077/`. The demo cycles through:

1. A deauth burst
2. A clone Wi-Fi with security downgrade
3. Apple BLE popup spam from rotating addresses
4. An SSID flood from one BSSID
5. A generic BLE flood

Render sample LCD screens to a PNG:

```bash
PYTHONPATH=. python3 -m airwatch preview --out preview.png
```

## Install on the Pi

From the `airwatch` repo folder on the Pi:

```bash
sudo bash install.sh --enable
```

Or install only, then start when ready:

```bash
sudo bash install.sh
sudo systemctl enable --now airwatch.service
```

What the installer does:

- Installs `iw`, `bluez`, `rfkill`, `fonts-dejavu-core`, and Python packages if missing.
- Copies Air Watch to `/opt/airwatch` and links `/usr/local/bin/airwatch`.
- Creates `/etc/airwatch/config.toml` from `config.example.toml` only if it does not exist.
- Creates `/var/lib/airwatch` for SQLite.
- Installs `/etc/systemd/system/airwatch.service`.
- Optionally enables and starts the service.

Use `--skip-apt` if the Pi already has the packages. Add `--with-llm` to also install `llama-cpp-python` and download the 105 MB model to `/var/lib/airwatch/models`. The model URL is in `bin/get-model.sh`; you can also download it by hand and set `ai.model_path`.

### First run and baseline

1. Start the service. The LCD shows `AIR WATCH` and `LEARNING 90s`.
2. Keep normal home devices and the home router nearby during learning.
3. After 90 seconds, the baseline is saved. New BSSIDs with a known SSID trigger **Possible clone Wi-Fi**, and new SSIDs trigger an info alert.
4. Use **Learn baseline (90s)** on the dashboard or `POST /api/baseline/learn` to relearn later.
5. `airwatch baseline list` shows learned/new access points; `airwatch baseline reset` clears the baseline (restart the running service or start learning again).

### Service commands

```bash
sudo systemctl status airwatch.service
sudo journalctl -u airwatch.service -f
sudo systemctl restart airwatch.service
sudo systemctl stop airwatch.service
```

When Air Watch starts, it stops `lcd-launcher.service` because both own the LCD. Press **KEY3** on the LCD to exit and start the launcher again. The service does not restart after a clean LCD exit (`Restart=on-failure`).

`wlan1` is switched to monitor mode while Air Watch runs, and restored to managed mode on stop. The Pi stays reachable on Ethernet; Wi-Fi on `wlan1` will drop while monitoring. Do not use `wlan1` for SSH.

## Diagnose

```bash
airwatch diagnose --config /etc/airwatch/config.toml
```

This checks the interface, `iw`, Bluetooth, Python modules, SPI device, fonts and root. It never changes the interface.

## Configuration

See `config.example.toml` for every option. Important sections:

```toml
[general]
interface = "wlan1"      # USB adapter to monitor
data_dir = "/var/lib/airwatch"
log_level = "INFO"
demo = false

[web]
enabled = true
host = "0.0.0.0"         # use 127.0.0.1 to block other LAN devices
port = 8077

[lcd]
enabled = true
exit_to_launcher = true

[wifi]
bands = ["2.4", "5"]     # use ["2.4"] for a shorter hop cycle
hop_interval_ms = 300
lock_channel = 0         # 0 = hop; set e.g. 6 to stay on one channel
monitor_mode = true
restore_interface = true
baseline_learn_seconds = 90
alert_new_access_point = true

[ble]
enabled = true
scanning_mode = "passive"  # fallback to active if needed
```

All detection thresholds are tunable (see `docs/DETECTIONS.md`). `--config` on the CLI and `--iface`, `--channel`, `--host`, `--port`, `--data-dir`, `--no-wifi`, `--no-ble`, `--no-web`, `--no-lcd` override the file for one run.

AI controller options (shown with defaults):

```toml
[ai]
enabled = true
backend = "llm"                  # "llm" or "rules"
model_path = "/var/lib/airwatch/models/SmolLM2-135M-Instruct-Q4_K_M.gguf"
model_context = 512
model_threads = 2
model_max_tokens = 8
decision_seconds = 15.0
q_alpha = 0.3
q_gamma = 0.2
q_min_visits = 2
q_override_margin = 0.5
sample_seconds = 8.0
evaluate_seconds = 3.0
place_similarity = 0.5
max_places = 12
stationary_hop_interval_ms = 300
moving_hop_interval_ms = 180
focus_seconds = 4.0
focus_cooldown_seconds = 8.0
rule_novelty_count = 3
```

## LCD pages and buttons

| Page | Shows |
|---|---|
| 1 Status | `ATTACK DETECTED` or `ALL CLEAR`, Wi-Fi/BLE state, AP baseline, unacked count |
| 2 Alerts | Newest alerts, severity, time, wrapped title and summary |
| 3 Wi-Fi | Interface, channel/hopping, frame counts, baseline |
| 4 BLE | Scan mode, advert/device counts, top popup families |

| Button | Action |
|---|---|
| LEFT / RIGHT | Previous / next page |
| UP / DOWN | Scroll alerts on page 2; change page on other pages |
| KEY1 or OK | Acknowledge current alert on page 2, otherwise acknowledge all |
| KEY2 | Jump to Status page |
| KEY3 | Exit to `lcd-launcher.service` (if enabled) |

A new medium/high/critical alert automatically jumps the LCD to the Alerts page.

## Web dashboard

Default address: `http://<pi-ip>:8077/` (or `http://127.0.0.1:8077/` with the default port). It polls every 2 seconds. It has no login, so keep it on a trusted LAN or bind `host = "127.0.0.1"` and use an SSH tunnel.

API endpoints:

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Service liveness |
| GET | `/api/status` | Combined Wi-Fi, BLE, alert, LCD and web state |
| GET | `/api/alerts?limit=100&unacked=1&severity=high&since_id=12` | Alert feed |
| GET | `/api/aps?limit=150&known=1` | Access point list |
| GET | `/api/ble?limit=100` | Recent BLE devices |
| POST | `/api/alerts/ack` `{}` or `{"id": 12}` | Acknowledge all or one |
| POST | `/api/baseline/learn` `{"seconds": 90}` | Start baseline learning |
| POST | `/api/baseline/reset` `{}` | Clear baseline and relearn |
| POST | `/api/ai/reset` `{}` | Forget learned AI places and start learning again |

## AI controller: local LLM and radio places

Air Watch uses a very small local language model to choose how the app scans. The model never writes text for you. It reads a short state line and answers with exactly one control action word. This is done fully offline with `llama-cpp-python` and a GGUF model (default: SmolLM2-135M-Instruct, Q4_K_M, about 105 MB).

The controller (`airwatch/llm_controller.py` + `airwatch/llm.py`) has four control actions:

| Action | Channel hop | Holds last alert channel |
|---|---|---|
| `STEADY` | `stationary_hop_interval_ms` (300 ms) | no |
| `SWEEP` | `moving_hop_interval_ms` (180 ms) | no |
| `FOCUS` | `stationary_hop_interval_ms` | yes, for `focus_seconds` |
| `HUNT` | 60 ms faster than `SWEEP` (120 ms) | yes, for `focus_seconds` |

The model gets the current state (motion, place, recent alert count, last alert channel) and the learned action values for that state. A grammar limits its answer to one of the four action words. If the reply is invalid, or the model or package is missing, the controller falls back to a rule choice.

**How it learns over time:** each decision gets a reward from what happened since the last decision: alerts found, weighted by severity (`info` 0.2, `low` 1, `medium` 2.5, `high` 5, `critical` 8), plus 0.5 for each newly learned place. A Q-learning table stored in SQLite `meta` (`ai_llm_policy_v1`) updates the value of the state-action pair. The learned values appear in later model prompts, and once an action has enough visits, a clearly better learned action can override the model's pick. Model weights are not retrained on the Pi.

What else it does:

- Builds a radio fingerprint from nearby Wi-Fi BSSIDs and hashed BLE addresses. It keeps a short rolling sample window.
- Learns up to `max_places` places (`Place 1`, `Place 2`, ...) by matching shared landmarks. A place is a radio environment, not a street address.
- Marks the device **still** when the fingerprint matches the active place, **moving** when the fingerprint changes to a new place, **learning** during the first sample, and **unknown** when no landmarks are heard.
- Adds an AI block to each stored alert: place, motion, novelty, a 0-1 priority, controller and current control action. Priority only ranks alerts; it never hides or suppresses any alert.
- Saves places and learned action values in SQLite `meta` so knowledge survives a restart. Use **Forget AI places** on the dashboard or `POST /api/ai/reset` to clear both and relearn.
- Still only listens; it never sends radio frames.

Use `backend = "rules"` for the old rule-only controller with no model or package. Set `[ai] enabled = false` to turn the controller off; detection and alerting keep working.

**Does the Pi know where you are?** The Pi 4 has no built-in GPS, cellular modem, or location sensor. Air Watch can only tell relative radio places and whether the radio fingerprint changed. It cannot give map coordinates or an address. For real coordinates, add a USB GPS receiver (for example with `gpsd`) or use a phone. Air Watch does not currently read GPS and does not upload places anywhere.

## Detection summary

| Source | Type | Severity | Main signal |
|---|---|---|---|
| Wi-Fi | `wifi_deauth` | high → critical | 5 deauths / 10 s, critical at 15 |
| Wi-Fi | `wifi_deauth_broadcast` | high | single broadcast deauth |
| Wi-Fi | `wifi_deauth_spoof` | high | one source deauths 3+ targets / 10 s |
| Wi-Fi | `wifi_disassoc` | high → critical | 5 disassociations / 10 s |
| Wi-Fi | `wifi_disassoc_broadcast` | high | single broadcast disassociation |
| Wi-Fi | `wifi_auth_flood` | high → critical | 12 auth requests / 5 s |
| Wi-Fi | `wifi_auth_anomaly` | medium | 12 unusual auth frames / 5 s |
| Wi-Fi | `wifi_assoc_flood` | high → critical | 10 assoc requests / 5 s |
| Wi-Fi | `wifi_probe_flood` | medium → high | 40 probes / 5 s from 15 sources |
| Wi-Fi | `wifi_probe_response_flood` | medium → high | 100 probe responses / 5 s |
| Wi-Fi | `wifi_probe_response_spoof` | medium | probe response to a group address |
| Wi-Fi | `wifi_control_flood` | medium | 400 control frames / 5 s |
| Wi-Fi | `wifi_rts_flood` | medium → high | 100 RTS frames / 5 s |
| Wi-Fi | `wifi_action_flood` | medium → high | 20 action frames / 5 s |
| Wi-Fi | `wifi_fragmented_mgmt` | medium → high | 10 fragmented management frames / 5 s |
| Wi-Fi | `wifi_mgmt_flood` | medium → high | 500 management frames / 5 s |
| Wi-Fi | `wifi_clone_ap` | medium | known SSID on new BSSID |
| Wi-Fi | `wifi_evil_twin` | high | known SSID on new BSSID with security downgrade or 12 dB stronger signal |
| Wi-Fi | `wifi_security_downgrade` | high | known BSSID drops to Open/WEP |
| Wi-Fi | `wifi_wpa3_downgrade` | medium | known BSSID drops from WPA3 to WPA2 |
| Wi-Fi | `wifi_bssid_conflict` | medium | same BSSID on two channels within 30 s |
| Wi-Fi | `wifi_bssid_rename` | medium | known BSSID changes SSID |
| Wi-Fi | `wifi_ssid_flood` | high | 5 SSIDs from one BSSID / 5 s |
| Wi-Fi | `wifi_karma` | high | 5 probe-response SSIDs from one BSSID / 5 s |
| Wi-Fi | `wifi_beacon_flood` | medium | 25 different SSIDs / 5 s |
| Wi-Fi | `wifi_wep_ap` | low | network uses WEP |
| Wi-Fi | `wifi_new_ap` | info | new BSSID after baseline |
| BLE | `ble_apple_spam` / `ble_samsung_spam` / `ble_google_spam` / `ble_microsoft_spam` / `ble_spam` | medium → high | 8 popup adverts / 10 s from 3+ addresses (6+ for Swift Pair; high at 25); or 20 from one non-Swift address / 5 s |
| BLE | `ble_payload_replay` | high | 4 same-payload adverts from 3+ addresses / 10 s |
| BLE | `ble_high_rate` | medium → high | 30 adverts from one unknown-signature address / 5 s |
| BLE | `ble_flood` | high | 30 unique addresses / 5 s, or 80 adverts across 15+ addresses |
| BLE | `ble_address_churn` | medium | 40 different addresses / 10 s |
| BLE | `ble_name_spoof` | medium → high | same name from 4+ addresses / 10 s |
| BLE | `ble_ibeacon_clone` | high | same iBeacon UUID from 3+ addresses / 10 s |
| BLE | `ble_beacon_flood` | medium | 20 beacon advertisers / 5 s |
| BLE | `ble_eddystone_spam` | medium | 10 Eddystone advertisers / 5 s |
| BLE | `ble_tracker` | medium | one address seen 900 s with 20+ adverts |
| BLE | `ble_findmy_tracker` | medium | Find My adverts for 120 s from one address |

Exact rules, false-positive notes and BLE signature families are in [`docs/DETECTIONS.md`](docs/DETECTIONS.md).

## Tests

```bash
cd airwatch
PYTHONPATH=. python3 -m unittest discover -s tests -t . -v
```

The suite covers frame parsing, every Wi-Fi rule, BLE signatures and spam rules, SQLite storage, config validation, web API, LCD rendering and the LLM controller (with a scripted fake model, so no model download or hardware is needed). Tests use synthetic frames and a RAM database; they do not touch Wi-Fi or Bluetooth hardware.

## Known limits and safety

- **One adapter hops channels.** Deauth bursts lasting several seconds are caught well; a single unicast deauth on an unhit channel can be missed. Lock a channel (`lock_channel = 6`) for focused monitoring, or use more adapters in a future version. NetworkManager is told to release `wlan1` during monitor mode and gets it back on stop.
- **Both bands are scanned by default.** The full 37-channel hop cycle takes about 11 s at 300 ms per channel. Channels the adapter rejects are skipped automatically. Use `bands = ["2.4"]` or a shorter channel list for faster cycles.
- **This is not an intrusion prevention system.** It only watches; it cannot block a deauth or stop a rogue AP.
- **False positives are possible.** Mesh Wi-Fi and extenders reuse an SSID; Apple/Samsung devices in pairing mode may emit popup adverts; a busy office can look like a flood. Thresholds are configurable.
- **Protected management frames (802.11w)** can hide some deauth details on modern networks.
- **Privacy:** only management/control frame headers and BLE advertisement metadata are stored (BSSID, SSID, channel, RSSI, reason, BLE address/name/payload hash). Data payloads are never parsed or stored. The database stays local.
- **LLM controller limits:** the model is small and may pick a poor action. The learned value table needs time and real alerts to build evidence. Model weights are not fine-tuned on the Pi; only the Q-table learns. Loading the model takes a few seconds and about 200-300 MB RAM on a Pi 4, and each decision adds a short CPU pause. If the model file is absent, the controller runs its rule fallback.
- **Legal:** passive Wi-Fi scanning is allowed in many places, but radio laws differ. Use it only where you are allowed to monitor. Do not use Air Watch to intercept communications. Never send deauth frames, jam signals or impersonate networks.

## Project layout

```
airwatch/
  airwatch/
    models.py, config.py, store.py, alerting.py
    ai.py, llm.py, llm_controller.py   # AI controller (places, local LLM, Q-learning)
    engine.py, demo.py, cli.py
    wifi/ frames.py detector.py source.py
    ble/ signatures.py detector.py source.py
    web/ server.py static/{index.html,app.js,style.css}
    ui/ render.py lcd.py
    hardware/ LCD_1in44.py LCD_Config.py
  tests/                  100+ synthetic tests
  docs/                   DETECTIONS.md, ARCHITECTURE.md
  systemd/airwatch.service
  install.sh, uninstall.sh, config.example.toml
  bin/airwatch, bin/get-model.sh
```

## More docs

- [`docs/DETECTIONS.md`](docs/DETECTIONS.md) — every rule, thresholds, caveats, BLE families.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — threads, data flow, AI controller, storage, API, LCD.
- [`docs/press-kit.md`](docs/press-kit.md) — one-liner, key facts, assets and demo steps for media and creators.
- [Live landing page](https://amarprojunior125.github.io/airwatch/) — banner, screenshots and quick start.
