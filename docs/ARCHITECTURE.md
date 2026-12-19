# Air Watch Architecture

## Overview

```
              ┌──────────────────────────────┐
              │        AirWatchEngine         │
              │  state, alert fan-out, status │
              └──────────┬─────────┬─────────┘
                         │         │
       raw 802.11 frames │         │ BLE advertisements
                         ▼         ▼
   WiFiSource ──► WiFiDetector   BLEDetector ◄── BLESource
   (wlan1, iw,      │                   │          (Bleak/BlueZ)
    AF_PACKET)      │                   │
                    ▼                   ▼
                 AlertEmitter (cooldown, Alert → Store)
                         │
          ┌──────────────┼──────────────┐
          ▼              ▼              ▼
       Store          WebServer      LCDController
      (SQLite)      (API + UI)     (128x128 HAT)
```

Everything runs in one process. Sources and LCD/web run in daemon threads. SQLite uses a re-entrant lock around one connection. Detectors are called from their source thread; alert emission is serialized by the emitter lock.

The AI controller (`ai.py`, `llm_controller.py`, `llm.py`) is a core part of the engine. It sits beside the data flow: it reads Wi-Fi/BLE radio state and alerts, then sends scan policy (hop interval, focus channel) to `WiFiSource`. It builds radio places, adds a priority block to each alert, and learns action values in SQLite. See the module notes below.

## Modules

### `config.py`
TOML config via `tomllib`, dataclass sections `GeneralConfig`, `WebConfig`, `LCDConfig`, `WiFiConfig`, `BLEConfig`. Unknown keys, wrong types, invalid bands/channels and non-positive thresholds raise `ConfigError`. `validate_config` is used after CLI overrides too.

### `models.py`
Shared dataclasses: `WiFiFrame`, `AccessPoint`, `BleAdvertisement`, `BleDevice`, `Alert`. Also subtype tables, deauth reason codes and severity ranks. Frame fields contain headers and IE metadata only.

### `wifi/frames.py`
Pure-Python parser for a Radiotap + 802.11 capture from an `AF_PACKET` raw socket:

1. Parse Radiotap header length, present words and common fields (channel, antenna signal).
2. Parse frame control, addresses, sequence and body per subtype.
3. Parse information elements (SSID, DS channel, RSN, WPA vendor IE).
4. Label security as Open / WEP / WPA / WPA2 / WPA3 / WPA2/WPA3 / WPA/WPA2 / Unknown.
5. Return `None` for malformed input.

Data and control bodies are not examined; only counts and addresses are available. This keeps payload data out of the database.

### `wifi/source.py`
- `MonitorInterface`: uses `iw` to read current type, sets `type monitor` while down, brings the interface up, tunes channels with `iw dev <iface> set freq <MHz> HT20` (fallback `set channel`), and restores the original type when stopped. `restore_interface = false` is available for a dedicated monitor adapter.
- `WiFiSource`: raw `AF_PACKET` socket (`ETH_P_ALL`), `select()` loop with 0.25 s timeout, channel-hopper timer. Each packet is parsed and passed to `AirWatchEngine.handle_wifi_frame`. Source state exposes ready/error/channel/frames/parse errors. `apply_runtime_policy(...)` lets the AI controller change hop interval and briefly hold a focus channel without restarting capture; the capture loop still receives frames while focused.

Limitation: a single radio hears only one channel at a time. Channel hopping trades coverage for latency. `lock_channel` pins one channel.

### `wifi/detector.py`
Rolling-window statistics and rules. State:

- Deques for deauth, disassoc, auth, assoc, probe requests, control frames, global beacons.
- Per-BSSID deques for beacon SSIDs (SSID flood) and probe-response SSIDs (Karma).
- In-memory `AccessPoint` map synced to SQLite. Upserts are throttled to `ap_update_interval_seconds` unless a field changed.
- Baseline state: in-memory flags + `meta` keys `baseline_ready` and `baseline_learning_until` in SQLite. Learning marks new APs known and suppresses new-AP/clone alerts.

Alert rules are documented in `DETECTIONS.md`. Clone detection checks known BSSIDs for the same SSID before adding a new AP; new hardware is stored with `known = 0` so repeat beacons keep it new and continue to be eligible for clone alerts (subject to cooldown).

### `ble/signatures.py`
Pure classification. Manufacturer IDs and Apple Continuity subtype bytes map to family/label/spam-candidate records. `payload_hash` builds a truncated SHA-256 over manufacturer data, service data, service UUIDs and name, excluding address/RSSI/time.

### `ble/detector.py`
Tracks per-family deques, per-payload deques, per-address/family deques, per-address all-advert deques, and a global advert deque. It updates an in-memory device table (capped at 5000; oldest 1000 dropped at the cap). Rules: family burst, single-address high-rate popup, payload replay, generic high-rate advertiser, global flood. Alerts include recent addresses and RSSI for triage.

### `ble/source.py`
- `ensure_bluetooth_ready()`: tries `rfkill unblock bluetooth` and `hciconfig hci0 up` when the tools exist.
- Runs a private asyncio loop in a daemon thread. `BleakScanner(detection_callback=..., scanning_mode="passive")`; on failure it retries once in active mode. Scanner errors trigger a retry after `retry_seconds`.
- Converts Bleak objects to `BleAdvertisement`. All callbacks are wrapped so a malformed advert cannot kill the scanner.

### `ai.py`
`TinyAIController` is the rule-based adaptive controller. It observes Wi-Fi beacons/probe responses and BLE adverts and builds a short rolling fingerprint of nearby BSSIDs and hashed BLE addresses. Every evaluation window it compares the current fingerprint with up to `max_places` learned place prototypes by shared-landmark score, updates the matched prototype, or creates a new place. It exposes a motion state (`learning`, `stationary`, `moving`, `unknown`), a policy with a channel-hop interval and optional focus channel, and fills each alert's `details.ai` block before storage. On a medium/high/critical Wi-Fi alert with a channel it asks `WiFiSource` to hold that channel for `focus_seconds`. Priority ranking never suppresses alerts. Places persist in SQLite `meta` under `ai_places_v1`; BLE tokens are hashed with SHA-1 before persistence. There is no GPS and no cloud call.

### `llm.py` and `llm_controller.py`
`LLMController` extends `TinyAIController` and is the default controller (`ai.backend = "llm"`). `llm.py` loads a small local GGUF model through optional `llama-cpp-python`; the model is prompted with a short state description plus learned action values and is grammar-limited to one action word (`STEADY`, `SWEEP`, `FOCUS`, `HUNT`). Those actions map to scanner policies: hop interval and whether to hold the last alert channel for `focus_seconds`. Every `decision_seconds` the controller updates a Q-learning table for the previous state-action pair from the reward since then (severity-weighted alerts plus a bonus for a newly learned place), then asks the model for the next action. Learned values are shown in later prompts; when an action has at least `q_min_visits` visits, the Q-best action can override a weak model pick by `q_override_margin`. Q values, decision count and update count persist in SQLite `meta` under `ai_llm_policy_v1`. `flush()` saves places and policy; `reset_places()` clears both. If the model file or package is missing, or the reply is invalid, the controller falls back to `backend = "rules"` behaviour and still learns Q values. Model weights are never modified on the device.

### `alerting.py`
`AlertEmitter.emit(...)`: per-key cooldown dict, severity escalation override, optional pre-store annotation callback (used by the tiny AI), SQLite insert, optional callback for LCD wake-up. Cooldowns are in memory, so a service restart may re-emit an ongoing burst once.

### `store.py`
SQLite with WAL (file DB) and `synchronous=NORMAL`:

- `alerts`: id, ts, source, type, severity, title, summary, details JSON, acknowledged, acked_ts. Indexed by ts and ack/severity.
- `aps`: BSSID primary key, SSID, security, channel, last RSSI, first/last seen, seen count, known.
- `meta`: baseline flags and future settings.

Methods: alert insert/list/get/ack/ack-all/summary/prune, AP upsert/list/get/known BSSIDs/reset baseline, meta get/set, close. `:memory:` is supported for tests. All queries use a lock.

### `engine.py`
`AirWatchEngine` constructs store/detectors, owns alert listeners and status assembly. `start(sources, web, lcd)` starts sources (demo or WiFi/BLE), dashboard and LCD. `run_forever()` waits on a stop event and calls `shutdown()` which stops sources (restoring wlan1), LCD, web and closes the store. Status merges detector snapshots, source state, alert summary, LCD/web state.

Actions: `ack_alerts(id or all)`, `start_baseline_learning(seconds)`, `reset_baseline()`, `get_alerts`, `get_aps`, `get_ble_devices`.

### `demo.py`
`DemoSource` seeds two known APs, finishes baseline learning, then loops through deauth burst, clone Wi-Fi with security downgrade, Apple BLE popup spam, SSID flood and generic BLE flood. It feeds synthetic models directly to the engine; no hardware or raw sockets.

### `web/server.py`
`ThreadingHTTPServer` + `BaseHTTPRequestHandler`. Serves `web/static` and JSON API. GET endpoints: `/health`, `/api/status`, `/api/alerts`, `/api/aps`, `/api/ble`. POST endpoints: `/api/alerts/ack`, `/api/baseline/learn`, `/api/baseline/reset`. Request bodies are limited to 4 KB; JSON parse errors return 400. `/static/` paths are normalized and checked to stay inside the static directory. No authentication — bind to a trusted LAN or localhost.

### `web/static/`
- `index.html`: accessible dark dashboard skeleton.
- `style.css`: responsive CRT/neon theme matching the LCD colors.
- `app.js`: polls status/alerts/APs/BLE every 2 s; builds table rows with DOM `textContent` (no untrusted HTML injection); handles ack all, per-row ack, severity/unacked filters, baseline learn, connection badge, banner.

### `ui/render.py` and `ui/lcd.py`
- `render.py` uses Pillow to draw 128x128 screens: Status, Alerts (scrolling), Wi-Fi, BLE. Font candidates: DejaVu Sans Mono (Pi), Consolas (Windows preview), fallback bitmap font. Text is wrapped/clipped to the 128 px width.
- `lcd.py` uses the vendored Waveshare `LCD_1in44` driver and `RPi.GPIO` active-low buttons. Polls buttons every 40 ms, refreshes at `refresh_seconds`, wakes/jumps to Alerts for medium+ alerts, and exits to `lcd-launcher.service` via `systemd-run` on KEY3. If the hardware or driver is unavailable (for example on a laptop), the thread marks LCD unavailable and exits; the rest of Air Watch keeps running.

### `cli.py`
Subcommands:
- `run`: load config, apply overrides, validate, start engine; prints dashboard URL.
- `preview`: render sample LCD frames to a PNG.
- `diagnose`: read-only hardware/tool/module checks.
- `baseline list|reset`: inspect or clear learned APs in the SQLite database.

## Startup / shutdown sequence (Pi)

1. systemd starts `airwatch.service` as root; `Conflicts=lcd-launcher.service` stops the launcher.
2. `AirWatchEngine` creates SQLite in `/var/lib/airwatch`, loads known APs, starts baseline learning on first run.
3. `LLMController` (or `TinyAIController` when `backend = "rules"`) loads the optional local LLM, saved radio places and learned action values from SQLite, and waits for enough fingerprint samples.
4. `WiFiSource` switches `wlan1` to monitor mode, tunes channel 1, opens raw socket, starts hopping every 300 ms. The AI loop then chooses a control action and applies hop speed and channel focus.
5. `BLESource` unblocks/turns on `hci0`, starts passive Bleak scan, falls back to active on error.
6. `WebServer` listens on 8077; `LCDController` owns the LCD HAT.
7. On stop: sources stop, socket closes, `wlan1` returns to managed mode, LCD clears and releases GPIO, web server shuts down, AI places and policy flush to SQLite, SQLite closes.

## Why no Scapy is used for capture

Scapy is a large dependency and decoding every frame through it is slower on a Pi 4. The custom parser is small, testable with synthetic bytes and handles exactly the management/control metadata Air Watch needs. `scapy` is not required at runtime.

## Testing strategy

- Synthetic raw frames built with `tests/helpers.py` exercise Radiotap, IE, RSN, deauth, beacons, probes and data frames.
- Detector tests use RAM SQLite and synthetic timestamps for deterministic rolling windows.
- BLE tests build `BleAdvertisement` objects directly.
- Web tests start a real `ThreadingHTTPServer` on an ephemeral localhost port and call the JSON API with `urllib`.
- LCD render tests check all four pages and the preview sheet.
- A demo integration test runs the scripted source and verifies that deauth, clone and BLE alerts arrive.

## Future extensions

- Multiple monitor adapters (one per band/channel) to remove hopping gaps.
- Allowlist by SSID/BSSID/OUI for known mesh nodes.
- Optional GPS receiver input (`gpsd`) to attach real coordinates to radio places; the Pi 4 has no built-in GPS.
- Email/ntfy/Telegram/webhook alert delivery with explicit opt-in.
- 5 GHz DFS channel list option and per-band hop intervals.
- Persistent BLE device history and optional tracker detection.
- GitHub-style pcap replay to tune thresholds offline.
