# Air Watch — press kit

Everything a creator, blogger or journalist needs to cover Air Watch.

## One-liner

An open-source passive Wi-Fi and BLE attack monitor for Raspberry Pi with a tiny offline AI
that learns radio "places" — no cloud, no GPS, no frame injection.

## Short description (about 50 words)

Air Watch turns a Raspberry Pi 4 with a Waveshare 1.44" LCD HAT into a listen-only Wi-Fi and
BLE attack detector. It flags 40+ attack patterns on the LCD, a local web dashboard and in
SQLite history, and uses a small offline language model plus Q-learning to choose how it scans
and to rank alerts.

## Long description (about 150 words)

Air Watch is an open-source (MIT) tool that listens to the air around a Raspberry Pi. It
watches Wi-Fi management and control frames plus BLE advertisements for signs of attack:
deauth floods, evil twins, Karma, WPA3 downgrade, beacon floods, BLE spam, name spoofing,
tracker beacons and more. It never sends frames, never jams, never joins a network, and never
stores data payloads.

Its main feature is a tiny offline AI controller. A local SmolLM2-135M model reads the radio
state and picks one action — `STEADY`, `SWEEP`, `FOCUS` or `HUNT`. A Q-learning value table in
SQLite rewards actions that find more severe alerts and new radio "places", and can override
the model when the evidence is clear. It also builds a coarse fingerprint of nearby networks
to learn places and detect movement, then adds place, motion, novelty and a 0–1 priority to
each alert. Everything runs on the Pi: no cloud, no GPS, no telemetry.

The local web dashboard has a neon HUD style, a live severity mix, an RF activity graph and
AI Q-value bars. A demo mode runs without any radio hardware.

## Why it may be a good story

- **Small machine, real AI:** a 135M-parameter model plus a learned value table running fully
  offline on a Raspberry Pi.
- **Listen-only by design:** it is a detector, not an attack tool. It cannot block or send
  anything.
- **It learns from the air:** radio "places", movement, and which scan mode works best.
- **Honest about limits:** it flags unusual radio activity, not people. Mesh nodes, extenders
  and pairing-mode earbuds can trigger warnings. Every alert means "check this".

## Key facts

| Item | Detail |
|---|---|
| Platform | Raspberry Pi 4 (also runs on a laptop in demo mode) |
| Display | Waveshare 1.44" LCD HAT, 128×128 |
| Radio | USB Wi-Fi adapter in monitor mode (default `wlan1`; tested with MediaTek MT7612U) + BLE |
| Language | Python 3.11+ |
| License | MIT |
| AI | SmolLM2-135M via llama.cpp + Q-learning table in SQLite |
| Rules | 40+ Wi-Fi and BLE detection rules (see `docs/DETECTIONS.md`) |
| Storage | Local SQLite; headers and BLE metadata only, never data payloads |
| Network use | None at runtime (no cloud, no telemetry, no external fonts or CDNs) |
| Install | `install.sh` on the Pi, or `python3 -m airwatch run --demo --no-lcd` anywhere |
| Repo | https://github.com/Amarprojunior125/airwatch |
| Live page | https://amarprojunior125.github.io/airwatch/ |

## Assets

| File | Use |
|---|---|
| [`docs/banner.png`](banner.png) | Wide banner (1280×540) for headers and social cards |
| [`docs/dashboard.png`](dashboard.png) | Web dashboard, demo mode |
| [`docs/lcd-preview.png`](lcd-preview.png) | Four LCD HAT pages: status, alert, Wi-Fi, BLE |

## Demo (no hardware needed)

```bash
git clone https://github.com/Amarprojunior125/airwatch.git
cd airwatch
PYTHONPATH=. python3 -m airwatch run --demo --no-lcd --host 127.0.0.1 --port 8077
# open http://127.0.0.1:8077/
```

## Accuracy and safety notes (please include)

- Air Watch flags **unusual radio activity**, not people. It cannot prove that a person is a
  hacker. A Wi-Fi extender, a mesh node, a busy apartment or earbuds in pairing mode can
  trigger a warning. Treat every alert as "check this", not "caught someone".
- It is **not** an intrusion prevention system. It only watches.
- Single-adapter channel hopping can miss a single unicast deauth on an unhit channel.
- Use it only where passive Wi-Fi monitoring is allowed.

## Contact

- GitHub: [@Amarprojunior125](https://github.com/Amarprojunior125) — open an issue on the repo.
- Email: amarboualeg5@gmail.com

## Usage

Screenshots and text in this kit may be reused to cover Air Watch. The project is MIT
licensed; the LCD HAT driver files keep their original Waveshare MIT headers.
