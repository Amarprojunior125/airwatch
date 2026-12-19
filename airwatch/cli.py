"""Command-line interface for Air Watch."""

from __future__ import annotations

import argparse
import importlib.util
import logging
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

from . import __app_name__, __version__
from .config import Config, ConfigError, load_config, validate_config
from .engine import AirWatchEngine
from .store import Store

LOG = logging.getLogger("airwatch")


def setup_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, str(level).upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


def _load(args, *, need_config: bool = False) -> Config:
    path = getattr(args, "config", None)
    cfg = load_config(path) if path else Config()
    return cfg


def build_run_config(args) -> Config:
    cfg = _load(args)
    if getattr(args, "iface", None):
        cfg.general.interface = args.iface
    if getattr(args, "data_dir", None):
        cfg.general.data_dir = args.data_dir
    if getattr(args, "log_level", None):
        cfg.general.log_level = args.log_level
    if getattr(args, "demo", False):
        cfg.general.demo = True
    if getattr(args, "no_wifi", False):
        cfg.wifi.enabled = False
    if getattr(args, "no_ble", False):
        cfg.ble.enabled = False
    if getattr(args, "no_web", False):
        cfg.web.enabled = False
    if getattr(args, "no_lcd", False):
        cfg.lcd.enabled = False
    if getattr(args, "host", None):
        cfg.web.host = args.host
    if getattr(args, "port", None) is not None:
        cfg.web.port = args.port
    if getattr(args, "channel", None) is not None:
        cfg.wifi.lock_channel = args.channel
    validate_config(cfg)
    return cfg


def cmd_run(args) -> int:
    try:
        cfg = build_run_config(args)
    except ConfigError as exc:
        print("Config error: %s" % exc, file=sys.stderr)
        return 2
    setup_logging(cfg.general.log_level)
    if cfg.general.demo:
        LOG.info("Starting Air Watch in demo mode (no hardware capture)")
    else:
        LOG.info("Starting Air Watch on interface %s", cfg.general.interface)
    try:
        engine = AirWatchEngine(cfg)
    except Exception as exc:
        LOG.error("Could not start Air Watch: %s", exc)
        return 1
    if cfg.web.enabled:
        host = "127.0.0.1" if cfg.web.host in ("0.0.0.0", "::") else cfg.web.host
        print("Air Watch dashboard: http://%s:%d/" % (host, cfg.web.port), flush=True)

    def _handle_stop(signum, _frame):
        LOG.info("Signal %s received; stopping cleanly", signum)
        engine.request_stop()

    try:
        signal.signal(signal.SIGTERM, _handle_stop)
        signal.signal(signal.SIGINT, _handle_stop)
    except (ValueError, OSError):
        pass
    engine.run_forever()
    return 0


def _sample_preview() -> tuple[dict, list[dict]]:
    now = time.time()
    alert = {
        "id": 2, "ts": now - 8, "source": "wifi", "type": "wifi_clone_ap",
        "severity": "high", "title": "Possible evil twin (security downgrade)",
        "summary": "Network 'HomeNet' is now also advertised by aa:bb:cc:dd:ee:02 as Open. Known hardware: aa:bb:cc:dd:ee:01. Possible clone Wi-Fi.",
        "acknowledged": False, "details": {"ssid": "HomeNet"},
    }
    alert2 = {
        "id": 1, "ts": now - 42, "source": "wifi", "type": "wifi_deauth",
        "severity": "high", "title": "Wi-Fi deauth burst",
        "summary": "6 deauth frames in 10s from 1 source(s).",
        "acknowledged": False, "details": {"count": 6},
    }
    status = {
        "app": __app_name__, "version": __version__, "now": now, "uptime_seconds": 754,
        "demo": True, "interface": "wlan1",
        "alerts": {
            "total": 7, "unacked": 2, "unacked_attack": 2,
            "by_severity": {}, "latest_unacked": alert,
        },
        "last_alert": alert,
        "wifi": {
            "enabled": True,
            "source": {"ready": True, "stopped": False, "iface": "wlan1", "channel": 6,
                       "hopping": True, "frames": 1234, "parse_errors": 0,
                       "last_frame_ts": now, "error": None, "monitor_mode": True},
            "stats": {"frames_total": 1234, "beacons": 900, "deauth": 12, "disassoc": 0,
                      "auth": 3, "assoc": 1, "probe_requests": 40, "control": 10,
                      "probe_responses": 8, "management": 1000, "data": 200, "parse_errors": 0},
            "unique_aps": 7, "known_aps": 5, "baseline_ready": True,
            "learning": False, "learning_remaining_seconds": 0.0,
        },
        "ble": {
            "enabled": True,
            "source": {"ready": True, "stopped": False, "scanning_mode": "passive",
                       "advertisements": 321, "last_ad_ts": now, "error": None},
            "stats": {"advertisements": 321, "devices": 14, "last_ad_ts": now},
            "family_counts": {"apple_proximity_pairing": 26, "google_fast_pair": 3},
            "device_count": 14,
        },
        "ai": {
            "enabled": True, "mode": "stationary", "place_id": 1, "place": "Place 1",
            "places_known": 3, "confidence": 0.92,
            "positioning": "Wi-Fi/BLE radio fingerprint only; no GPS",
            "policy": {"hop_interval_ms": 300, "focus_channel": None, "focus_remaining_seconds": 0.0},
        },
        "lcd": {"enabled": True, "available": True, "status": "running", "page": 0},
        "web": {"enabled": True, "host": "0.0.0.0", "port": 8077, "running": True},
    }
    return status, [alert, alert2]


def cmd_preview(args) -> int:
    try:
        from .ui.render import preview_sheet
    except Exception as exc:
        print("Could not load Pillow renderer: %s" % exc, file=sys.stderr)
        return 1
    status, alerts = _sample_preview()
    sheet = preview_sheet(status, alerts)
    out = Path(args.out).expanduser()
    if out.parent and str(out.parent) not in ("", "."):
        out.parent.mkdir(parents=True, exist_ok=True)
    sheet.save(out)
    print("LCD preview saved: %s" % out)
    return 0


def _check_module(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


def _run_quiet(args: list[str], timeout: float = 4.0) -> str:
    try:
        result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, timeout=timeout)
        return (result.stdout or "").strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return "error: %s" % exc


def cmd_diagnose(args) -> int:
    try:
        cfg = _load(args)
        if getattr(args, "iface", None):
            cfg.general.interface = args.iface
    except ConfigError as exc:
        print("Config error: %s" % exc, file=sys.stderr)
        return 2
    iface = cfg.general.interface
    print("%s %s diagnose" % (__app_name__, __version__))
    print("Python      :", sys.version.split()[0], "on", sys.platform)
    print("Config iface:", iface)
    print("Data dir    :", cfg.data_path())
    print("User        : uid=%s%s" % (getattr(os, "geteuid", lambda: "n/a")(),
                                      " (root)" if getattr(os, "geteuid", lambda: 1)() == 0 else " (not root)"))
    print("")
    fatal = 0
    warnings = 0

    def line(label: str, ok: bool | None, detail: str) -> None:
        nonlocal fatal, warnings
        tag = "OK  " if ok else ("WARN" if ok is None else "FAIL")
        if ok is False:
            fatal += 1
        elif ok is None:
            warnings += 1
        print("[%s] %-12s %s" % (tag, label, detail))

    line("Interface", Path("/sys/class/net/%s" % iface).exists(),
         "/sys/class/net/%s %s" % (iface, "exists" if Path("/sys/class/net/%s" % iface).exists() else "missing"))
    iw = shutil.which("iw")
    line("iw tool", bool(iw), iw or "not installed (sudo apt install iw)")
    if iw and Path("/sys/class/net/%s" % iface).exists():
        info = _run_quiet([iw, "dev", iface, "info"])
        line("iw info", True, info.replace("\n", " | ")[:180] if info else "no output")
    else:
        line("iw info", None, "skipped")
    for tool in ("ip", "hciconfig", "rfkill"):
        path = shutil.which(tool)
        line(tool, bool(path), path or "not installed")
    bt = Path("/sys/class/bluetooth/hci0").exists()
    line("Bluetooth", bt if bt else None, "hci0 present" if bt else "hci0 missing")
    for module, required in (("bleak", True), ("PIL", True), ("spidev", True),
                             ("RPi.GPIO", True), ("numpy", True)):
        present = _check_module(module)
        line("module %s" % module, present if required else None,
             "importable" if present else "not installed")
    lcd_ok = Path("/dev/spidev0.0").exists()
    line("LCD SPI", lcd_ok if lcd_ok else None, "/dev/spidev0.0 present" if lcd_ok else "/dev/spidev0.0 missing")
    fonts_ok = Path("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf").exists()
    line("LCD font", fonts_ok if fonts_ok else None,
         "DejaVu mono found" if fonts_ok else "DejaVu mono missing (fallback font will be used)")
    print("")
    print("Result: %d fatal issue(s), %d warning(s)" % (fatal, warnings))
    if fatal == 0:
        print("Ready for: run --config <config.toml>")
        if getattr(os, "geteuid", lambda: 1)() != 0 and not cfg.general.demo:
            print("Note: raw Wi-Fi capture and monitor mode need root (or CAP_NET_RAW).")
    return 0 if fatal == 0 else 1


def cmd_baseline(args) -> int:
    try:
        cfg = _load(args)
        if getattr(args, "data_dir", None):
            cfg.general.data_dir = args.data_dir
    except ConfigError as exc:
        print("Config error: %s" % exc, file=sys.stderr)
        return 2
    db = cfg.data_path() / "airwatch.db"
    if args.action == "reset":
        store = Store(str(db))
        store.reset_baseline()
        store.close()
        print("Baseline reset. Restart the Air Watch service or start learning in the dashboard.")
        return 0
    store = Store(str(db))
    try:
        aps = store.list_aps(limit=500)
        if not aps:
            print("No access points in %s yet." % db)
            return 0
        print("%-4s  %-17s  %-4s  %-12s  %s" % ("KNW", "BSSID", "CH", "SECURITY", "SSID"))
        for ap in aps:
            print("%-4s  %-17s  %-4s  %-12s  %s" % (
                "yes" if ap.known else "no",
                ap.bssid, ap.channel if ap.channel is not None else "--",
                ap.security, ap.display_ssid,
            ))
    finally:
        store.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="airwatch",
        description="Passive Wi-Fi and BLE attack monitor for Raspberry Pi.",
    )
    parser.add_argument("--version", action="version", version="%(prog)s " + __version__)
    sub = parser.add_subparsers(dest="command")

    run_p = sub.add_parser("run", help="run the monitor and dashboard")
    run_p.add_argument("--config", "-c", help="TOML config file")
    run_p.add_argument("--demo", action="store_true", help="run synthetic demo events")
    run_p.add_argument("--iface", help="wireless interface (default wlan1)")
    run_p.add_argument("--channel", type=int, help="lock monitor to one channel")
    run_p.add_argument("--host", help="web bind address")
    run_p.add_argument("--port", type=int, help="web port")
    run_p.add_argument("--data-dir", help="data directory for SQLite")
    run_p.add_argument("--log-level", choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"])
    run_p.add_argument("--no-wifi", action="store_true", help="disable Wi-Fi monitor")
    run_p.add_argument("--no-ble", action="store_true", help="disable BLE scanner")
    run_p.add_argument("--no-web", action="store_true", help="disable dashboard")
    run_p.add_argument("--no-lcd", action="store_true", help="disable LCD UI")
    run_p.set_defaults(func=cmd_run)

    preview_p = sub.add_parser("preview", help="render sample LCD screens to a PNG")
    preview_p.add_argument("--out", "-o", default="airwatch-preview.png")
    preview_p.set_defaults(func=cmd_preview)

    diag_p = sub.add_parser("diagnose", help="check hardware, tools and Python modules")
    diag_p.add_argument("--config", "-c")
    diag_p.add_argument("--iface")
    diag_p.set_defaults(func=cmd_diagnose)

    base_p = sub.add_parser("baseline", help="inspect or reset the learned access-point baseline")
    base_p.add_argument("--config", "-c")
    base_p.add_argument("--data-dir")
    base_sub = base_p.add_subparsers(dest="action")
    base_sub.add_parser("list", help="list learned access points")
    base_sub.add_parser("reset", help="clear learned baseline")
    base_p.set_defaults(func=cmd_baseline)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    if args.command == "baseline" and not getattr(args, "action", None):
        args.action = "list"
    try:
        return int(args.func(args) or 0)
    except KeyboardInterrupt:
        return 130
