"""Pillow renderer for the 128x128 Waveshare LCD HAT."""

from __future__ import annotations

import os
from typing import Any

from PIL import Image, ImageDraw, ImageFont

from ..models import SEVERITY_RANK
from ..util import format_clock, format_duration, truncate

W = H = 128

BG = (3, 5, 3)
PANEL = (10, 18, 10)
PANEL2 = (15, 29, 16)
EDGE = (225, 29, 46)
ACCENT = (57, 255, 20)
TEXT = (201, 255, 193)
DIM = (77, 138, 88)
WARN = (255, 176, 32)
BAD = (255, 59, 78)
BLUE = (68, 200, 255)
WHITE = (235, 245, 235)

SEV_COLOR = {
    "info": DIM,
    "low": BLUE,
    "medium": WARN,
    "high": BAD,
    "critical": BAD,
}

_fonts: dict[tuple[int, bool], Any] = {}

_BOLD_CANDIDATES = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
    "C:/Windows/Fonts/consolab.ttf",
    "consolab.ttf",
    "DejaVuSansMono-Bold.ttf",
]
_REG_CANDIDATES = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "C:/Windows/Fonts/consola.ttf",
    "consola.ttf",
    "DejaVuSansMono.ttf",
]


def font(size: int, bold: bool = True):
    key = (size, bold)
    if key in _fonts:
        return _fonts[key]
    candidates = _BOLD_CANDIDATES if bold else _REG_CANDIDATES
    chosen = None
    for path in candidates:
        try:
            chosen = ImageFont.truetype(path, size)
            break
        except OSError:
            continue
    if chosen is None:
        try:
            chosen = ImageFont.load_default()
        except Exception:
            chosen = ImageFont.load_default()
    _fonts[key] = chosen
    return chosen


def _width(draw: ImageDraw.ImageDraw, text: str, fnt) -> float:
    try:
        return draw.textlength(text, font=fnt)
    except Exception:
        return len(text) * 6


def fit(draw: ImageDraw.ImageDraw, text: str, fnt, max_width: int) -> str:
    text = "" if text is None else str(text)
    if _width(draw, text, fnt) <= max_width:
        return text
    while text and _width(draw, text + "…", fnt) > max_width:
        text = text[:-1]
    return (text + "…") if text else "…"


def wrap(draw: ImageDraw.ImageDraw, text: str, fnt, max_width: int, max_lines: int) -> list[str]:
    text = "" if text is None else str(text).replace("\n", " ").strip()
    if not text:
        return []
    words = text.split(" ")
    lines: list[str] = []
    current = ""
    for word in words:
        candidate = (current + " " + word).strip()
        if _width(draw, candidate, fnt) <= max_width:
            current = candidate
        else:
            if current:
                lines.append(current)
                current = ""
            if _width(draw, word, fnt) <= max_width:
                current = word
            else:
                # Break a very long token by characters.
                chunk = ""
                for char in word:
                    if _width(draw, chunk + char, fnt) <= max_width:
                        chunk += char
                    else:
                        if chunk:
                            lines.append(chunk)
                        chunk = char
                current = chunk
        if len(lines) >= max_lines:
            break
    if current and len(lines) < max_lines:
        lines.append(current)
    if len(lines) > max_lines:
        lines = lines[:max_lines]
    if lines and len(" ".join(lines)) < len(text):
        lines[-1] = fit(draw, lines[-1] + "…", fnt, max_width)
    return lines[:max_lines]


def _canvas(title: str, subtitle: str = "") -> tuple[Image.Image, ImageDraw.ImageDraw]:
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    # Subtle scanlines so the screen reads as a CRT panel.
    for y in range(0, H, 4):
        d.line([(1, y), (W - 2, y)], fill=(6, 12, 6))
    d.rounded_rectangle([0, 0, W - 1, H - 1], radius=3, outline=EDGE)
    d.rounded_rectangle([2, 2, W - 3, H - 3], radius=2, outline=(60, 16, 20))
    # Title glows green and the divider fades from red at the edges.
    d.text((W // 2 + 1, 12), title, font=font(10), fill=(10, 40, 12), anchor="mm")
    d.text((W // 2, 11), title, font=font(10), fill=ACCENT, anchor="mm")
    d.line([(7, 21), (W - 8, 21)], fill=EDGE)
    d.line([(14, 22), (W - 15, 22)], fill=(70, 20, 24))
    if subtitle:
        d.text((W // 2, 29), fit(d, subtitle, font(8, False), W - 14), font=font(8, False),
               fill=DIM, anchor="mm")
    return img, d


def _footer(d: ImageDraw.ImageDraw, text: str) -> None:
    d.text((W // 2, 121), fit(d, text, font(7, False), W - 8), font=font(7, False),
           fill=DIM, anchor="mm")


def _status_banner(d: ImageDraw.ImageDraw, y0: int, y1: int, color, icon: str,
                   headline: str, subline: str) -> None:
    d.rounded_rectangle([4, y0, W - 5, y1], radius=6, fill=PANEL2, outline=color)
    d.rectangle([4, y0, 15, y1], fill=color)
    # Hazard stripes on the right edge mark the alert state.
    stripe = (110, 22, 30) if color == BAD else (24, 70, 24)
    for i in range(4):
        x = W - 9 - i * 4
        d.line([(x + 4, y0 + 3), (x, y1 - 3)], fill=stripe)
    d.text((10, (y0 + y1) // 2), icon, font=font(11), fill=BG, anchor="mm")
    d.text((20, y0 + 11), fit(d, headline, font(10), 92), font=font(10), fill=color)
    d.text((20, y0 + 25), fit(d, subline, font(7, False), 92), font=font(7, False), fill=TEXT)


def render_status(state: dict) -> Image.Image:
    img, d = _canvas("AIR WATCH")
    summary = state.get("alerts") or {}
    wifi = state.get("wifi") or {}
    ble = state.get("ble") or {}
    attack_count = int(summary.get("unacked_attack") or 0)
    latest = summary.get("latest_unacked") or state.get("last_alert")
    if attack_count > 0:
        color = BAD
        head = "ATTACK DETECTED"
        sub = latest.get("title") if isinstance(latest, dict) else "Check the alert page"
    else:
        color = ACCENT
        head = "ALL CLEAR"
        sub = "No unacknowledged attacks"
    _status_banner(d, 24, 63, color, "!" if attack_count else "✓", head, sub or "")

    wsrc = wifi.get("source") or {}
    bsrc = ble.get("source") or {}
    wst = wifi.get("stats") or {}
    bst = ble.get("stats") or {}

    wifi_ok = bool(wsrc.get("ready"))
    wifi_line = "WiFi: OFF"
    if wifi_ok:
        wifi_line = "WiFi: ch%s %s %sf" % (
            wsrc.get("channel") or "--", "HOP" if wsrc.get("hopping") else "FIX",
            wst.get("frames_total") or 0,
        )
    if wsrc.get("error"):
        wifi_line = "WiFi: ERR"
    ble_ok = bool(bsrc.get("ready"))
    ble_line = "BLE: OFF"
    if ble_ok:
        ble_line = "BLE: %s %sa %sd" % (
            (bsrc.get("scanning_mode") or "pass").upper()[:4],
            bst.get("advertisements") or 0, ble.get("device_count") or 0,
        )
    if bsrc.get("error"):
        ble_line = "BLE: ERR"
    if wifi.get("learning"):
        baseline = "LEARN %ds" % int(wifi.get("learning_remaining_seconds") or 0)
    elif wifi.get("baseline_ready"):
        baseline = "READY"
    else:
        baseline = "PENDING"
    ap_line = "APs: %s/%s %s" % (wifi.get("known_aps") or 0, wifi.get("unique_aps") or 0, baseline)
    alert_line = "Alerts: %s unack / %s all" % (summary.get("unacked") or 0, summary.get("total") or 0)
    ai = state.get("ai") or {}
    ai_line = "AI: OFF"
    ai_color = DIM
    if ai.get("enabled"):
        mode = ai.get("mode")
        place = ai.get("place") or "?"
        if mode == "moving":
            ai_line, ai_color = "AI: MOVING %s" % place, WARN
        elif mode == "stationary":
            ai_line, ai_color = "AI: STILL %s" % place, ACCENT
        elif mode == "learning":
            ai_line, ai_color = "AI: LEARNING", ACCENT
        elif mode == "unknown":
            ai_line, ai_color = "AI: NO SIGNAL", WARN
        else:
            ai_line, ai_color = "AI: %s" % str(mode or "ON").upper(), ACCENT

    rows = [
        (wifi_line, ACCENT if wifi_ok else BAD),
        (ble_line, ACCENT if ble_ok else BAD),
        (ap_line, ACCENT if wifi.get("baseline_ready") else WARN),
        (ai_line, ai_color),
        (alert_line, BAD if attack_count else TEXT),
    ]
    y = 67
    for text, color in rows:
        d.rectangle([6, y + 2, 9, y + 6], fill=color)
        d.rectangle([7, y + 3, 8, y + 5], fill=BG)
        d.text((13, y), fit(d, text, font(8, False), W - 19), font=font(8, False), fill=color)
        y += 10
    _footer(d, "1/4  L/R=PAGE  KEY1=ACK  KEY3=EXIT")
    return img


def render_alert(state: dict, alerts: list[dict] | None, index: int = 0) -> Image.Image:
    alerts = alerts or []
    if not alerts:
        img, d = _canvas("ALERTS", "0 ALERTS")
        d.text((W // 2, 58), "NO ALERTS YET", font=font(11), fill=ACCENT, anchor="mm")
        d.text((W // 2, 76), "Listening passively", font=font(8, False), fill=DIM, anchor="mm")
        _footer(d, "L/R  KEY3=EXIT")
        return img
    index = max(0, min(index, len(alerts) - 1))
    alert = alerts[index]
    color = SEV_COLOR.get(alert.get("severity"), DIM)
    img, d = _canvas("ALERT %d/%d" % (index + 1, len(alerts)))
    d.text((7, 25), (alert.get("severity") or "info").upper(), font=font(8), fill=color)
    d.text((W - 7, 25), format_clock(alert.get("ts")), font=font(8, False), fill=DIM, anchor="ra")
    d.line([(7, 35), (W - 8, 35)], fill=color)
    title_font = font(10)
    title_lines = wrap(d, alert.get("title") or "", title_font, W - 14, 2)
    y = 39
    for line in title_lines:
        d.text((7, y), line, font=title_font, fill=WHITE)
        y += 12
    summary_font = font(8, False)
    summary_lines = wrap(d, alert.get("summary") or "", summary_font, W - 14, 5)
    y = max(y + 1, 55)
    for line in summary_lines:
        if y > 104:
            break
        d.text((7, y), line, font=summary_font, fill=TEXT)
        y += 9
    source_type = "%s · %s" % (alert.get("source") or "", alert.get("type") or "")
    d.text((7, 108), fit(d, source_type, font(7, False), W - 14), font=font(7, False), fill=DIM)
    if alert.get("acknowledged"):
        _footer(d, "ACKED · UP/DN=SCROLL · L/R=PAGE")
    else:
        _footer(d, "KEY1=ACK · UP/DN=SCROLL · L/R=PAGE")
    return img


def render_wifi(state: dict) -> Image.Image:
    wifi = state.get("wifi") or {}
    src = wifi.get("source") or {}
    stats = wifi.get("stats") or {}
    img, d = _canvas("WI-FI")
    if src.get("error"):
        state_text, state_color = "ERR " + str(src.get("error")), BAD
    elif src.get("ready"):
        state_text, state_color = "LISTENING", ACCENT
    else:
        state_text, state_color = "OFF", BAD
    lines = [
        ("IFACE %s  %s" % (src.get("iface") or "--", "MON" if src.get("monitor_mode") else "MON-FIXED"), state_color),
        ("STATE %s" % truncate(state_text, 16), state_color),
        ("CH %s  %s" % (src.get("channel") or "--", "HOPPING" if src.get("hopping") else "FIXED"), TEXT),
        ("FRAMES %s  BEACON %s" % (stats.get("frames_total") or 0, stats.get("beacons") or 0), TEXT),
        ("DEAUTH %s  DISASSOC %s" % (stats.get("deauth") or 0, stats.get("disassoc") or 0), TEXT),
        ("AUTH %s  ASSOC %s" % (stats.get("auth") or 0, stats.get("assoc") or 0), TEXT),
        ("PROBE %s  CTRL %s" % (stats.get("probe_requests") or 0, stats.get("control") or 0), TEXT),
    ]
    if wifi.get("learning"):
        base = "LEARNING %ds" % int(wifi.get("learning_remaining_seconds") or 0)
        base_color = WARN
    else:
        base = "%s  %s known / %s seen" % ("READY" if wifi.get("baseline_ready") else "PENDING",
                                           wifi.get("known_aps") or 0, wifi.get("unique_aps") or 0)
        base_color = ACCENT if wifi.get("baseline_ready") else WARN
    lines.append(("BASE " + base, base_color))
    y = 28
    for text, color in lines:
        d.text((7, y), fit(d, text, font(8, False), W - 14), font=font(8, False), fill=color)
        y += 11
    if stats.get("parse_errors"):
        d.text((7, y), "PARSE ERR %s" % stats.get("parse_errors"), font=font(7, False), fill=WARN)
    _footer(d, "2/4  L/R=PAGE  KEY1=ACK")
    return img


def render_ble(state: dict) -> Image.Image:
    ble = state.get("ble") or {}
    src = ble.get("source") or {}
    stats = ble.get("stats") or {}
    img, d = _canvas("BLE")
    if src.get("error"):
        state_text, state_color = "ERR " + str(src.get("error")), BAD
    elif src.get("ready"):
        state_text, state_color = "SCANNING", ACCENT
    else:
        state_text, state_color = "OFF", BAD
    lines = [
        ("STATE %s" % truncate(state_text, 17), state_color),
        ("MODE %s" % (src.get("scanning_mode") or "--").upper(), TEXT),
        ("ADS %s  DEVICES %s" % (stats.get("advertisements") or 0, ble.get("device_count") or 0), TEXT),
        ("LAST %s" % format_clock(src.get("last_ad_ts")), DIM),
    ]
    families = ble.get("family_counts") or {}
    for family, count in sorted(families.items(), key=lambda kv: (-kv[1], kv[0]))[:4]:
        lines.append(("%s %s" % (truncate(family, 16), count), WARN))
    if len(lines) == 4:
        lines.append(("NO POPUP SIGNATURES YET", DIM))
    y = 30
    for text, color in lines[:8]:
        d.text((7, y), fit(d, text, font(8, False), W - 14), font=font(8, False), fill=color)
        y += 11
    _footer(d, "3/4  L/R=PAGE  KEY1=ACK")
    return img


def render_page(state: dict, page: int = 0, alerts: list[dict] | None = None,
                alert_index: int = 0) -> Image.Image:
    page = page % 4
    if page == 0:
        return render_status(state)
    if page == 1:
        return render_alert(state, alerts, alert_index)
    if page == 2:
        return render_wifi(state)
    return render_ble(state)


def preview_sheet(state: dict, alerts: list[dict] | None = None) -> Image.Image:
    frames = [
        render_status(state),
        render_alert(state, alerts, 0),
        render_wifi(state),
        render_ble(state),
    ]
    gap = 6
    sheet = Image.new("RGB", (len(frames) * W + (len(frames) - 1) * gap, H), (70, 70, 70))
    for i, frame in enumerate(frames):
        sheet.paste(frame, (i * (W + gap), 0))
    return sheet
