"""Standard-library HTTP server for the Air Watch dashboard and JSON API."""

from __future__ import annotations

import json
import logging
import mimetypes
import posixpath
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .. import __app_name__, __version__

LOG = logging.getLogger("airwatch.web")
STATIC_DIR = Path(__file__).resolve().parent / "static"


class WebServer:
    def __init__(self, engine, host: str, port: int) -> None:
        self.engine = engine
        self.host = host
        self.port = int(port)
        self._httpd: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None

    def start(self) -> None:
        engine = self.engine
        static_dir = STATIC_DIR

        class Handler(AirWatchHandler):
            pass

        Handler.engine = engine
        Handler.static_dir = static_dir
        self._httpd = ThreadingHTTPServer((self.host, self.port), Handler)
        self._httpd.daemon_threads = True
        self.port = int(self._httpd.server_address[1])
        self.thread = threading.Thread(
            target=self._httpd.serve_forever, name="airwatch-web", daemon=True
        )
        self.thread.start()

    def stop(self) -> None:
        httpd = self._httpd
        self._httpd = None
        if httpd is not None:
            try:
                httpd.shutdown()
            except Exception:
                pass
            try:
                httpd.server_close()
            except Exception:
                pass
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=3.0)
        self.thread = None


class AirWatchHandler(BaseHTTPRequestHandler):
    engine = None
    static_dir: Path = STATIC_DIR
    server_version = "AirWatch/" + __version__

    # Keep the journal quiet for normal requests.
    def log_message(self, fmt, *args):
        LOG.debug("%s - %s", self.address_string(), fmt % args)

    # ── helpers ─────────────────────────────────────────────────────────
    def _send_json(self, payload: dict, status: int = 200) -> None:
        body = json.dumps(payload, default=str).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _send_file(self, path: Path) -> None:
        try:
            data = path.read_bytes()
        except OSError:
            self._send_json({"error": "not found"}, 404)
            return
        ctype, _ = mimetypes.guess_type(str(path))
        ctype = ctype or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
            ctype += "; charset=utf-8"
        try:
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _read_json(self) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            length = 0
        if length > 4096:
            self._send_json({"error": "request too large"}, 413)
            return None
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            self._send_json({"error": "invalid JSON"}, 400)
            return None
        if not isinstance(data, dict):
            self._send_json({"error": "JSON object required"}, 400)
            return None
        return data

    def _static_path(self, url_path: str) -> Path | None:
        rel = url_path[len("/static/"):]
        rel = posixpath.normpath(rel).lstrip("/")
        if not rel or rel.startswith("..") or ".." in rel.split("/"):
            return None
        candidate = (self.static_dir / rel).resolve()
        root = self.static_dir.resolve()
        try:
            candidate.relative_to(root)
        except ValueError:
            return None
        return candidate

    # ── GET ─────────────────────────────────────────────────────────────
    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        route = urllib.parse.unquote(parsed.path)
        query = urllib.parse.parse_qs(parsed.query)
        if route in ("/", "/index.html"):
            self._send_file(self.static_dir / "index.html")
            return
        if route == "/favicon.ico":
            try:
                self.send_response(204)
                self.end_headers()
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        if route.startswith("/static/"):
            path = self._static_path(route)
            if path is None or not path.is_file():
                self._send_json({"error": "not found"}, 404)
            else:
                self._send_file(path)
            return
        if route == "/health":
            self._send_json({"ok": True, "app": __app_name__, "version": __version__, "ts": time.time()})
            return
        if route == "/api/status":
            self._send_json(self.engine.get_status())
            return
        if route == "/api/alerts":
            limit = self._int_query(query, "limit", 100, 1, 500)
            since_id = self._int_query(query, "since_id", None, 1, None)
            severity = (query.get("severity") or [None])[0]
            if severity is not None:
                severity = severity.lower()
                if severity not in ("info", "low", "medium", "high", "critical"):
                    self._send_json({"error": "invalid severity"}, 400)
                    return
            unacked = (query.get("unacked") or ["0"])[0] in ("1", "true", "yes")
            alerts = self.engine.get_alerts(
                limit=limit, since_id=since_id, severity=severity, unacked_only=unacked
            )
            self._send_json({
                "alerts": [a.to_dict() for a in alerts],
                "summary": self.engine.store.alert_summary(),
                "server_time": time.time(),
            })
            return
        if route == "/api/aps":
            limit = self._int_query(query, "limit", 200, 1, 500)
            known_raw = (query.get("known") or [None])[0]
            known = None
            if known_raw in ("1", "true", "yes"):
                known = True
            elif known_raw in ("0", "false", "no"):
                known = False
            self._send_json({"aps": self.engine.get_aps(limit=limit, known=known), "server_time": time.time()})
            return
        if route == "/api/ble":
            limit = self._int_query(query, "limit", 100, 1, 500)
            self._send_json({
                "devices": self.engine.get_ble_devices(limit=limit),
                "server_time": time.time(),
            })
            return
        self._send_json({"error": "not found"}, 404)

    def _int_query(self, query: dict, name: str, default, minimum: int, maximum: int | None):
        raw = (query.get(name) or [None])[0]
        if raw in (None, ""):
            return default
        try:
            value = int(raw)
        except ValueError:
            return default
        if minimum is not None and value < minimum:
            value = minimum
        if maximum is not None and value > maximum:
            value = maximum
        return value

    # ── POST ────────────────────────────────────────────────────────────
    def do_POST(self):
        parsed = urllib.parse.urlsplit(self.path)
        route = parsed.path
        data = self._read_json()
        if data is None:
            return
        if route == "/api/alerts/ack":
            alert_id = data.get("id")
            if alert_id is not None:
                try:
                    alert_id = int(alert_id)
                except (TypeError, ValueError):
                    self._send_json({"error": "id must be an integer"}, 400)
                    return
            summary = self.engine.ack_alerts(alert_id)
            self._send_json({"ok": True, "summary": summary})
            return
        if route == "/api/baseline/learn":
            seconds = data.get("seconds")
            if seconds is not None:
                try:
                    seconds = float(seconds)
                except (TypeError, ValueError):
                    self._send_json({"error": "seconds must be a number"}, 400)
                    return
                if not (1 <= seconds <= 3600):
                    self._send_json({"error": "seconds must be between 1 and 3600"}, 400)
                    return
            self._send_json(self.engine.start_baseline_learning(seconds))
            return
        if route == "/api/baseline/reset":
            self._send_json(self.engine.reset_baseline())
            return
        if route == "/api/ai/reset":
            self._send_json(self.engine.reset_ai_places())
            return
        self._send_json({"error": "not found"}, 404)
