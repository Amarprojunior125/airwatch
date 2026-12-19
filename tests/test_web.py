import json
import tempfile
import unittest
import urllib.error
import urllib.request

from airwatch.config import Config
from airwatch.engine import AirWatchEngine
from airwatch.models import Alert
from airwatch.store import Store


class WebServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cfg = Config()
        cfg.general.data_dir = cls._tmp.name
        cfg.web.host = "127.0.0.1"
        cfg.web.port = 0
        cfg.lcd.enabled = False
        cfg.wifi.baseline_learn_seconds = 0
        cls.engine = AirWatchEngine(cfg, store=Store(":memory:"))
        cls.engine.start(sources=False, web=True, lcd=False)
        cls.port = cls.engine.web_server.port
        cls.base = "http://127.0.0.1:%d" % cls.port
        cls.alert = cls.engine.emitter.emit(
            source="wifi", type="wifi_deauth", severity="high",
            title="Test deauth alert", summary="Test summary", key="test-alert",
            details={"count": 5},
        )
        cls.info = cls.engine.emitter.emit(
            source="wifi", type="wifi_new_ap", severity="info",
            title="New AP", summary="Info", key="test-info",
        )

    @classmethod
    def tearDownClass(cls):
        cls.engine.shutdown()
        cls._tmp.cleanup()

    def get_json(self, path):
        with urllib.request.urlopen(self.base + path, timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def post_json(self, path, payload):
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.base + path, data=data, method="POST",
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def test_index_and_static_files(self):
        with urllib.request.urlopen(self.base + "/", timeout=5) as resp:
            html = resp.read().decode("utf-8")
            self.assertIn("AIR WATCH", html)
            self.assertIn("/static/app.js", html)
        with urllib.request.urlopen(self.base + "/static/app.js", timeout=5) as resp:
            js = resp.read().decode("utf-8")
            self.assertIn("fetchJSON", js)
        with urllib.request.urlopen(self.base + "/static/style.css", timeout=5) as resp:
            css = resp.read().decode("utf-8")
            self.assertIn("--green", css)

    def test_health(self):
        data = self.get_json("/health")
        self.assertTrue(data["ok"])
        self.assertEqual(data["app"], "Air Watch")

    def test_status_contains_sections(self):
        data = self.get_json("/api/status")
        self.assertIn("wifi", data)
        self.assertIn("ble", data)
        self.assertIn("alerts", data)
        self.assertGreaterEqual(data["alerts"]["total"], 2)
        self.assertGreaterEqual(data["alerts"]["unacked_attack"], 1)
        self.assertEqual(data["web"]["running"], True)
        self.assertIn("ai", data)
        self.assertTrue(data["ai"]["enabled"])
        self.assertIn("policy", data["ai"])
        self.assertFalse(data["lcd"]["available"])

    def test_alerts_endpoint_and_filters(self):
        data = self.get_json("/api/alerts?limit=10")
        self.assertTrue(any(a["title"] == "Test deauth alert" for a in data["alerts"]))
        unacked = self.get_json("/api/alerts?unacked=1")
        self.assertTrue(all(not a["acknowledged"] for a in unacked["alerts"]))
        high = self.get_json("/api/alerts?severity=high")
        self.assertTrue(all(a["severity"] == "high" for a in high["alerts"]))
        info = self.get_json("/api/alerts?severity=info")
        self.assertTrue(any(a["title"] == "New AP" for a in info["alerts"]))

    def test_aps_and_ble_endpoints(self):
        self.assertIn("aps", self.get_json("/api/aps"))
        self.assertIn("devices", self.get_json("/api/ble"))

    def test_ack_single_and_all(self):
        extra = self.engine.emitter.emit(
            source="ble", type="ble_spam", severity="medium",
            title="Extra alert", summary="For single ack", key="test-extra",
        )
        result = self.post_json("/api/alerts/ack", {"id": extra.id})
        self.assertTrue(result["ok"])
        self.assertTrue(self.engine.store.get_alert(extra.id).acknowledged)
        result = self.post_json("/api/alerts/ack", {})
        self.assertEqual(result["summary"]["unacked"], 0)
        self.assertEqual(self.get_json("/api/alerts?unacked=1")["alerts"], [])
        # Leave an unacked attack alert for the remaining tests.
        self.engine.emitter.emit(
            source="wifi", type="wifi_deauth", severity="high",
            title="Reset high alert", summary="For later tests", key="test-reset",
        )
        self.assertGreaterEqual(self.get_json("/api/status")["alerts"]["unacked_attack"], 1)

    def test_baseline_learn_endpoint(self):
        result = self.post_json("/api/baseline/learn", {"seconds": 1})
        self.assertTrue(result["learning"])
        status = self.get_json("/api/status")
        self.assertTrue(status["wifi"]["learning"])
        invalid = None
        try:
            self.post_json("/api/baseline/learn", {"seconds": -5})
        except urllib.error.HTTPError as exc:
            invalid = exc.code
        self.assertEqual(invalid, 400)

    def test_ai_reset_endpoint(self):
        result = self.post_json("/api/ai/reset", {})
        self.assertTrue(result["ok"])
        self.assertEqual(result["ai"]["places_known"], 0)
        self.assertEqual(result["ai"]["mode"], "learning")

    def test_not_found(self):
        code = None
        try:
            urllib.request.urlopen(self.base + "/api/does-not-exist", timeout=5)
        except urllib.error.HTTPError as exc:
            code = exc.code
        self.assertEqual(code, 404)
        code = None
        try:
            urllib.request.urlopen(self.base + "/static/../server.py", timeout=5)
        except urllib.error.HTTPError as exc:
            code = exc.code
        self.assertEqual(code, 404)


if __name__ == "__main__":
    unittest.main()
