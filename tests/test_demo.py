import tempfile
import time
import unittest

from airwatch.config import Config
from airwatch.engine import AirWatchEngine


class DemoIntegrationTests(unittest.TestCase):
    def test_demo_script_emits_all_main_alert_types(self):
        expected = {
            "wifi_deauth", "wifi_evil_twin", "ble_apple_spam",
            "ble_payload_replay", "wifi_ssid_flood", "ble_flood",
        }
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Config()
            cfg.general.demo = True
            cfg.general.data_dir = tmp
            cfg.web.enabled = False
            cfg.lcd.enabled = False
            cfg.wifi.baseline_learn_seconds = 0
            engine = AirWatchEngine(cfg)
            engine.start(sources=True, web=False, lcd=False)
            try:
                seen_types = set()
                deadline = time.time() + 22.0
                while time.time() < deadline:
                    alerts = engine.get_alerts(limit=200)
                    seen_types = {a.type for a in alerts}
                    if expected.issubset(seen_types):
                        break
                    time.sleep(0.15)
                self.assertTrue(expected.issubset(seen_types),
                                "missing: %s; saw: %s" % (sorted(expected - seen_types), sorted(seen_types)))
                summary = engine.store.alert_summary()
                self.assertGreaterEqual(summary["unacked_attack"], 3)
                status = engine.get_status()
                self.assertTrue(status["demo"])
                self.assertTrue(status["ai"]["enabled"])
                self.assertIn("policy", status["ai"])
                self.assertGreater(status["wifi"]["unique_aps"], 0)
                self.assertGreater(status["ble"]["device_count"], 0)
            finally:
                engine.shutdown()


if __name__ == "__main__":
    unittest.main()
