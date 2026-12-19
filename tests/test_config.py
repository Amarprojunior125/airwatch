import tempfile
import unittest
from pathlib import Path

from airwatch.config import Config, ConfigError, load_config, validate_config

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "config.example.toml"


class ConfigTests(unittest.TestCase):
    def test_example_config_loads(self):
        cfg = load_config(EXAMPLE)
        self.assertEqual(cfg.general.interface, "wlan1")
        self.assertEqual(cfg.general.data_dir, "/var/lib/airwatch")
        self.assertEqual(cfg.web.port, 8077)
        self.assertTrue(cfg.web.enabled)
        self.assertTrue(cfg.lcd.enabled)
        self.assertEqual(cfg.wifi.bands, ["2.4", "5"])
        self.assertEqual(cfg.wifi.deauth_alert_count, 5)
        self.assertEqual(cfg.wifi.deauth_high_count, 15)
        self.assertEqual(cfg.ble.scanning_mode, "passive")
        self.assertEqual(cfg.ble.family_alert_count, 8)
        self.assertTrue(cfg.ai.enabled)
        self.assertEqual(cfg.ai.moving_hop_interval_ms, 180)
        self.assertEqual(cfg.ai.stationary_hop_interval_ms, 300)

    def test_unknown_option_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.toml"
            path.write_text("[wifi]\nnot_a_real_option = 1\n", encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(path)

    def test_wrong_type_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.toml"
            path.write_text("[web]\nport = \"8080\"\n", encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(path)

    def test_invalid_band_raises(self):
        cfg = Config()
        cfg.wifi.bands = ["6"]
        with self.assertRaises(ConfigError):
            validate_config(cfg)

    def test_invalid_channel_lock_raises(self):
        cfg = Config()
        cfg.wifi.bands = ["2.4"]
        cfg.wifi.lock_channel = 36
        with self.assertRaises(ConfigError):
            validate_config(cfg)

    def test_valid_custom_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "custom.toml"
            path.write_text(
                "[general]\ninterface = \"wlan0\"\ndata_dir = \"/tmp/aw\"\n"
                "[wifi]\nbands = [\"2.4\", \"5\"]\nlock_channel = 36\n"
                "[ble]\nscanning_mode = \"active\"\n",
                encoding="utf-8",
            )
            cfg = load_config(path)
            self.assertEqual(cfg.general.interface, "wlan0")
            self.assertEqual(cfg.wifi.bands, ["2.4", "5"])
            self.assertEqual(cfg.wifi.lock_channel, 36)
            self.assertEqual(cfg.ble.scanning_mode, "active")

    def test_missing_config_raises(self):
        with self.assertRaises(ConfigError):
            load_config(ROOT / "nope.toml")


if __name__ == "__main__":
    unittest.main()
