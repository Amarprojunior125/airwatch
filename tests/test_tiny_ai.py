import time
import unittest

from airwatch.ai import TinyAIController
from airwatch.config import AIConfig, Config, ConfigError, validate_config
from airwatch.models import Alert, BleAdvertisement, WiFiFrame
from airwatch.store import Store
from airwatch.wifi.source import WiFiSource


class FakeClock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds
        return self.t


def beacon(ts, bssid, rssi=-45):
    return WiFiFrame(
        ts=ts, frame_type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff",
        addr2=bssid, addr3=bssid, ssid="Net", security="WPA2",
        channel=6, rssi=rssi,
    )


def advert(ts, address, rssi=-55):
    return BleAdvertisement(
        ts=ts, address=address, name="Device", rssi=rssi,
        manufacturer_data={0x004C: b"\x10\x01\x02"},
    )


class TinyAITests(unittest.TestCase):
    def make_ai(self, store=None, **kwargs):
        cfg = AIConfig(sample_seconds=4.0, evaluate_seconds=1.0, **kwargs)
        clock = FakeClock(100.0)
        ai = TinyAIController(cfg, store=store or Store(":memory:"), clock=clock)
        return ai, clock

    def feed_home(self, ai, clock, t):
        ai.observe_wifi(beacon(t, "aa:bb:cc:dd:ee:01", -42))
        ai.observe_wifi(beacon(t, "aa:bb:cc:dd:ee:02", -68))
        ai.observe_ble(advert(t, "11:22:33:44:55:66", -55))

    def learn_home(self):
        ai, clock = self.make_ai()
        self.feed_home(ai, clock, 100.0)
        self.feed_home(ai, clock, 102.0)
        self.feed_home(ai, clock, 103.9)
        clock.t = 104.0
        snap = ai.tick()
        return ai, clock, snap

    def test_learns_first_place_and_stays_still(self):
        ai, clock, snap = self.learn_home()
        self.assertEqual(snap["mode"], "stationary")
        self.assertEqual(snap["place"], "Place 1")
        self.assertEqual(snap["places_known"], 1)
        self.assertEqual(snap["policy"]["hop_interval_ms"], 300)
        self.assertIn("no GPS", snap["positioning"])
        clock.advance(0.5)
        self.feed_home(ai, clock, clock.t)
        clock.t = 105.0
        snap = ai.tick()
        self.assertEqual(snap["mode"], "stationary")
        self.assertEqual(snap["places_known"], 1)

    def test_moving_to_new_place_switches_to_faster_hop(self):
        ai, clock, snap = self.learn_home()
        clock.t = 104.2
        ai.observe_wifi(beacon(clock.t, "aa:bb:cc:dd:ee:10", -50))
        ai.observe_wifi(beacon(clock.t, "aa:bb:cc:dd:ee:11", -60))
        clock.t = 108.0
        snap = ai.tick()
        self.assertEqual(snap["mode"], "moving")
        self.assertEqual(snap["place"], "Place 2")
        self.assertEqual(snap["places_known"], 2)
        self.assertEqual(snap["policy"]["hop_interval_ms"], 180)
        # Staying at the new place settles back to stationary.
        ai.observe_wifi(beacon(clock.t, "aa:bb:cc:dd:ee:10", -50))
        ai.observe_wifi(beacon(clock.t, "aa:bb:cc:dd:ee:11", -60))
        clock.t = 109.0
        snap = ai.tick()
        self.assertEqual(snap["mode"], "stationary")
        self.assertEqual(snap["place"], "Place 2")
        self.assertEqual(snap["policy"]["hop_interval_ms"], 300)

    def test_places_persist_in_store(self):
        store = Store(":memory:")
        ai, clock, snap = self.learn_home_with_store(store)
        self.assertEqual(snap["places_known"], 1)
        ai.flush()
        clock2 = FakeClock(200.0)
        ai2 = TinyAIController(
            AIConfig(sample_seconds=4.0, evaluate_seconds=1.0),
            store=store,
            clock=clock2,
        )
        self.assertEqual(ai2.snapshot()["places_known"], 1)
        self.feed_home(ai2, clock2, 200.0)
        clock2.t = 204.0
        snap2 = ai2.tick()
        self.assertEqual(snap2["place"], "Place 1")
        self.assertEqual(snap2["mode"], "stationary")

    def learn_home_with_store(self, store):
        clock = FakeClock(100.0)
        ai = TinyAIController(
            AIConfig(sample_seconds=4.0, evaluate_seconds=1.0),
            store=store,
            clock=clock,
        )
        self.feed_home(ai, clock, 100.0)
        self.feed_home(ai, clock, 102.0)
        self.feed_home(ai, clock, 103.9)
        clock.t = 104.0
        snap = ai.tick()
        return ai, clock, snap

    def test_alert_annotation_and_channel_focus(self):
        ai, clock, _ = self.learn_home()
        clock.t = 104.5
        alert = Alert(
            ts=clock.t, source="wifi", type="wifi_deauth", severity="high",
            title="Deauth burst", summary="Test", details={"channel": 6},
        )
        info = ai.annotate_alert(alert)
        self.assertEqual(info["place"], "Place 1")
        self.assertEqual(info["novelty"], "new")
        self.assertGreaterEqual(info["priority"], 0.7)
        self.assertIn("ai", alert.details)
        action = ai.on_alert(alert)
        self.assertEqual(action["focus_channel"], 6)
        self.assertAlmostEqual(action["focus_until"], 108.5, places=2)
        snap = ai.snapshot()
        self.assertEqual(snap["policy"]["focus_channel"], 6)
        self.assertEqual(snap["policy"]["hop_interval_ms"], 300)
        # Same alert in cooldown does not keep extending focus.
        alert2 = Alert(
            ts=clock.t, source="wifi", type="wifi_deauth", severity="high",
            title="Deauth burst 2", summary="Test", details={"channel": 6},
        )
        ai.annotate_alert(alert2)
        self.assertEqual(alert2.details["ai"]["novelty"], "rare")
        self.assertEqual(ai.on_alert(alert2), {})
        # Focus expires after focus_seconds.
        clock.t = 109.0
        snap = ai.tick()
        self.assertIsNone(snap["policy"]["focus_channel"])

    def test_reset_places_clears_learning(self):
        ai, clock, _ = self.learn_home()
        ai.reset_places()
        snap = ai.snapshot()
        self.assertEqual(snap["places_known"], 0)
        self.assertEqual(snap["mode"], "learning")
        self.assertEqual(snap["place"], "Unknown")
        self.assertIn("cleared", snap["last_action"].lower())

    def test_wifi_source_runtime_policy(self):
        src = WiFiSource("wlan1", Config().wifi, on_frame=lambda frame: None)
        until = time.time() + 5.0
        src.apply_runtime_policy(hop_interval_ms=180, focus_channel=6, focus_until=until)
        self.assertEqual(src._hop_interval_override_ms, 180)
        self.assertEqual(src._focus_channel, 6)
        first_until = src._focus_until_mono
        time.sleep(0.01)
        src.apply_runtime_policy(hop_interval_ms=180, focus_channel=6, focus_until=until)
        self.assertAlmostEqual(src._focus_until_mono, first_until, places=6)
        src.apply_runtime_policy(focus_channel=None)
        self.assertIsNone(src._focus_channel)
        self.assertEqual(src.snapshot()["focusing"], False)

    def test_ai_config_validation(self):
        cfg = Config()
        cfg.ai.place_similarity = 0.0
        with self.assertRaises(ConfigError):
            validate_config(cfg)
        cfg = Config()
        cfg.ai.moving_hop_interval_ms = 10
        with self.assertRaises(ConfigError):
            validate_config(cfg)


if __name__ == "__main__":
    unittest.main()
