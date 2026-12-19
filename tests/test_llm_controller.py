import json
import unittest

from airwatch.config import AIConfig, Config, ConfigError, validate_config
from airwatch.llm_controller import LLMController, LLM_POLICY_META_KEY
from airwatch.models import Alert, BleAdvertisement, WiFiFrame
from airwatch.store import Store


class FakeClock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds
        return self.t


class FakeModel:
    """Scripted language-model stand-in. Returns the next scripted reply."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.prompts = []

    def generate(self, prompt, max_tokens=None):
        self.prompts.append(prompt)
        if not self.replies:
            return ""
        return self.replies.pop(0)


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


class LLMControllerTests(unittest.TestCase):
    def make_ai(self, model=None, store=None, **kwargs):
        cfg = AIConfig(
            backend="llm",
            model_path="",
            sample_seconds=4.0,
            evaluate_seconds=1.0,
            decision_seconds=1.0,
            **kwargs,
        )
        clock = FakeClock(100.0)
        ai = LLMController(
            cfg, store=store or Store(":memory:"), clock=clock,
            model=model, load_model=False,
        )
        return ai, clock

    def feed_home(self, ai, t):
        ai.observe_wifi(beacon(t, "aa:bb:cc:dd:ee:01", -42))
        ai.observe_wifi(beacon(t, "aa:bb:cc:dd:ee:02", -68))
        ai.observe_ble(advert(t, "11:22:33:44:55:66", -55))

    def learn_home(self, ai, clock):
        self.feed_home(ai, 100.0)
        self.feed_home(ai, 102.0)
        self.feed_home(ai, 103.9)
        clock.t = 104.0
        return ai.tick()

    def test_model_chooses_control_action(self):
        model = FakeModel(["SWEEP"])
        ai, clock = self.make_ai(model=model)
        snap = self.learn_home(ai, clock)
        self.assertEqual(snap["backend"], "llm")
        self.assertTrue(snap["llm"]["available"])
        self.assertEqual(snap["llm"]["choice_source"], "llm")
        self.assertEqual(snap["llm"]["action"], "SWEEP")
        self.assertEqual(snap["policy"]["action"], "SWEEP")
        self.assertEqual(snap["policy"]["hop_interval_ms"], 180)
        self.assertEqual(snap["llm"]["decisions"], 1)
        self.assertIn("State: motion=", model.prompts[0])
        self.assertIn("SWEEP", model.prompts[0])

    def test_model_choice_can_hold_alert_channel(self):
        model = FakeModel(["HUNT", "HUNT"])
        ai, clock = self.make_ai(model=model)
        self.learn_home(ai, clock)
        clock.t = 104.5
        alert = Alert(
            ts=clock.t, source="wifi", type="wifi_deauth", severity="high",
            title="Deauth burst", summary="Test", details={"channel": 6},
        )
        ai.annotate_alert(alert)
        self.assertEqual(ai.on_alert(alert), {})
        clock.t = 105.0
        snap = ai.tick()
        self.assertEqual(snap["policy"]["action"], "HUNT")
        self.assertEqual(snap["policy"]["hop_interval_ms"], 120)
        self.assertEqual(snap["policy"]["focus_channel"], 6)
        self.assertAlmostEqual(snap["policy"]["focus_until"], 109.0, places=2)

    def test_invalid_model_reply_falls_back_to_rules(self):
        ai, clock = self.make_ai(model=FakeModel(["I am sorry"]))
        snap = self.learn_home(ai, clock)
        self.assertEqual(snap["llm"]["choice_source"], "rule")
        self.assertIn(snap["llm"]["action"], ("STEADY", "SWEEP", "FOCUS", "HUNT"))
        self.assertEqual(snap["policy"]["hop_interval_ms"], 300)

    def test_learning_updates_values_and_persists(self):
        store = Store(":memory:")
        model = FakeModel(["STEADY", "SWEEP"])
        ai, clock = self.make_ai(model=model, store=store, q_min_visits=5)
        self.learn_home(ai, clock)
        alert = Alert(
            ts=104.2, source="wifi", type="wifi_deauth", severity="high",
            title="Deauth burst", summary="Test", details={"channel": 6},
        )
        ai.on_alert(alert)
        clock.t = 105.0
        snap = ai.tick()
        self.assertEqual(snap["llm"]["updates"], 1)
        self.assertEqual(snap["llm"]["last_reward"], 5.0)
        self.assertEqual(snap["llm"]["action"], "SWEEP")
        self.assertEqual(snap["llm"]["choice_source"], "llm")
        ai.flush()
        stored = json.loads(store.get_meta(LLM_POLICY_META_KEY))
        cell = stored["q"]["stationary|a0|cn"]["STEADY"]
        self.assertEqual(cell["n"], 1)
        self.assertGreater(cell["v"], 1.0)
        clock2 = FakeClock(200.0)
        ai2 = LLMController(
            AIConfig(
                backend="llm", model_path="", sample_seconds=4.0,
                evaluate_seconds=1.0, decision_seconds=1.0, q_min_visits=5,
            ),
            store=store, clock=clock2, model=FakeModel([]), load_model=False,
        )
        snap2 = ai2.snapshot()
        self.assertEqual(snap2["llm"]["updates"], 1)
        self.assertEqual(snap2["llm"]["decisions"], 2)

    def test_learned_values_override_weak_model_choice(self):
        store = Store(":memory:")
        state = "stationary|a0|cn"
        store.set_meta(
            LLM_POLICY_META_KEY,
            json.dumps({
                "q": {state: {
                    "STEADY": {"n": 4, "v": 0.1},
                    "SWEEP": {"n": 4, "v": 0.2},
                    "FOCUS": {"n": 4, "v": 3.0},
                    "HUNT": {"n": 4, "v": 0.3},
                }},
                "decisions": 5,
                "updates": 16,
            }),
        )
        model = FakeModel(["STEADY"])
        ai, clock = self.make_ai(
            model=model, store=store, q_min_visits=2, q_override_margin=0.5,
        )
        snap = self.learn_home(ai, clock)
        self.assertEqual(snap["llm"]["action"], "FOCUS")
        self.assertEqual(snap["llm"]["choice_source"], "q")
        self.assertEqual(snap["policy"]["hop_interval_ms"], 300)
        self.assertEqual(snap["llm"]["decisions"], 6)
        self.assertIn("Q-learning chose FOCUS", snap["last_action"])

    def test_missing_model_falls_back_to_rules(self):
        cfg = AIConfig(
            backend="llm",
            model_path="./does-not-exist.gguf",
            sample_seconds=4.0,
            evaluate_seconds=1.0,
            decision_seconds=1.0,
        )
        slot = {"t": 100.0}
        ai = LLMController(
            cfg, store=Store(":memory:"), clock=lambda: slot["t"],
        )
        self.assertFalse(ai.snapshot()["llm"]["available"])
        self.assertIn("not found", ai.snapshot()["llm"]["error"])
        self.feed_home(ai, 100.0)
        self.feed_home(ai, 102.0)
        slot["t"] = 104.0
        snap = ai.tick()
        self.assertEqual(snap["backend"], "rules")
        self.assertEqual(snap["llm"]["choice_source"], "rule")
        self.assertEqual(snap["policy"]["action"], "STEADY")
        alert = Alert(
            ts=104.0, source="wifi", type="wifi_deauth", severity="high",
            title="Deauth", summary="Test", details={"channel": 6},
        )
        ai.on_alert(alert)
        slot["t"] = 105.0
        snap = ai.tick()
        self.assertEqual(snap["policy"]["action"], "FOCUS")
        self.assertEqual(snap["policy"]["focus_channel"], 6)

    def test_reset_clears_places_and_policy(self):
        store = Store(":memory:")
        ai, clock = self.make_ai(
            model=FakeModel(["STEADY"]), store=store,
        )
        self.learn_home(ai, clock)
        alert = Alert(
            ts=104.2, source="wifi", type="wifi_deauth", severity="medium",
            title="Deauth", summary="Test", details={"channel": 6},
        )
        ai.on_alert(alert)
        clock.t = 105.0
        ai.tick()
        self.assertGreater(ai.snapshot()["llm"]["updates"], 0)
        ai.reset_places()
        snap = ai.snapshot()
        self.assertEqual(snap["places_known"], 0)
        self.assertEqual(snap["llm"]["updates"], 0)
        self.assertEqual(snap["llm"]["decisions"], 0)
        self.assertEqual(json.loads(store.get_meta(LLM_POLICY_META_KEY))["q"], {})

    def test_llm_config_validation(self):
        cfg = Config()
        cfg.ai.backend = "gpt"
        with self.assertRaises(ConfigError):
            validate_config(cfg)
        cfg = Config()
        cfg.ai.decision_seconds = 0
        with self.assertRaises(ConfigError):
            validate_config(cfg)
        cfg = Config()
        cfg.ai.q_alpha = 1.5
        with self.assertRaises(ConfigError):
            validate_config(cfg)


if __name__ == "__main__":
    unittest.main()
