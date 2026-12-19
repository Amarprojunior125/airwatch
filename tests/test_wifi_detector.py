import unittest

from airwatch.alerting import AlertEmitter
from airwatch.config import Config
from airwatch.models import AccessPoint, WiFiFrame
from airwatch.store import Store
from airwatch.wifi.detector import WiFiDetector


HOME = "aa:bb:cc:dd:ee:01"
NEIGHBOUR = "aa:bb:cc:dd:ee:10"


def make_detector(*, seed=True, baseline_learn=0):
    cfg = Config()
    cfg.wifi.baseline_learn_seconds = baseline_learn
    store = Store(":memory:")
    if seed:
        store.upsert_ap(AccessPoint(
            bssid=HOME, ssid="HomeNet", security="WPA2", channel=6,
            first_seen=1.0, last_seen=1.0, known=True,
        ))
        store.set_meta("baseline_ready", "1")
    detector = WiFiDetector(cfg.wifi, store, AlertEmitter(store))
    return detector, store


def beacon(ts, bssid=HOME, ssid="HomeNet", channel=6, security="WPA2", rssi=-45):
    return WiFiFrame(
        ts=ts, frame_type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff",
        addr2=bssid, addr3=bssid, ssid=ssid, security=security,
        channel=channel, rssi=rssi,
    )


def deauth(ts, src="aa:bb:cc:dd:ee:99", dst="11:22:33:44:55:66", bssid=HOME, reason=7):
    return WiFiFrame(
        ts=ts, frame_type=0, subtype=12, addr1=dst, addr2=src, addr3=bssid,
        reason_code=reason, rssi=-40, channel=6,
    )


class WiFiDetectorTests(unittest.TestCase):
    def test_deauth_burst_and_escalation(self):
        detector, store = make_detector()
        for i in range(4):
            detector.handle_frame(deauth(1000.0 + i, src="aa:bb:cc:dd:ee:99"))
        self.assertEqual(store.list_alerts(), [])
        detector.handle_frame(deauth(1004.0))
        alerts = store.list_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].type, "wifi_deauth")
        self.assertEqual(alerts[0].severity, "high")
        self.assertEqual(alerts[0].details["count"], 5)
        for i in range(10):
            detector.handle_frame(deauth(1004.1 + i * 0.05, src="aa:bb:cc:dd:ee:98"))
        top = store.list_alerts()[0]
        self.assertEqual(top.severity, "critical")
        self.assertEqual(top.type, "wifi_deauth")
        self.assertGreaterEqual(top.details["count"], 15)

    def test_broadcast_deauth_alerts_immediately(self):
        detector, store = make_detector()
        detector.handle_frame(deauth(1000.0, dst="ff:ff:ff:ff:ff:ff", reason=1))
        alerts = store.list_alerts()
        types = {a.type for a in alerts}
        self.assertIn("wifi_deauth_broadcast", types)
        self.assertTrue(all(a.severity in ("high", "critical") for a in alerts))
        broadcast = [a for a in alerts if a.type == "wifi_deauth_broadcast"][0]
        self.assertEqual(broadcast.details["target"], "ff:ff:ff:ff:ff:ff")

    def test_evil_twin_with_security_downgrade(self):
        detector, store = make_detector()
        detector.handle_frame(beacon(1000.0))
        self.assertEqual(store.list_alerts(), [])
        detector.handle_frame(beacon(1001.0, bssid="aa:bb:cc:dd:ee:02", security="Open", rssi=-30))
        alerts = [a for a in store.list_alerts() if a.type == "wifi_evil_twin"]
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(alert.severity, "high")
        self.assertTrue(alert.details["downgrade"])
        self.assertEqual(alert.details.get("category"), "rogue_access_point")
        self.assertIn(HOME, alert.details["known_bssids"])
        # New hardware is not added to the known baseline.
        self.assertFalse(store.get_ap("aa:bb:cc:dd:ee:02").known)
        # Cooldown prevents a duplicate at the same severity.
        detector.handle_frame(beacon(1002.0, bssid="aa:bb:cc:dd:ee:02", security="Open", rssi=-30))
        self.assertEqual(len([a for a in store.list_alerts() if a.type == "wifi_evil_twin"]), 1)

    def test_evil_twin_with_stronger_signal(self):
        detector, store = make_detector()
        detector.handle_frame(beacon(1000.0, rssi=-60))
        detector.handle_frame(beacon(1001.0, bssid="aa:bb:cc:dd:ee:04", security="WPA2", rssi=-25))
        alerts = [a for a in store.list_alerts() if a.type == "wifi_evil_twin"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "high")
        self.assertTrue(alerts[0].details["stronger"])
        self.assertFalse(alerts[0].details["downgrade"])

    def test_duplicate_ssid_same_security_is_medium(self):
        detector, store = make_detector()
        detector.handle_frame(beacon(1000.0))
        detector.handle_frame(beacon(1001.0, bssid="aa:bb:cc:dd:ee:03", security="WPA2"))
        alerts = store.list_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].type, "wifi_clone_ap")
        self.assertEqual(alerts[0].severity, "medium")
        self.assertFalse(alerts[0].details["downgrade"])

    def test_new_access_point_info(self):
        detector, store = make_detector()
        detector.handle_frame(beacon(1000.0, bssid=NEIGHBOUR, ssid="Cafe", channel=11, security="WPA2"))
        alerts = store.list_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].type, "wifi_new_ap")
        self.assertEqual(alerts[0].severity, "info")
        self.assertFalse(store.get_ap(NEIGHBOUR).known)

    def test_learning_marks_access_points_known_and_suppresses_alert(self):
        detector, store = make_detector(seed=False, baseline_learn=60)
        self.assertTrue(detector.snapshot()["learning"])
        detector.handle_frame(beacon(1000.0, bssid=NEIGHBOUR, ssid="Cafe", channel=11))
        self.assertEqual(store.list_alerts(), [])
        self.assertTrue(store.get_ap(NEIGHBOUR).known)
        detector.start_learning(0)
        self.assertTrue(detector.snapshot()["baseline_ready"])
        self.assertFalse(detector.snapshot()["learning"])
        detector.handle_frame(beacon(1001.0, bssid="aa:bb:cc:dd:ee:44", ssid="Cafe", channel=11))
        alerts = store.list_alerts()
        self.assertEqual(alerts[0].type, "wifi_clone_ap")
        self.assertEqual(alerts[0].severity, "medium")

    def test_ssid_flood_from_one_bssid(self):
        detector, store = make_detector()
        bssid = "aa:bb:cc:dd:ee:55"
        for i in range(5):
            detector.handle_frame(beacon(1000.0 + i * 0.2, bssid=bssid, ssid="FreeWiFi%d" % i, channel=11, security="Open"))
        alerts = [a for a in store.list_alerts() if a.type == "wifi_ssid_flood"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "high")
        self.assertEqual(alerts[0].details["unique_ssids"], 5)

    def test_bssid_rename_and_security_downgrade(self):
        detector, store = make_detector()
        detector.handle_frame(beacon(1000.0, ssid="EvilTwin"))
        self.assertIn("wifi_bssid_rename", {a.type for a in store.list_alerts()})
        detector.handle_frame(beacon(1001.0, ssid="EvilTwin", security="Open"))
        self.assertIn("wifi_security_downgrade", {a.type for a in store.list_alerts()})

    def test_auth_flood(self):
        detector, store = make_detector()
        for i in range(12):
            src = "de:ad:be:ef:00:%02x" % (i % 6)
            detector.handle_frame(WiFiFrame(
                ts=1000.0 + i * 0.1, frame_type=0, subtype=11, addr1=HOME,
                addr2=src, addr3=HOME, auth_seq=1, rssi=-40,
            ))
        alerts = [a for a in store.list_alerts() if a.type == "wifi_auth_flood"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "high")
        self.assertEqual(alerts[0].details["count"], 12)

    def test_probe_request_flood(self):
        detector, store = make_detector()
        for i in range(40):
            src = "de:ad:be:ef:01:%02x" % (i % 15)
            detector.handle_frame(WiFiFrame(
                ts=1000.0 + i * 0.05, frame_type=0, subtype=4,
                addr1="ff:ff:ff:ff:ff:ff", addr2=src, addr3="ff:ff:ff:ff:ff:ff",
                ssid="", rssi=-60,
            ))
        alerts = [a for a in store.list_alerts() if a.type == "wifi_probe_flood"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "medium")

    def test_probe_response_karma(self):
        detector, store = make_detector()
        bssid = "aa:bb:cc:dd:ee:77"
        for i in range(5):
            detector.handle_frame(WiFiFrame(
                ts=1000.0 + i * 0.2, frame_type=0, subtype=5, addr1="11:22:33:44:55:66",
                addr2=bssid, addr3=bssid, ssid="Probe%d" % i, security="Open", channel=6,
            ))
        alerts = [a for a in store.list_alerts() if a.type == "wifi_karma"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "high")

    def test_disassoc_broadcast(self):
        detector, store = make_detector()
        detector.handle_frame(WiFiFrame(
            ts=1000.0, frame_type=0, subtype=10, addr1="ff:ff:ff:ff:ff:ff",
            addr2="aa:bb:cc:dd:ee:99", addr3=HOME, reason_code=1, rssi=-35, channel=6,
        ))
        alerts = [a for a in store.list_alerts() if a.type == "wifi_disassoc_broadcast"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "high")

    def test_deauth_spoof_many_targets(self):
        detector, store = make_detector()
        for i in range(3):
            dst = "11:22:33:44:55:%02x" % i
            detector.handle_frame(deauth(1000.0 + i * 0.1, src="aa:bb:cc:dd:ee:99", dst=dst))
        alerts = [a for a in store.list_alerts() if a.type == "wifi_deauth_spoof"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "high")
        self.assertEqual(alerts[0].details["unique_targets"], 3)

    def test_probe_response_spoof_and_flood(self):
        detector, store = make_detector()
        detector.handle_frame(WiFiFrame(
            ts=1000.0, frame_type=0, subtype=5, addr1="ff:ff:ff:ff:ff:ff",
            addr2="aa:bb:cc:dd:ee:77", addr3="aa:bb:cc:dd:ee:77",
            ssid="Net", security="WPA2", channel=6, rssi=-40,
        ))
        spoof = [a for a in store.list_alerts() if a.type == "wifi_probe_response_spoof"]
        self.assertEqual(len(spoof), 1)
        self.assertEqual(spoof[0].severity, "medium")
        for i in range(100):
            detector.handle_frame(WiFiFrame(
                ts=1001.0 + i * 0.01, frame_type=0, subtype=5,
                addr1="11:22:33:44:55:66", addr2="aa:bb:cc:dd:ee:77",
                addr3="aa:bb:cc:dd:ee:77", ssid="Net", security="WPA2", channel=6,
            ))
        flood = [a for a in store.list_alerts() if a.type == "wifi_probe_response_flood"]
        self.assertEqual(len(flood), 1)
        self.assertEqual(flood[0].severity, "medium")

    def test_action_frame_flood(self):
        detector, store = make_detector()
        for i in range(20):
            detector.handle_frame(WiFiFrame(
                ts=1000.0 + i * 0.05, frame_type=0, subtype=13,
                addr1="11:22:33:44:55:66", addr2="aa:bb:cc:dd:ee:88",
                addr3=HOME, category=0, channel=6,
            ))
        alerts = [a for a in store.list_alerts() if a.type == "wifi_action_flood"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "medium")
        self.assertEqual(alerts[0].details["categories"], {"0": 20})

    def test_fragmented_management_frames(self):
        detector, store = make_detector()
        for i in range(10):
            detector.handle_frame(WiFiFrame(
                ts=1000.0 + i * 0.05, frame_type=0, subtype=4, flags=0x04,
                addr1="ff:ff:ff:ff:ff:ff", addr2="aa:bb:cc:dd:ee:22",
                addr3="ff:ff:ff:ff:ff:ff", fragment=1, channel=6,
            ))
        alerts = [a for a in store.list_alerts() if a.type == "wifi_fragmented_mgmt"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "medium")

    def test_rts_flood(self):
        detector, store = make_detector()
        for i in range(100):
            detector.handle_frame(WiFiFrame(
                ts=1000.0 + i * 0.001, frame_type=1, subtype=11,
                addr1="11:22:33:44:55:66", addr2="aa:bb:cc:dd:ee:33",
            ))
        alerts = [a for a in store.list_alerts() if a.type == "wifi_rts_flood"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "medium")

    def test_management_frame_flood(self):
        detector, store = make_detector()
        for i in range(500):
            detector.handle_frame(WiFiFrame(
                ts=1000.0 + i * 0.001, frame_type=0, subtype=4,
                addr1="ff:ff:ff:ff:ff:ff", addr2="de:ad:be:ef:02:%02x" % (i % 20),
                addr3="ff:ff:ff:ff:ff:ff", channel=6,
            ))
        alerts = [a for a in store.list_alerts() if a.type == "wifi_mgmt_flood"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "medium")

    def test_auth_anomaly(self):
        detector, store = make_detector()
        for i in range(12):
            detector.handle_frame(WiFiFrame(
                ts=1000.0 + i * 0.1, frame_type=0, subtype=11, addr1=HOME,
                addr2="de:ad:be:ef:03:%02x" % (i % 4), addr3=HOME,
                auth_seq=7, extra={"auth_alg": 0}, channel=6,
            ))
        alerts = [a for a in store.list_alerts() if a.type == "wifi_auth_anomaly"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "medium")

    def test_same_bssid_on_two_channels(self):
        detector, store = make_detector()
        detector.handle_frame(beacon(1000.0, channel=6))
        detector.handle_frame(beacon(1001.0, channel=11))
        alerts = [a for a in store.list_alerts() if a.type == "wifi_bssid_conflict"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].details["old_channel"], 6)
        self.assertEqual(alerts[0].details["new_channel"], 11)

    def test_wpa3_downgrade(self):
        detector, store = make_detector()
        detector.mark_known(HOME, "HomeNet", "WPA3", 6, ts=999.0)
        detector.handle_frame(beacon(1000.0, security="WPA2"))
        alerts = [a for a in store.list_alerts() if a.type == "wifi_wpa3_downgrade"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "medium")

    def test_wep_network_flagged(self):
        detector, store = make_detector()
        detector.handle_frame(beacon(1000.0, bssid="aa:bb:cc:dd:ee:66", ssid="OldNet", security="WEP"))
        alerts = [a for a in store.list_alerts() if a.type == "wifi_wep_ap"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "low")

    def test_control_flood(self):
        detector, store = make_detector()
        for i in range(401):
            detector.handle_frame(WiFiFrame(
                ts=1000.0 + i * 0.001, frame_type=1, subtype=13,
                addr1="11:22:33:44:55:66", addr2=HOME,
            ))
        alerts = [a for a in store.list_alerts() if a.type == "wifi_control_flood"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "medium")


if __name__ == "__main__":
    unittest.main()
