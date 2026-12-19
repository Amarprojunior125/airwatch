import unittest

from airwatch.alerting import AlertEmitter
from airwatch.ble.detector import BLEDetector
from airwatch.ble.signatures import classify_advertisement, payload_hash
from airwatch.config import Config
from airwatch.models import BleAdvertisement
from airwatch.store import Store


def ad(ts, address="de:ad:be:ef:00:01", manufacturer_data=None, service_uuids=None,
       service_data=None, name=None, rssi=-45):
    return BleAdvertisement(
        ts=ts, address=address, name=name, rssi=rssi,
        manufacturer_data=manufacturer_data or {},
        service_uuids=service_uuids or [],
        service_data=service_data or {},
    )


def make_detector():
    cfg = Config()
    store = Store(":memory:")
    emitter = AlertEmitter(store)
    return BLEDetector(cfg.ble, store, emitter), store


class BLESignatureTests(unittest.TestCase):
    def test_apple_proximity_pairing(self):
        matches = classify_advertisement(ad(1.0, manufacturer_data={0x004C: b"\x07\x19\x01"}))
        self.assertEqual(matches[0].family, "apple_proximity_pairing")
        self.assertTrue(matches[0].spam_candidate)

    def test_apple_ibeacon_not_spam_candidate(self):
        matches = classify_advertisement(ad(1.0, manufacturer_data={0x004C: b"\x02\x15"}))
        self.assertEqual(matches[0].family, "apple_ibeacon")
        self.assertFalse(matches[0].spam_candidate)

    def test_samsung_microsoft_google(self):
        self.assertEqual(classify_advertisement(ad(1.0, manufacturer_data={0x0075: b"\x01"}))[0].family, "samsung")
        self.assertEqual(classify_advertisement(ad(1.0, manufacturer_data={0x0006: b"\x01"}))[0].family, "microsoft_swift_pair")
        self.assertEqual(classify_advertisement(ad(1.0, manufacturer_data={0x00E0: b"\x01"}))[0].family, "google_fast_pair")
        matches = classify_advertisement(ad(1.0, service_uuids=["0000fe2c-0000-1000-8000-00805f9b34fb"]))
        self.assertEqual(matches[0].family, "google_fast_pair")

    def test_unknown_vendor_has_no_match(self):
        self.assertEqual(classify_advertisement(ad(1.0, manufacturer_data={0x1234: b"\x01"})), [])

    def test_payload_hash_ignores_address_and_rssi(self):
        a = ad(1.0, "de:ad:be:ef:00:01", {0x004C: b"\x07\x19\x01"}, name="AirPods")
        b = ad(2.0, "de:ad:be:ef:00:02", {0x004C: b"\x07\x19\x01"}, name="AirPods")
        b.rssi = -80
        self.assertEqual(payload_hash(a), payload_hash(b))
        self.assertNotEqual(payload_hash(a), payload_hash(ad(3.0, manufacturer_data={0x004C: b"\x07\x19\x02"}, name="AirPods")))


class BLEDetectorTests(unittest.TestCase):
    def test_few_normal_apple_ads_do_not_alert(self):
        detector, store = make_detector()
        for i in range(2):
            detector.handle_advertisement(ad(1000.0 + i, "de:ad:be:ef:00:01", {0x004C: b"\x07\x19\x01"}))
        self.assertEqual(store.list_alerts(), [])

    def test_apple_popup_spam_from_rotating_addresses(self):
        detector, store = make_detector()
        for i in range(8):
            payload = b"\x07\x19" + bytes([i]) + b"\x01" * 12
            addr = "de:ad:be:ef:00:%02x" % ((i % 4) + 1)
            detector.handle_advertisement(ad(1000.0 + i * 0.2, addr, {0x004C: payload}, name="AirPods Pro"))
        alerts = store.list_alerts()
        family = [a for a in alerts if a.type == "ble_apple_spam" and a.details.get("family") == "apple_proximity_pairing"]
        self.assertEqual(len(family), 1)
        alert = family[0]
        self.assertEqual(alert.details.get("category"), "spam")
        self.assertEqual(alert.severity, "medium")
        self.assertEqual(alert.details["count"], 8)
        self.assertEqual(alert.details["unique_addresses"], 4)
        self.assertIn("Apple proximity pairing", alert.title)

    def test_apple_spam_escalates_to_high(self):
        detector, store = make_detector()
        for i in range(25):
            payload = b"\x07\x19" + bytes([i % 200]) + b"\x01" * 12
            addr = "de:ad:be:ef:00:%02x" % (i % 8)
            detector.handle_advertisement(ad(1000.0 + i * 0.05, addr, {0x004C: payload}))
        family = [a for a in store.list_alerts() if a.type == "ble_apple_spam" and a.details.get("family") == "apple_proximity_pairing"]
        self.assertTrue(any(a.severity == "high" for a in family))
        self.assertGreaterEqual(max(a.details["count"] for a in family), 25)

    def test_payload_replay_from_many_addresses(self):
        detector, store = make_detector()
        payload = b"\x07\x19" + b"\x20" * 22
        for i in range(4):
            detector.handle_advertisement(ad(1000.0 + i, "de:ad:be:ef:01:%02x" % i, {0x004C: payload}))
        alerts = [a for a in store.list_alerts() if a.type == "ble_payload_replay"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "high")
        self.assertEqual(alerts[0].details["unique_addresses"], 4)

    def test_single_address_high_rate_popup(self):
        detector, store = make_detector()
        for i in range(20):
            payload = b"\x07\x19" + bytes([i % 200]) + b"\x01" * 12
            detector.handle_advertisement(ad(1000.0 + i * 0.1, "de:ad:be:ef:00:01", {0x004C: payload}))
        alerts = [a for a in store.list_alerts() if a.type == "ble_apple_spam" and a.details.get("family") == "apple_proximity_pairing"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].title, "High-rate BLE popup advertiser")
        self.assertEqual(alerts[0].details["count"], 20)
        self.assertEqual(alerts[0].severity, "medium")

    def test_two_swift_pair_devices_do_not_alert(self):
        detector, store = make_detector()
        for i in range(45):
            for j, addr in enumerate(("0f:2f:0d:35:89:47", "1f:e8:1a:a0:26:ed")):
                payload = bytes([i % 200, j, 1, 2, 3])
                detector.handle_advertisement(ad(1000.0 + i * 0.1 + j * 0.01, addr, {0x0006: payload}))
        self.assertEqual(store.list_alerts(), [])

    def test_many_address_swift_pair_spam_alerts(self):
        detector, store = make_detector()
        for i in range(8):
            addr = "0f:2f:0d:35:89:%02x" % i
            detector.handle_advertisement(ad(1000.0 + i * 0.1, addr, {0x0006: bytes([i, 1, 2])}))
        family = [a for a in store.list_alerts() if a.type == "ble_microsoft_spam" and a.details.get("family") == "microsoft_swift_pair"]
        self.assertEqual(len(family), 1)
        self.assertEqual(family[0].severity, "medium")

    def test_three_swift_pair_addresses_do_not_alert(self):
        detector, store = make_detector()
        addresses = ("38:a6:a4:51:56:83", "06:ec:04:0a:07:9a", "17:2b:70:85:d5:b5")
        for i in range(60):
            addr = addresses[i % 3]
            payload = bytes([i % 250, (i * 3) % 250, 1, 2, 3, 4])
            detector.handle_advertisement(ad(1000.0 + i * 0.1, addr, {0x0006: payload}))
        self.assertEqual(store.list_alerts(), [])

    def test_generic_ble_flood(self):
        detector, store = make_detector()
        for i in range(80):
            addr = "c0:ff:ee:00:%02x:%02x" % (i // 16, i % 16)
            payload = bytes([i % 256, (i * 7) % 256, 1, 2])
            detector.handle_advertisement(ad(1000.0 + i * 0.01, addr, {0x1234: payload}))
        alerts = [a for a in store.list_alerts() if a.type == "ble_flood"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "high")
        self.assertGreaterEqual(alerts[0].details["count"], 30)
        self.assertGreaterEqual(alerts[0].details["unique_addresses"], 30)

    def test_generic_high_rate_advertiser(self):
        detector, store = make_detector()
        for i in range(30):
            detector.handle_advertisement(ad(1000.0 + i * 0.05, "c0:ff:ee:00:00:01", {0x1234: bytes([i])}))
        alerts = [a for a in store.list_alerts() if a.type == "ble_high_rate"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "medium")
        self.assertEqual(alerts[0].details["count"], 30)

    def test_vendor_specific_spam_types(self):
        for company, expected in ((0x0075, "ble_samsung_spam"), (0x00E0, "ble_google_spam")):
            detector, store = make_detector()
            for i in range(8):
                addr = "de:ad:be:ef:02:%02x" % (i % 3)
                detector.handle_advertisement(ad(1000.0 + i * 0.2, addr, {company: bytes([i, 1, 2])}))
            types = {a.type for a in store.list_alerts()}
            self.assertIn(expected, types)

    def test_name_impersonation(self):
        detector, store = make_detector()
        for i in range(8):
            addr = "de:ad:be:ef:03:%02x" % (i % 4)
            detector.handle_advertisement(ad(1000.0 + i * 0.2, addr, {0x1234: bytes([i])}, name="AirPods Pro"))
        alerts = [a for a in store.list_alerts() if a.type == "ble_name_spoof"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "medium")
        self.assertEqual(alerts[0].details["unique_addresses"], 4)

    def test_address_churn(self):
        detector, store = make_detector()
        for i in range(40):
            addr = "c0:ff:ee:01:%02x:%02x" % (i // 16, i % 16)
            detector.handle_advertisement(ad(1000.0 + i * 0.01, addr, {0x1234: bytes([i])}))
        alerts = [a for a in store.list_alerts() if a.type == "ble_address_churn"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].details["unique_addresses"], 40)

    def test_persistent_ble_tracker(self):
        detector, store = make_detector()
        for i in range(20):
            detector.handle_advertisement(ad(1000.0 + i * 50.0, "de:ad:be:ef:04:01", {0x1234: bytes([i % 200])}))
        alerts = [a for a in store.list_alerts() if a.type == "ble_tracker"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "medium")
        self.assertGreaterEqual(alerts[0].details["seen_seconds"], 900)

    def test_findmy_tracker(self):
        detector, store = make_detector()
        payload = {0x004C: b"\x12\x19\x10\x00" + b"\x00" * 20}
        for i, ts in enumerate((1000.0, 1060.0, 1130.0)):
            detector.handle_advertisement(ad(ts, "de:ad:be:ef:05:01", payload))
        alerts = [a for a in store.list_alerts() if a.type == "ble_findmy_tracker"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "medium")
        self.assertGreaterEqual(alerts[0].details["count"], 3)

    def test_ibeacon_clone(self):
        detector, store = make_detector()
        beacon_payload = b"\x02\x15" + bytes(range(16)) + b"\x00\x01\x00\x02\xc5"
        for i in range(4):
            addr = "de:ad:be:ef:06:%02x" % i
            detector.handle_advertisement(ad(1000.0 + i * 0.2, addr, {0x004C: beacon_payload}))
        alerts = [a for a in store.list_alerts() if a.type == "ble_ibeacon_clone"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "high")
        self.assertEqual(alerts[0].details["unique_addresses"], 4)

    def test_beacon_flood(self):
        detector, store = make_detector()
        for i in range(20):
            addr = "de:ad:be:ef:07:%02x" % i
            uuid = bytes([i]) * 16
            payload = b"\x02\x15" + uuid + b"\x00\x01\x00\x02\xc5"
            detector.handle_advertisement(ad(1000.0 + i * 0.01, addr, {0x004C: payload}))
        alerts = [a for a in store.list_alerts() if a.type == "ble_beacon_flood"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].details["unique_addresses"], 20)

    def test_eddystone_spam(self):
        detector, store = make_detector()
        uuid = "0000feaa-0000-1000-8000-00805f9b34fb"
        for i in range(10):
            addr = "de:ad:be:ef:08:%02x" % i
            detector.handle_advertisement(ad(1000.0 + i * 0.01, addr, service_uuids=[uuid]))
        alerts = [a for a in store.list_alerts() if a.type == "ble_eddystone_spam"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "medium")

    def test_device_list_tracks_name_and_family(self):
        detector, _store = make_detector()
        detector.handle_advertisement(ad(1000.0, "de:ad:be:ef:00:01", {0x004C: b"\x07\x19\x01"}, name="AirPods"))
        devices = detector.list_devices()
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["name"], "AirPods")
        self.assertEqual(devices[0]["family"], "apple_proximity_pairing")
        self.assertEqual(devices[0]["ad_count"], 1)


if __name__ == "__main__":
    unittest.main()
