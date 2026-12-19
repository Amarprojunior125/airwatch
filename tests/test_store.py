import unittest

from airwatch.models import AccessPoint, Alert
from airwatch.store import Store


def alert(ts, severity="high", source="wifi", title="Test"):
    return Alert(ts=ts, source=source, type="test", severity=severity,
                 title=title, summary="summary", details={"n": 1})


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.store = Store(":memory:")

    def tearDown(self):
        self.store.close()

    def test_add_list_and_ack_alert(self):
        first = self.store.add_alert(alert(10.0, "high", title="First"))
        second = self.store.add_alert(alert(11.0, "medium", title="Second"))
        self.assertEqual(first.id, 1)
        self.assertEqual(second.id, 2)
        alerts = self.store.list_alerts()
        self.assertEqual([a.title for a in alerts], ["Second", "First"])
        self.assertEqual(alerts[0].details, {"n": 1})
        summary = self.store.alert_summary()
        self.assertEqual(summary["total"], 2)
        self.assertEqual(summary["unacked"], 2)
        self.assertEqual(summary["unacked_attack"], 2)
        self.assertEqual(summary["by_severity"]["high"]["unacked"], 1)
        self.assertEqual(summary["latest_unacked"]["title"], "Second")
        self.assertTrue(self.store.ack_alert(first.id, ts=12.0))
        self.assertFalse(self.store.ack_alert(first.id, ts=13.0))
        self.assertEqual(self.store.alert_summary()["unacked"], 1)
        self.assertEqual(self.store.ack_all(ts=14.0), 1)
        self.assertEqual(self.store.alert_summary()["unacked"], 0)
        self.assertEqual(self.store.list_alerts(unacked_only=True), [])

    def test_filter_since_and_severity(self):
        for i in range(5):
            self.store.add_alert(alert(float(i), "high" if i % 2 == 0 else "info"))
        self.assertEqual(len(self.store.list_alerts(limit=2)), 2)
        self.assertEqual(len(self.store.list_alerts(since_id=3)), 2)
        self.assertEqual(len(self.store.list_alerts(severity="info")), 2)
        self.assertEqual(len(self.store.list_alerts(severity="high", since_id=2)), 2)

    def test_upsert_ap_preserves_known_and_first_seen(self):
        ap = AccessPoint(bssid="aa:bb:cc:dd:ee:01", ssid="HomeNet", security="WPA2",
                         channel=6, first_seen=1.0, last_seen=2.0, known=True, seen_count=1)
        self.store.upsert_ap(ap)
        ap2 = AccessPoint(bssid="aa:bb:cc:dd:ee:01", ssid="HomeNet2", security="Open",
                          channel=11, first_seen=5.0, last_seen=6.0, known=False, seen_count=5)
        self.store.upsert_ap(ap2)
        saved = self.store.get_ap("aa:bb:cc:dd:ee:01")
        self.assertTrue(saved.known)
        self.assertEqual(saved.first_seen, 1.0)
        self.assertEqual(saved.last_seen, 6.0)
        self.assertEqual(saved.ssid, "HomeNet2")
        self.assertEqual(saved.seen_count, 5)

    def test_known_bssids_and_reset(self):
        self.store.upsert_ap(AccessPoint("aa:bb:cc:dd:ee:01", "HomeNet", "WPA2", 6, 1.0, 1.0, known=True))
        self.store.upsert_ap(AccessPoint("aa:bb:cc:dd:ee:02", "HomeNet", "Open", 6, 1.0, 1.0, known=False))
        self.assertEqual(self.store.known_bssids_for_ssid("HomeNet"), ["aa:bb:cc:dd:ee:01"])
        self.store.set_meta("baseline_ready", "1")
        self.store.reset_baseline()
        self.assertEqual(self.store.known_bssids_for_ssid("HomeNet"), [])
        self.assertEqual(self.store.get_meta("baseline_ready"), None)

    def test_prune_alerts(self):
        for i in range(130):
            self.store.add_alert(alert(float(i), "low", title="A%d" % i))
        removed = self.store.prune_alerts(keep=100)
        self.assertEqual(removed, 30)
        self.assertEqual(len(self.store.list_alerts(limit=500)), 100)
        self.assertEqual(self.store.list_alerts(limit=1)[0].title, "A129")


if __name__ == "__main__":
    unittest.main()
