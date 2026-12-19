import unittest

from airwatch.alerting import AlertEmitter
from airwatch.attacks import ATTACK_CATALOG, CATEGORY_LABELS, annotate_details, attack_info
from airwatch.store import Store


class AttackCatalogTests(unittest.TestCase):
    def test_every_catalog_entry_has_known_category(self):
        for alert_type, (category, label) in ATTACK_CATALOG.items():
            self.assertIn(category, CATEGORY_LABELS, alert_type)
            self.assertIn(alert_type.split("_")[0], ("wifi", "ble"))
            self.assertTrue(label, alert_type)

    def test_annotate_details_adds_category_and_label(self):
        details = {"count": 5}
        annotate_details("wifi_deauth", details)
        self.assertEqual(details["category"], "denial_of_service")
        self.assertEqual(details["attack_label"], "Deauth burst / flood")

    def test_unknown_type_is_not_changed(self):
        details = {"count": 1}
        annotate_details("something_else", details)
        self.assertEqual(details, {"count": 1})
        self.assertIsNone(attack_info("something_else"))

    def test_emitter_adds_category_to_stored_alert(self):
        store = Store(":memory:")
        emitter = AlertEmitter(store)
        alert = emitter.emit(
            source="ble", type="ble_apple_spam", severity="medium",
            title="Spam", summary="Test", key="catalog-test",
        )
        self.assertEqual(alert.details["category"], "spam")
        stored = store.list_alerts()[0]
        self.assertEqual(stored.details["category"], "spam")


if __name__ == "__main__":
    unittest.main()
