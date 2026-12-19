import unittest

from airwatch.cli import _sample_preview
from airwatch.ui.render import W, H, preview_sheet, render_page


class LCDRenderTests(unittest.TestCase):
    def setUp(self):
        self.status, self.alerts = _sample_preview()

    def test_all_pages_render_128x128(self):
        for page in range(4):
            for index in (0, 1, 99):
                img = render_page(self.status, page, self.alerts, index)
                self.assertEqual(img.size, (W, H))
                self.assertIsNotNone(img.getbbox())

    def test_alert_page_without_alerts(self):
        img = render_page(self.status, 1, [], 0)
        self.assertEqual(img.size, (W, H))
        self.assertIsNotNone(img.getbbox())

    def test_status_clear_page(self):
        status = dict(self.status)
        status["alerts"] = {"unacked": 0, "unacked_attack": 0, "total": 0, "latest_unacked": None}
        img = render_page(status, 0, [], 0)
        self.assertEqual(img.size, (W, H))
        self.assertIsNotNone(img.getbbox())

    def test_preview_sheet(self):
        sheet = preview_sheet(self.status, self.alerts)
        self.assertEqual(sheet.size, (4 * W + 3 * 6, H))
        self.assertIsNotNone(sheet.getbbox())


if __name__ == "__main__":
    unittest.main()
