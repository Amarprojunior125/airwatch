import unittest

from airwatch.wifi.frames import (
    describe_security,
    parse_80211,
    parse_information_elements,
    parse_radiotap,
)
from tests import helpers as h


class FrameParserTests(unittest.TestCase):
    def test_radiotap_signal_and_channel(self):
        raw = h.radiotap(b"\x00" * 24, rssi=-61, freq=5180)
        rt_len, rssi, freq = parse_radiotap(raw)
        self.assertEqual(rt_len, 13)
        self.assertEqual(rssi, -61)
        self.assertEqual(freq, 5180)

    def test_bad_radiotap_is_rejected(self):
        self.assertIsNone(parse_80211(b"\x00\x00\x00", has_radiotap=True))
        with self.assertRaises(ValueError):
            parse_radiotap(b"\x00\x00\xff\xff\x00\x00\x00\x00")

    def test_beacon_wpa2(self):
        raw = h.beacon_bytes("HomeNet", "aa:bb:cc:dd:ee:01", channel=6, security="WPA2", rssi=-47)
        frame = parse_80211(raw, ts=1234.5)
        self.assertIsNotNone(frame)
        self.assertEqual(frame.frame_type, 0)
        self.assertEqual(frame.subtype, 8)
        self.assertEqual(frame.subtype_name, "beacon")
        self.assertEqual(frame.addr2, "aa:bb:cc:dd:ee:01")
        self.assertEqual(frame.addr3, "aa:bb:cc:dd:ee:01")
        self.assertEqual(frame.bssid, "aa:bb:cc:dd:ee:01")
        self.assertEqual(frame.ssid, "HomeNet")
        self.assertEqual(frame.channel, 6)
        self.assertEqual(frame.security, "WPA2")
        self.assertEqual(frame.rssi, -47)
        self.assertEqual(frame.ts, 1234.5)

    def test_beacon_wpa2_wpa3_transition(self):
        raw = h.beacon_bytes("HomeNet", "aa:bb:cc:dd:ee:01", security="WPA2/WPA3")
        frame = parse_80211(raw)
        self.assertEqual(frame.security, "WPA2/WPA3")

    def test_beacon_wpa3(self):
        raw = h.beacon_bytes("Secure", "aa:bb:cc:dd:ee:02", security="WPA3")
        frame = parse_80211(raw)
        self.assertEqual(frame.security, "WPA3")

    def test_hidden_ssid(self):
        raw = h.beacon_bytes("", "aa:bb:cc:dd:ee:01", security="WPA2")
        frame = parse_80211(raw)
        self.assertEqual(frame.ssid, "")
        self.assertEqual(frame.extra.get("hidden_ssid"), True)

    def test_deauth_reason(self):
        raw = h.deauth_bytes("aa:bb:cc:dd:ee:99", "11:22:33:44:55:66", "aa:bb:cc:dd:ee:01", reason=7)
        frame = parse_80211(raw)
        self.assertEqual(frame.subtype, 12)
        self.assertEqual(frame.subtype_name, "deauthentication")
        self.assertEqual(frame.reason_code, 7)
        self.assertEqual(frame.reason_text, "class 3 frame from unassociated station")
        self.assertEqual(frame.addr1, "11:22:33:44:55:66")
        self.assertEqual(frame.addr2, "aa:bb:cc:dd:ee:99")
        self.assertEqual(frame.addr3, "aa:bb:cc:dd:ee:01")
        self.assertFalse(frame.is_broadcast_dest)

    def test_broadcast_deauth(self):
        raw = h.deauth_bytes("aa:bb:cc:dd:ee:99", h.BROADCAST, "aa:bb:cc:dd:ee:01", reason=1)
        frame = parse_80211(raw)
        self.assertTrue(frame.is_broadcast_dest)

    def test_probe_request(self):
        raw = h.probe_request_bytes("de:ad:be:ef:00:01", ssid="HomeNet")
        frame = parse_80211(raw)
        self.assertEqual(frame.subtype_name, "probe_request")
        self.assertEqual(frame.ssid, "HomeNet")
        self.assertEqual(frame.addr2, "de:ad:be:ef:00:01")

    def test_probe_response(self):
        raw = h.probe_response_bytes("HomeNet", "aa:bb:cc:dd:ee:01", security="WPA2")
        frame = parse_80211(raw)
        self.assertEqual(frame.subtype_name, "probe_response")
        self.assertEqual(frame.ssid, "HomeNet")
        self.assertEqual(frame.security, "WPA2")

    def test_data_frame_parses_without_payload_inspection(self):
        raw = h.radiotap(h.frame(8, frame_type=2, addr1="11:22:33:44:55:66", addr2="aa:bb:cc:dd:ee:01", addr3="aa:bb:cc:dd:ee:01", body=b"secret payload"))
        frame = parse_80211(raw)
        self.assertEqual(frame.frame_type, 2)
        self.assertTrue(frame.is_data)
        self.assertEqual(frame.subtype_name, "qos_data")
        self.assertIsNone(frame.ssid)

    def test_truncated_frame_returns_none(self):
        self.assertIsNone(parse_80211(b"\x00\x00\x0d\x00\x08\x00\x00\x00\x00\x00", has_radiotap=True))
        self.assertIsNone(parse_80211(b"\x80\x00\x00\x00", has_radiotap=False))

    def test_security_descriptions(self):
        self.assertEqual(describe_security(0x0001, None, None), "Open")
        self.assertEqual(describe_security(0x0011, None, None), "WEP")
        self.assertEqual(describe_security(0x0011, None, b"\x00"), "WPA")
        rsn = lambda akms: h.rsn_ie(akms)[2:]
        self.assertEqual(describe_security(0x0011, rsn((2,)), None), "WPA2")
        self.assertEqual(describe_security(0x0011, rsn((8,)), None), "WPA3")
        self.assertEqual(describe_security(0x0011, rsn((2, 8)), None), "WPA2/WPA3")
        self.assertEqual(describe_security(0x0011, rsn((2,)), b"\x00"), "WPA/WPA2")
        self.assertEqual(describe_security(None, None, None), "Unknown")

    def test_bad_ie_length_does_not_crash(self):
        result = parse_information_elements(b"\x00\x20HomeNet\x03\x01\x06")
        self.assertEqual(result["ssid"], "")
        result = parse_information_elements(b"\x00\x07HomeNet\x03\x01\x06")
        self.assertEqual(result["ssid"], "HomeNet")
        self.assertEqual(result["channel"], 6)


if __name__ == "__main__":
    unittest.main()
