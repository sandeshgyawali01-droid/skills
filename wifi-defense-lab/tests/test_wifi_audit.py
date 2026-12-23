import json
import tempfile
import unittest
from pathlib import Path

from wifi_defense_lab.__main__ import (
    NetworkInfo,
    audit,
    read_fixture,
    render_json,
)


class AuditTests(unittest.TestCase):
    def test_wpa3_passes(self) -> None:
        result = audit(NetworkInfo("wlan0", "Lab", "WPA3"))
        self.assertEqual("PASS", result.status)

    def test_wpa2_aes_passes(self) -> None:
        result = audit(NetworkInfo("wlan0", "Lab", "WPA2 802.11"))
        self.assertEqual("PASS", result.status)

    def test_open_network_fails(self) -> None:
        result = audit(NetworkInfo("wlan0", "Cafe", "OPEN"))
        self.assertEqual("FAIL", result.status)
        self.assertTrue(
            any("WPA2-AES or WPA3" in item for item in result.recommendations)
        )

    def test_wep_network_fails(self) -> None:
        result = audit(NetworkInfo("wlan0", "Legacy", "WEP"))
        self.assertEqual("FAIL", result.status)

    def test_fixture_requires_security_fields(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / "fixture.json"
            fixture.write_text(
                json.dumps({"interface": "wlan0", "ssid": "Lab"}),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "security"):
                read_fixture(fixture)

    def test_json_report_is_serializable(self) -> None:
        result = audit(NetworkInfo("wlan0", "Lab", "WPA2"))
        report = json.loads(render_json(result))
        self.assertEqual("PASS", report["status"])


if __name__ == "__main__":
    unittest.main()
