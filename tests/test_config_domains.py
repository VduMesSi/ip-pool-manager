import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import config


class XManSettingsDomainTests(unittest.TestCase):
    def test_invalid_domain_entries_are_rejected(self):
        self.assertEqual(
            config._valid_hosts(["GOOD.example.net", "bad host", "good.example.net", ""]),
            ("good.example.net",),
        )

    def test_pool_specific_host_counts_are_enforced(self):
        self.assertIsNone(config.test_hosts_error("ipv6", ("g1.example.net",)))
        self.assertIsNotNone(config.test_hosts_error("ipv6", ()))
        self.assertIsNotNone(config.test_hosts_error("ipv6", ("g1.example.net", "g2.example.net")))
        self.assertIsNone(config.test_hosts_error(
            "ipv60", ("cf1.example.net", "cf2.example.net", "cf3.example.net")
        ))
        self.assertIsNotNone(config.test_hosts_error("ipv60", ("cf1.example.net", "cf2.example.net")))

    def test_cf_and_g_hosts_are_loaded_from_shared_settings(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "settings.yaml"
            path.write_text(
                "cf1:\n  domains:\n    - cf1.example.net\n    - cf2.example.net\n"
                "cf2:\n  domains:\n    - cf3.example.net\n"
                "g1:\n  domains:\n    - g1.example.net\n"
                "g2:\n  domains:\n    - g2.example.net\n",
                encoding="utf-8",
            )
            with patch.object(config, "SETTINGS_FILE", path):
                hosts = config._load_settings_domains()
            self.assertEqual(hosts["ipv60"], (
                "cf1.example.net", "cf2.example.net", "cf3.example.net"
            ))
            self.assertEqual(hosts["ipv6"], ("g1.example.net",))


if __name__ == "__main__":
    unittest.main()
