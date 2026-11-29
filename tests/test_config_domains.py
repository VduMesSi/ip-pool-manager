import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import config


class XManSettingsDomainTests(unittest.TestCase):
    def test_cf_domains_are_loaded_from_cf1_and_cf2_and_deduplicated(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "settings.yaml"
            path.write_text(
                "cf1:\n  domains:\n    - one.example.net\n    - shared.example.net\n"
                "cf2:\n  domains:\n    - shared.example.net\n    - two.example.org\n",
                encoding="utf-8",
            )
            with patch.object(config, "SETTINGS_FILE", path):
                self.assertEqual(
                    config._load_cf_hosts(),
                    ("one.example.net", "shared.example.net", "two.example.org"),
                )

    def test_invalid_domain_entries_are_rejected(self):
        self.assertEqual(
            config._valid_hosts(["GOOD.example.net", "bad host", "good.example.net", ""]),
            ("good.example.net",),
        )

    def test_g_hosts_are_ipv6_only_fixed_list(self):
        self.assertEqual(
            config.G_TEST_HOSTS,
            ("ix.ausie.de5.net", "idy.tasentry.de5.net", "dx.fruyo.dpdns.org"),
        )


if __name__ == "__main__":
    unittest.main()
