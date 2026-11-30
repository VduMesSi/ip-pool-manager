import unittest

from app import config


class TCPConfigTests(unittest.TestCase):
    def test_scan_configuration_has_valid_tcp_defaults(self):
        self.assertGreaterEqual(config.TCP_ATTEMPTS, 1)
        self.assertGreaterEqual(config.TCP_CONCURRENCY, 1)
        self.assertGreater(config.TCP_TIMEOUT, 0)

    def test_no_xman_settings_or_test_domain_dependency_remains(self):
        self.assertFalse(hasattr(config, "SETTINGS_FILE"))
        self.assertFalse(hasattr(config, "HTTPS_TEST_HOSTS"))
        self.assertFalse(hasattr(config, "HTTPS_TEST_PATHS"))
        self.assertFalse(hasattr(config, "test_hosts_error"))


if __name__ == "__main__":
    unittest.main()
