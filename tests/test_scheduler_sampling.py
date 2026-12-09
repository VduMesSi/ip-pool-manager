import tempfile
import threading
import unittest
from datetime import date
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import ipaddress

from app.scheduler import _random_source_ips, _run_batch


class RandomSourceSamplingTests(unittest.TestCase):
    def test_exclusions_are_removed_and_exact_quota_is_returned(self):
        networks = [ipaddress.ip_network("2001:db8::/126")]
        result = _random_source_ips(networks, 2, {"2001:db8::1", "2001:db8::3"})
        self.assertEqual(len(result), 2)
        self.assertEqual(len(set(result)), 2)
        self.assertTrue(set(result).issubset({"2001:db8::", "2001:db8::2"}))

    def test_multiple_networks_are_sampled_without_duplicates(self):
        networks = [
            ipaddress.ip_network("2001:db8::/126"),
            ipaddress.ip_network("2001:db8:1::/126"),
        ]
        result = _random_source_ips(networks, 6, {"2001:db8::1", "2001:db8:1::2"})
        self.assertEqual(len(result), 6)
        self.assertEqual(len(set(result)), 6)
        self.assertNotIn("2001:db8::1", result)
        self.assertNotIn("2001:db8:1::2", result)

    def test_large_ipv6_range_does_not_overflow_python_range_length(self):
        networks = [ipaddress.ip_network("2001:db8::/64")]
        result = _random_source_ips(networks, 3000, set())
        self.assertEqual(len(result), 3000)
        self.assertEqual(len(set(result)), 3000)
        self.assertTrue(all(ipaddress.ip_address(value) in networks[0] for value in result))

    def test_insufficient_available_addresses_returns_empty_list(self):
        networks = [ipaddress.ip_network("2001:db8::/126")]
        result = _random_source_ips(networks, 3, {
            "2001:db8::1", "2001:db8::2"
        })
        self.assertEqual(result, [])

    def test_excluded_ipv4_does_not_block_same_integer_ipv6(self):
        networks = [ipaddress.ip_network("::/126")]
        result = _random_source_ips(networks, 4, {"0.0.0.1"})
        self.assertEqual(len(result), 4)


class BatchResultIntegrityTests(unittest.TestCase):
    def test_duplicate_or_wrong_result_ip_is_rejected_before_persistence(self):
        with tempfile.TemporaryDirectory() as directory:
            engine = SimpleNamespace(
                family="jpn",
                scan_lock=threading.Lock(),
                result=Path(directory) / "result.csv",
            )
            quality = SimpleNamespace(record_many=unittest.mock.Mock())
            wrong_results = [
                {"ip": "2001:db8::2", "loss": 0, "latency": 10},
                {"ip": "2001:db8::2", "loss": 0, "latency": 10},
            ]
            with patch("app.scheduler.scan_batch", return_value=wrong_results):
                with self.assertRaisesRegex(RuntimeError, "do not match input IPs"):
                    _run_batch(engine, ["2001:db8::1", "2001:db8::2"], 1, quality, date(2026, 12, 9))
            quality.record_many.assert_not_called()


if __name__ == "__main__":
    unittest.main()
