import socket
import unittest
from unittest.mock import patch

from app.scanner import _test_ip, _test_once, scan_batch


class TCPProbeTests(unittest.TestCase):
    def test_single_probe_only_connects_to_ipv6_tcp_443(self):
        class FakeSocket:
            address = None
            timeout = None
            closed = False
            def settimeout(self, value): self.timeout = value
            def connect(self, address): self.address = address
            def close(self): self.closed = True

        fake = FakeSocket()
        with patch("app.scanner.socket.socket", return_value=fake) as socket_factory:
            result = _test_once("2001:db8::1", 2.5)
        socket_factory.assert_called_once_with(socket.AF_INET6, socket.SOCK_STREAM)
        self.assertEqual(fake.address, ("2001:db8::1", 443, 0, 0))
        self.assertEqual(fake.timeout, 2.5)
        self.assertTrue(fake.closed)
        self.assertTrue(result["ok"])
        self.assertGreaterEqual(result["tcp_ms"], 0)

    def test_connection_error_is_counted_as_failed_tcp_attempt(self):
        class FakeSocket:
            def settimeout(self, value): pass
            def connect(self, address): raise OSError("connection refused")
            def close(self): pass

        with patch("app.scanner.socket.socket", return_value=FakeSocket()):
            result = _test_once("2001:db8::2", 1.0)
        self.assertFalse(result["ok"])
        self.assertIsNone(result["tcp_ms"])
        self.assertIn("connection refused", result["error"])

    @patch("app.scanner._test_once")
    def test_ip_runs_four_attempts_and_averages_successful_tcp_latency(self, once):
        once.side_effect = [
            {"ok": True, "tcp_ms": 10.0},
            {"ok": True, "tcp_ms": 20.0},
            {"ok": True, "tcp_ms": 30.0},
            {"ok": True, "tcp_ms": 40.0},
        ]
        result = _test_ip("2001:db8::3", 4, 3.0, 185)
        self.assertEqual(once.call_count, 4)
        self.assertEqual(result["sent"], 4)
        self.assertEqual(result["received"], 4)
        self.assertEqual(result["loss"], 0.0)
        self.assertEqual(result["latency"], 25.0)
        self.assertTrue(result["qualified"])
        self.assertEqual(result["verification_mode"], "tcp")

    @patch("app.scanner._test_once")
    def test_partial_loss_is_not_a_qualified_candidate(self, once):
        once.side_effect = [
            {"ok": True, "tcp_ms": 12.0},
            {"ok": False, "tcp_ms": None, "error": "timeout"},
            {"ok": True, "tcp_ms": 18.0},
            {"ok": True, "tcp_ms": 15.0},
        ]
        result = _test_ip("2001:db8::4", 4, 3.0, 185)
        self.assertEqual(result["received"], 3)
        self.assertEqual(result["loss"], 25.0)
        self.assertEqual(result["latency"], 15.0)
        self.assertFalse(result["qualified"])

    @patch("app.scanner._test_once")
    def test_total_failure_records_100_percent_loss(self, once):
        once.return_value = {"ok": False, "tcp_ms": None, "error": "timeout"}
        result = _test_ip("2001:db8::5", 4, 3.0, 185)
        self.assertEqual(once.call_count, 4)
        self.assertEqual(result["received"], 0)
        self.assertEqual(result["loss"], 100.0)
        self.assertIsNone(result["latency"])
        self.assertFalse(result["qualified"])

    @patch("app.scanner._test_ip")
    def test_batch_uses_same_probe_parameters_for_each_target(self, test_ip):
        test_ip.side_effect = [
            {"ip": "2001:db8::1", "qualified": True},
            {"ip": "2001:db8::2", "qualified": False},
        ]
        result = scan_batch(["2001:db8::1", "2001:db8::2"], 4, 2, 3.0, 120)
        self.assertEqual(len(result), 2)
        self.assertEqual(test_ip.call_count, 2)
        self.assertEqual(test_ip.call_args_list[0].args[1:], (4, 3.0, 120, None))
        self.assertEqual(test_ip.call_args_list[1].args[1:], (4, 3.0, 120, None))


if __name__ == "__main__":
    unittest.main()
