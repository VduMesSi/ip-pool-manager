import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.faults import DomainFaultStore
from app.scanner import _test_ip, scan_batch


class DomainFaultStoreTests(unittest.TestCase):
    def test_incident_is_aggregated_and_recovery_is_recorded(self):
        with tempfile.TemporaryDirectory() as directory:
            store = DomainFaultStore(Path(directory) / "faults.sqlite3")
            store.report("ipv60", "cf.example.net", "tls_sni", "certificate verify failed")
            store.report("ipv60", "cf.example.net", "tls_sni", "certificate verify failed")
            events = store.recent()
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["event"], "fault")
            store.report("ipv60", "cf.example.net", None, "")
            events = store.recent()
            self.assertEqual([item["event"] for item in events], ["recovered", "fault"])


class ScannerDomainClassificationTests(unittest.TestCase):
    @patch("app.scanner._test_once")
    def test_tls_failure_is_domain_fault_not_qualified_ip(self, test_once):
        test_once.return_value = {
            "ok": False, "tcp_ms": 15.0, "tls_ms": None,
            "ttfb_ms": None, "status": None, "error": "certificate verify failed",
            "stage": "tls", "domain_fault": "tls_sni",
        }
        result = _test_ip(
            "2001:db8::1", ("cf.example.net",), "/", 2, 1.0, 185
        )
        self.assertFalse(result["qualified"])
        self.assertEqual(result["domain_fault"], "tls_sni")
        self.assertEqual(result["received"], 0)

    @patch("app.scanner._test_ip")
    def test_scan_batch_reports_domain_fault_without_ip_penalty(self, test_ip):
        test_ip.return_value = {
            "ip": "2001:db8::1", "host": "cf.example.net",
            "sent": 1, "received": 0, "loss": 100.0,
            "domain_fault": "http_host", "error": "unexpected HTTP status 403",
            "qualified": False,
        }

        class FaultSink:
            def __init__(self):
                self.events = []

            def report(self, *args):
                self.events.append(args)

        sink = FaultSink()
        result = scan_batch(
            ["2001:db8::1"], ("cf.example.net",), "/", 1, 1, 1.0, 185,
            fault_store=sink, family="ipv60",
        )
        self.assertEqual(result[0]["domain_fault"], "http_host")
        self.assertEqual(sink.events[0][2], "http_host")
        self.assertEqual(sink.events[1][1], "IPv6 TCP/443")
        self.assertIsNone(sink.events[1][2])

    @patch("app.scanner._test_ip")
    def test_repeated_failures_mark_test_domain_unavailable(self, test_ip):
        test_ip.side_effect = [
            {"ip": f"2001:db8::{i}", "host": "cf.example.net",
             "sent": 1, "received": 0, "loss": 100.0,
             "domain_fault": "tls_sni", "error": "TLS alert", "qualified": False}
            for i in range(1, 4)
        ]

        class FaultSink:
            def __init__(self):
                self.events = []

            def report(self, *args):
                self.events.append(args)

        sink = FaultSink()
        scan_batch(
            [f"2001:db8::{i}" for i in range(1, 4)],
            ("cf.example.net",), "/", 1, 3, 1.0, 185,
            fault_store=sink, family="ipv60",
        )
        self.assertEqual(sink.events[0][2], "test_domain_unavailable")

    @patch("app.scanner._test_ip")
    def test_tcp_connect_failures_are_reported_as_ipv6_connect_faults(self, test_ip):
        test_ip.return_value = {
            "ip": "2001:db8::1", "host": "cf.example.net",
            "sent": 1, "received": 0, "loss": 100.0,
            "failure_stage": "tcp", "qualified": False,
        }

        class FaultSink:
            def __init__(self):
                self.events = []

            def report(self, *args):
                self.events.append(args)

        sink = FaultSink()
        scan_batch(
            ["2001:db8::1"], ("cf.example.net",), "/", 1, 1, 1.0, 185,
            fault_store=sink, family="ipv60",
        )
        self.assertEqual(sink.events[0][2], "ipv6_connect")


if __name__ == "__main__":
    unittest.main()
