import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.faults import DomainFaultStore
from app.scanner import _test_ip, _test_once, scan_batch


class DomainFaultStoreTests(unittest.TestCase):
    def test_candidate_failure_waits_for_and_records_secondary_verification(self):
        with tempfile.TemporaryDirectory() as directory:
            store = DomainFaultStore(Path(directory) / "faults.sqlite3")
            store.record_candidate_failure("ipv60", "2001:db8::1", "three hosts failed")
            self.assertEqual(len(store.pending_candidates("ipv60")), 1)
            store.record_candidate_failure("ipv60", "2001:db8::1", "failed again")
            self.assertEqual(store.pending_candidates("ipv60")[0]["occurrences"], 2)
            store.resolve_candidate("ipv60", "2001:db8::1")
            self.assertEqual(store.pending_candidates("ipv60"), [])
            self.assertEqual(store.recent()[0]["event"], "recovered")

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
    def test_tls_timeout_after_tcp_connect_is_classified_as_sni_fault(self):
        class RawSocket:
            def settimeout(self, timeout): pass
            def connect(self, address): pass
            def close(self): pass

        class TLSContext:
            def wrap_socket(self, raw, server_hostname):
                raise TimeoutError("TLS handshake timed out")

        with patch("app.scanner.socket.socket", return_value=RawSocket()), \
             patch("app.scanner.ssl.create_default_context", return_value=TLSContext()):
            result = _test_once("2001:db8::1", "a.example.net", "/", 1.0)
        self.assertEqual(result["stage"], "tls")
        self.assertEqual(result["domain_fault"], "tls_sni")

    def test_http_request_uses_actual_crlf_delimiters(self):
        class RawSocket:
            def settimeout(self, timeout): pass
            def connect(self, address): pass
            def close(self): pass

        class TLSSocket:
            request = None
            def settimeout(self, timeout): pass
            def sendall(self, data): self.request = data
            def recv(self, size): return b"HTTP/1.1 200 OK\r\n"
            def close(self): pass

        tls_socket = TLSSocket()

        class TLSContext:
            def wrap_socket(self, raw, server_hostname): return tls_socket

        with patch("app.scanner.socket.socket", return_value=RawSocket()), patch(
            "app.scanner.ssl.create_default_context", return_value=TLSContext()
        ):
            result = _test_once("2001:db8::1", "a.example.net", "/", 1.0)

        self.assertTrue(result["ok"])
        self.assertIn(b"GET / HTTP/1.1\r\nHost: a.example.net\r\n", tls_socket.request)
        self.assertTrue(tls_socket.request.endswith(b"\r\n\r\n"))

    def test_http_timeout_after_tls_is_classified_as_host_fault(self):
        class RawSocket:
            def settimeout(self, timeout): pass
            def connect(self, address): pass
            def close(self): pass

        class TLSSocket:
            def settimeout(self, timeout): pass
            def sendall(self, data): pass
            def recv(self, size): raise TimeoutError("HTTP response timed out")
            def close(self): pass

        class TLSContext:
            def wrap_socket(self, raw, server_hostname): return TLSSocket()

        with patch("app.scanner.socket.socket", return_value=RawSocket()), \
             patch("app.scanner.ssl.create_default_context", return_value=TLSContext()):
            result = _test_once("2001:db8::1", "a.example.net", "/", 1.0)
        self.assertEqual(result["stage"], "http")
        self.assertEqual(result["domain_fault"], "http_host")
    @patch("app.scanner.random.sample", side_effect=lambda values, count: list(values)[:count])
    @patch("app.scanner._test_once")
    def test_tls_failure_is_domain_fault_not_qualified_ip(self, test_once, _sample):
        test_once.return_value = {
            "ok": False, "tcp_ms": 15.0, "tls_ms": None,
            "ttfb_ms": None, "status": None, "error": "certificate verify failed",
            "stage": "tls", "domain_fault": "tls_sni",
        }
        result = _test_ip(
            "2001:db8::1", ("a.example.net", "b.example.net", "c.example.net"), "/", 2, 1.0, 185
        )
        self.assertFalse(result["qualified"])
        self.assertEqual(result["domain_fault"], "multi_domain_https_failed")
        self.assertEqual(result["received"], 0)
        self.assertEqual(result["hosts_tried"], ["a.example.net", "b.example.net", "c.example.net"])

    @patch("app.scanner._test_ipv6_g1")
    def test_g1_shared_domain_outage_requires_three_fully_failed_ips(self, test_g1):
        host = "g1.example.net"
        def failed(ip, host, path, timeout, latency_limit):
            return {
                "ip": ip, "host": host, "sent": 3, "received": 0, "loss": 100.0,
                "latency": None, "domain_fault": "tls_sni", "failure_stage": "tls",
                "host_success": False, "qualified": False, "error": "TLS handshake failed",
                "host_checks": [
                    {"host": host, "domain_fault": "tls_sni", "error": "TLS failed", "ok": False}
                    for _ in range(3)
                ],
            }
        test_g1.side_effect = failed

        class FaultSink:
            def report(self, *args): pass
            def pending_candidates(self, *args, **kwargs): return []

        ips = [f"2001:db8::{i}" for i in range(1, 4)]
        results = scan_batch(ips, (host,), "/", 4, 3, 1.0, 120,
                             fault_store=FaultSink(), family="ipv6")
        self.assertTrue(all(item["domain_unavailable"] for item in results))

    @patch("app.scanner._test_ipv6_g1")
    def test_g1_partial_https_failures_are_not_domain_outage(self, test_g1):
        host = "g1.example.net"
        def partial(ip, host, path, timeout, latency_limit):
            return {
                "ip": ip, "host": host, "sent": 3, "received": 2,
                "loss": 100.0 / 3.0, "latency": 20.0,
                "domain_fault": "tls_sni", "failure_stage": "tls",
                "host_success": False, "qualified": False, "error": "one TLS failure",
                "host_checks": [
                    {"host": host, "domain_fault": "tls_sni", "error": "TLS failed", "ok": False},
                    {"host": host, "domain_fault": None, "error": "", "ok": True},
                    {"host": host, "domain_fault": None, "error": "", "ok": True},
                ],
            }
        test_g1.side_effect = partial

        results = scan_batch(
            [f"2001:db8::{i}" for i in range(1, 4)],
            (host,), "/", 3, 3, 1.0, 120, family="ipv6",
        )
        self.assertTrue(all(not item["domain_unavailable"] for item in results))
        self.assertTrue(all(item["loss"] > 0 for item in results))

    @patch("app.scanner._test_ip")
    def test_scan_batch_reports_domain_fault_without_ip_penalty(self, test_ip):
        test_ip.return_value = {
            "ip": "2001:db8::1", "host": "cf.example.net",
            "sent": 1, "received": 0, "loss": 100.0,
            "domain_fault": "multi_domain_https_failed", "error": "three domains failed",
            "qualified": False, "host_success": False, "hosts_tried": ["a", "b", "c"],
        }

        class FaultSink:
            def __init__(self):
                self.events = []

            def report(self, *args):
                self.events.append(args)

            def record_candidate_failure(self, *args):
                pass

            def resolve_candidate(self, *args):
                pass

            def pending_candidates(self, *args, **kwargs):
                return [{"ip": "2001:db8::1"}]

        sink = FaultSink()
        result = scan_batch(
            ["2001:db8::1"], ("cf.example.net",), "/", 1, 1, 1.0, 185,
            fault_store=sink, family="ipv60",
        )
        self.assertEqual(result[0]["domain_fault"], "multi_domain_https_failed")
        self.assertEqual(sink.events[0][1], "HTTPS fallback verification")
        self.assertEqual(sink.events[0][2], "https_fallback_failed")

    @patch("app.scanner._test_ip")
    def test_repeated_failures_mark_test_domain_unavailable(self, test_ip):
        test_ip.side_effect = [
            {"ip": f"2001:db8::{i}", "host": "cf.example.net",
             "sent": 1, "received": 0, "loss": 100.0,
             "domain_fault": "multi_domain_https_failed", "error": "three domains failed",
             "qualified": False, "host_success": False, "hosts_tried": ["a", "b", "c"]}
            for i in range(1, 4)
        ]

        class FaultSink:
            def __init__(self):
                self.events = []

            def report(self, *args):
                self.events.append(args)

            def record_candidate_failure(self, *args):
                pass

            def resolve_candidate(self, *args):
                pass

            def pending_candidates(self, *args, **kwargs):
                return [{"ip": "2001:db8::1"}, {"ip": "2001:db8::2"}]

        sink = FaultSink()
        scan_batch(
            [f"2001:db8::{i}" for i in range(1, 4)],
            ("cf.example.net",), "/", 1, 3, 1.0, 185,
            fault_store=sink, family="ipv60",
        )
        self.assertEqual(sink.events[0][1], "HTTPS fallback verification")
        self.assertEqual(sink.events[0][2], "https_fallback_failed")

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

            def pending_candidates(self, *args, **kwargs):
                return []

        sink = FaultSink()
        scan_batch(
            ["2001:db8::1"], ("cf.example.net",), "/", 1, 1, 1.0, 185,
            fault_store=sink, family="ipv60",
        )
        self.assertEqual(sink.events[-1][1], "IPv6 TCP/443")
        self.assertEqual(sink.events[-1][2], "ipv6_connect")

    @patch("app.scanner.random.sample", side_effect=lambda values, count: list(values)[:count])
    @patch("app.scanner._test_once")
    def test_fallback_to_second_domain_after_first_domain_fails(self, test_once, _sample):
        failure = {
            "ok": False, "tcp_ms": 12.0, "tls_ms": None, "ttfb_ms": None,
            "https_ms": None, "status": None, "error": "certificate mismatch",
            "stage": "tls", "domain_fault": "tls_sni",
        }
        success = {
            "ok": True, "tcp_ms": 20.0, "tls_ms": 10.0, "ttfb_ms": 15.0,
            "https_ms": 45.0, "status": 200, "stage": "complete",
        }
        test_once.side_effect = [failure, failure, success, success]
        result = _test_ip(
            "2001:db8::1",
            ("a.example.net", "b.example.net", "c.example.net"),
            "/", 2, 1.0, 185,
        )
        self.assertTrue(result["qualified"])
        self.assertEqual(result["host"], "b.example.net")
        self.assertEqual(result["hosts_tried"], ["a.example.net", "b.example.net"])
        self.assertTrue(result["fallback_used"])
        self.assertEqual(result["received"], 2)
        self.assertEqual(result["loss"], 0.0)

    @patch("app.scanner.random.sample", side_effect=lambda values, count: list(values)[:count])
    @patch("app.scanner._test_once")
    def test_three_domain_failure_is_pending_secondary_verification(self, test_once, _sample):
        failure = {
            "ok": False, "tcp_ms": 12.0, "tls_ms": None, "ttfb_ms": None,
            "https_ms": None, "status": None, "error": "TLS failure",
            "stage": "tls", "domain_fault": "tls_sni",
        }
        test_once.side_effect = [failure] * 6
        result = _test_ip(
            "2001:db8::1",
            ("a.example.net", "b.example.net", "c.example.net"),
            "/", 2, 1.0, 185,
        )
        self.assertEqual(result["domain_fault"], "multi_domain_https_failed")
        self.assertEqual(result["hosts_tried"], [
            "a.example.net", "b.example.net", "c.example.net"
        ])
        self.assertIn("pending secondary verification", result["error"])


if __name__ == "__main__":
    unittest.main()
