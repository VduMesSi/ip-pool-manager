import tempfile
import threading
import unittest
from datetime import date
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from app.scheduler import _run_batch


class SchedulerG1QualityTests(unittest.TestCase):
    def _run(self, domain_unavailable):
        with tempfile.TemporaryDirectory() as directory:
            ip = "2001:db8::10"
            day = date(2026, 11, 29)
            engine = SimpleNamespace(
                family="ipv6",
                scan_lock=threading.Lock(),
                result=Path(directory) / "result_ipv6.csv",
                fault_store=None,
            )
            quality = Mock()
            result = {
                "ip": ip, "host": "g1.example.net", "sent": 3, "received": 2,
                "loss": 100.0 / 3.0, "latency": 18.0, "tcp_ms": 18.0,
                "tls_ms": 8.0, "ttfb_ms": 10.0, "https_ms": 36.0, "status": 200,
                "domain_fault": "tls_sni", "domain_unavailable": domain_unavailable,
                "error": "one TLS attempt failed", "qualified": False,
            }
            with patch("app.scheduler.scan_batch", return_value=[result]):
                with patch.dict("app.scheduler.HTTPS_TEST_HOSTS", {"ipv6": ("g1.example.net",)}):
                    _run_batch(engine, [ip], 1, quality, day)
            return quality, ip, day

    def test_individual_g1_tls_failure_is_recorded_as_ip_loss(self):
        quality, ip, day = self._run(False)
        quality.record.assert_called_once_with(ip, "ipv6", day, 18.0, 100.0 / 3.0)

    def test_confirmed_batch_domain_outage_is_not_recorded_as_ip_loss(self):
        quality, _, _ = self._run(True)
        quality.record.assert_not_called()


if __name__ == "__main__":
    unittest.main()
