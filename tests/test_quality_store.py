import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

from app.quality import QualityStore


class PermanentQualityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = QualityStore(Path(self.temp.name) / "quality.sqlite3")
        self.today = datetime.now(ZoneInfo("Asia/Taipei")).date()

    def tearDown(self):
        self.temp.cleanup()

    def _record_days(self, ip, family, latency, end_day=None):
        end_day = end_day or self.today
        for offset in range(6, -1, -1):
            day = end_day - timedelta(days=offset)
            self.store.record(ip, family, day, latency, 0.0)

    def test_ipv6_requires_seven_days_below_80ms_and_zero_loss(self):
        ip = "2001:db8::1"
        self._record_days(ip, "ipv6", 79.9)
        self.assertEqual(self.store.active("ipv6"), [(ip, 79.9)])
        self.assertIn(ip, self.store.known("ipv6"))

    def test_ipv60_requires_latency_strictly_below_165ms(self):
        passed = "2001:db8::2"
        boundary = "2001:db8::3"
        self._record_days(passed, "ipv60", 164.9)
        self._record_days(boundary, "ipv60", 165.0)
        self.assertEqual(self.store.active("ipv60"), [(passed, 164.9)])

    def test_any_daily_loss_retires_but_does_not_delete_permanent_record(self):
        ip = "2001:db8::4"
        self._record_days(ip, "ipv6", 70.0)
        self.assertEqual(self.store.active("ipv6"), [(ip, 70.0)])

        # A same-day failed sample must invalidate qualification immediately.
        self.store.record(ip, "ipv6", self.today, 70.0, 0.01)

        self.assertEqual(self.store.active("ipv6"), [])
        self.assertIn(ip, self.store.known("ipv6"))


if __name__ == "__main__":
    unittest.main()
