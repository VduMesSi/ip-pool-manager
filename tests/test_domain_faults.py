import tempfile
import unittest
from pathlib import Path

from app.faults import DomainFaultStore


class LegacyDomainFaultStoreTests(unittest.TestCase):
    """Legacy history remains readable but is no longer part of scanning."""

    def test_candidate_failure_history_still_works(self):
        with tempfile.TemporaryDirectory() as directory:
            store = DomainFaultStore(Path(directory) / "faults.sqlite3")
            store.record_candidate_failure("ipv60", "2001:db8::1", "legacy failure")
            self.assertEqual(len(store.pending_candidates("ipv60")), 1)
            store.record_candidate_failure("ipv60", "2001:db8::1", "legacy retry")
            self.assertEqual(store.pending_candidates("ipv60")[0]["occurrences"], 2)
            store.resolve_candidate("ipv60", "2001:db8::1")
            self.assertEqual(store.pending_candidates("ipv60"), [])
            self.assertEqual(store.recent()[0]["event"], "recovered")

    def test_incident_history_still_works(self):
        with tempfile.TemporaryDirectory() as directory:
            store = DomainFaultStore(Path(directory) / "faults.sqlite3")
            store.report("ipv60", "legacy.example.net", "legacy_fault", "old record")
            store.report("ipv60", "legacy.example.net", "legacy_fault", "old record")
            self.assertEqual(len(store.recent()), 1)
            store.report("ipv60", "legacy.example.net", None, "")
            self.assertEqual([item["event"] for item in store.recent()], ["recovered", "fault"])


if __name__ == "__main__":
    unittest.main()
