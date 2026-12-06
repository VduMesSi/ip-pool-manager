import unittest
from unittest.mock import patch

from app.faults import DomainFaultStore
from app.engine import PoolEngine
from app.migrations import migrate_legacy_data

# Importing the FastAPI module normally initializes persistent stores under
# DATA_DIR. Stub those constructors so this unit test never touches /data.
with patch.object(DomainFaultStore, "__init__", return_value=None), \
     patch.object(PoolEngine, "__init__", return_value=None), \
     patch("app.migrations.migrate_legacy_data"):
    from app import main


class SchedulerDecouplingTests(unittest.IsolatedAsyncioTestCase):
    async def _started_tasks(self, random_enabled, recheck_enabled):
        started = []

        async def stop(tasks):
            return None

        with patch.object(main, "SCHEDULER_ENABLED", random_enabled), \
             patch.object(main, "PERMANENT_RECHECK_ENABLED", recheck_enabled), \
             patch.object(main, "start_scheduler", side_effect=lambda *args: started.append("random") or ["random-task"]), \
             patch.object(main, "start_permanent_recheck_scheduler", side_effect=lambda: started.append("permanent") or "permanent-task"), \
             patch.object(main, "stop_scheduler", side_effect=stop):
            async with main.lifespan(main.app):
                pass
        return started

    async def test_all_four_scheduler_switch_combinations(self):
        self.assertEqual(await self._started_tasks(True, True), ["random", "permanent"])
        self.assertEqual(await self._started_tasks(True, False), ["random"])
        self.assertEqual(await self._started_tasks(False, True), ["permanent"])
        self.assertEqual(await self._started_tasks(False, False), [])
