import asyncio
import unittest
from unittest.mock import patch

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
