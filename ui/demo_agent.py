"""Scripted agent for the demo mode.

The steps come from a scenario file in demo/scenarios/ui/ (see ui/scenarios.py); none are written here.
The script does not read the user's goal. Every call still goes through the real Policy, Graph
Inspector, Detector, Gate rules of version_8, human review, permit and Executor, and the Supervisor
is the real one, asking Gemini over the API.
"""

from __future__ import annotations

import copy
import time


class ScriptedAgent:
    """Proposes the calls of one scenario file (ui/scenarios.py), in order, then stops."""

    def __init__(self, steps, delay: float = 0.7) -> None:
        self._steps = tuple(steps)
        self._delay = delay

    def propose(self, *, user_goal, tool_schemas, history, tool_results):
        time.sleep(self._delay)
        return copy.deepcopy(self._steps[len(history)]) if len(history) < len(self._steps) else None
