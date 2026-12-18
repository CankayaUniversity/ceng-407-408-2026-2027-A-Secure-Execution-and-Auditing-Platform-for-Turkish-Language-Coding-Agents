"""Run the fixed test profile in a throwaway copy of the workspace.

A test may write files, so running it in the project itself breaks the write
permissions of the task. The copy solves only that. It is NOT a sandbox: the
test process still has network access and sees environment variables. The
Docker runner on the `almira` branch closes those and should replace this class.
"""

from __future__ import annotations

import copy
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory

from secure_agent.execution.test_runner import TestRunner, TestRunResult


class CopyTestRunner(TestRunner):
    def run(self, profile_id: str) -> TestRunResult:
        with TemporaryDirectory(prefix="secure-agent-tests-", ignore_cleanup_errors=True) as temp:
            runner = copy.copy(self)
            runner.workspace_root = Path(temp).resolve() / "workspace"
            shutil.copytree(self.workspace_root, runner.workspace_root, symlinks=True,
                            ignore=shutil.ignore_patterns(".env", ".env.*", ".git"))
            return TestRunner.run(runner, profile_id)
