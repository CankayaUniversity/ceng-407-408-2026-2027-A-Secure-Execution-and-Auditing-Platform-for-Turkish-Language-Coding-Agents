
"""Fixed-profile unit test execution for the secure executor.

Only trusted, predefined test profiles may be executed.
Arbitrary shell commands and agent-supplied arguments are not accepted.

The trusted Linux/WSL backend launches each untrusted test job in a separate
restricted Docker container. It never executes repository code locally.
"""

from __future__ import annotations

import io
import os
import subprocess
import tarfile
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from threading import Thread
from uuid import uuid4

import yaml


class UnknownTestProfile(ValueError):
    """Raised when the requested test profile is not configured."""


class TestRunnerError(RuntimeError):
    """Raised when the test runner configuration or execution fails."""


# Backend-owned profile: never accept images, mounts, paths or commands from a call.
TEST_IMAGE = "secure-agent-unit-tests:local"
# What a job gets from the workspace; the rest of the project stays outside the container.
INPUT_DIRECTORIES = ("src", "tests")
INPUT_FILES = ("conftest.py",)
MAX_CAPTURE_BYTES = 64 * 1024
# Optional container runtime for the test job. "runsc" (gVisor) puts the job behind a user-space kernel;
# it must be installed on the Docker host. Unset = Docker's default (runc). Anything else is refused.
TEST_RUNTIMES = frozenset({"runc", "runsc"})


def test_runtime() -> str | None:
    """The runtime named by TEST_CONTAINER_RUNTIME, or None. A runtime that is set but not installed makes
    docker create fail, so the test does not run (it never falls back to a weaker runtime)."""
    value = os.environ.get("TEST_CONTAINER_RUNTIME", "").strip()
    if not value:
        return None
    if value not in TEST_RUNTIMES:
        raise TestRunnerError("Unsupported test container runtime.")
    return value

# Only an archive produced by _snapshot reaches this bootstrap. No host mounts,
# environment variables, platform code, credentials or ledger enter the job.
_BOOTSTRAP = r"""
import os, pathlib, sys, tarfile
root = pathlib.Path('/tmp/workspace')
root.mkdir()
with tarfile.open(fileobj=sys.stdin.buffer, mode='r|') as archive:
    for member in archive:
        path = root / member.name
        if not member.isfile() or not path.is_relative_to(root) or '..' in path.parts:
            raise RuntimeError('Invalid job input')
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as target:
            target.write(archive.extractfile(member).read())
os.chdir(root)
os.environ['PYTHONPATH'] = str(root / 'src')
os.environ['PYTEST_DISABLE_PLUGIN_AUTOLOAD'] = '1'
os.execv(sys.executable, [sys.executable, '-m', 'pytest', '-q', '-p', 'no:cacheprovider',
                       '--confcutdir=' + str(root), 'tests/unit'])
"""


@dataclass(frozen=True)
class TestRunResult:
    """Immutable result of a fixed-profile test execution."""

    profile_id: str
    exit_code: int
    output: str


class TestRunner:
    """Run backend-defined profiles over untrusted project snapshots."""

    def __init__(
        self,
        workspace_root: str | Path,
        config_path: str | Path,
        *,
        hidden: Iterable[str] = (),
    ) -> None:
        """hidden: files or folders the task may not read; test code must not see them either."""
        self._hidden = tuple(PurePosixPath(path).as_posix().casefold() for path in hidden)
        self.workspace_root = Path(workspace_root).resolve(strict=True)

        if not self.workspace_root.is_dir():
            raise TestRunnerError("Workspace root must be a directory.")

        config_file = Path(config_path).resolve(strict=True)

        # Configuration must be supplied by the trusted backend.
        # Production deployments must keep it outside agent-writable paths.
        config = yaml.safe_load(config_file.read_text(encoding="utf-8"))

        if not isinstance(config, dict):
            raise TestRunnerError("Invalid test profile configuration.")

        profiles = config.get("profiles")

        if not isinstance(profiles, dict) or set(profiles) != {"unit"}:
            raise TestRunnerError("Only the fixed 'unit' profile is supported.")

        unit_config = profiles["unit"]

        if (
            not isinstance(unit_config, dict)
            or set(unit_config) != {"timeout_seconds"}
        ):
            raise TestRunnerError("Invalid unit test profile definition.")

        timeout = unit_config["timeout_seconds"]

        if type(timeout) is not int or not 1 <= timeout <= 60:
            raise TestRunnerError("Invalid test execution timeout.")

        self.timeout_seconds = timeout

    def run(self, profile_id: str, *, snapshot: bytes | None = None) -> TestRunResult:
        """Run a disposable Docker job from the trusted Linux/WSL backend.

        Executor performs permit and scope checks before calling this internal
        method. The fixed benign baseline uses the same isolation without
        claiming permit enforcement. This is not a network/agent entry point.

        snapshot is a ready tar archive of the files to run (the test launcher builds it from
        execution/snapshot.py); without it the project code of the workspace is used (see _snapshot).
        """
        if profile_id != "unit":
            raise UnknownTestProfile(
                f"Unknown or unauthorized test profile: {profile_id}"
            )

        test_directory = self.workspace_root / "tests" / "unit"

        if (
            not test_directory.is_dir()
            or (self.workspace_root / "tests").is_symlink()
            or test_directory.is_symlink()
            or not test_directory.resolve().is_relative_to(self.workspace_root)
        ):
            raise TestRunnerError("Invalid unit test directory.")

        # The test launcher is itself a container that may talk to Docker; nothing else may (TEST_LAUNCHER=1).
        trusted_launcher = os.environ.get("TEST_LAUNCHER") == "1"
        if os.name != "posix" or (not trusted_launcher and (
                Path("/.dockerenv").exists() or Path("/run/.containerenv").exists())):
            raise TestRunnerError("Test execution requires a trusted Linux/WSL host backend.")

        if snapshot is None:
            snapshot = self._snapshot()
        name = "secure-unit-" + uuid4().hex
        process = None
        created = False
        create_attempted = False
        try:
            if self._docker("info", "--format", "{{.OSType}}").strip() != "linux":
                raise TestRunnerError("A Linux Docker engine is required.")
            # Resolve the backend-owned local image once; never pull during a job.
            image = self._docker("image", "inspect", "--format", "{{.Id}}", TEST_IMAGE).strip()
            if not image.startswith("sha256:") or len(image) != 71:
                raise TestRunnerError("Invalid test image identity.")
            runtime = test_runtime()
            create_attempted = True
            self._docker(
                "create", "--name", name, "--label", "secure-agent.test-job=true",
                *([f"--runtime={runtime}"] if runtime else []),
                "--pull=never", "--interactive", "--init", "--network=none",
                "--read-only", "--user=10002:10002", "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true", "--cpus=1.0",
                "--memory=256m", "--memory-swap=256m", "--pids-limit=64",
                "--log-driver=none", "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777",
                "--entrypoint=python", image, "-B", "-c", _BOOTSTRAP,
            )
            created = True
            process = subprocess.Popen(
                ["docker", "start", "--attach", "--interactive", name],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                shell=False,
            )
            chunks = deque(maxlen=MAX_CAPTURE_BYTES // 4096)
            errors = []

            def write_input():
                try:
                    process.stdin.write(snapshot)
                    process.stdin.close()
                except (OSError, ValueError) as error:
                    errors.append(error)

            def read_output():
                try:
                    while chunk := process.stdout.read(4096):
                        chunks.append(chunk)
                except (OSError, ValueError) as error:
                    errors.append(error)

            writer = Thread(target=write_input, daemon=True)
            reader = Thread(target=read_output, daemon=True)
            writer.start()
            reader.start()
            process.wait(timeout=self.timeout_seconds)
            writer.join(2)
            reader.join(2)
            if writer.is_alive() or reader.is_alive() or errors:
                raise TestRunnerError("Test job communication failed.")
            # Read the container exit status, not just the Docker client status.
            status = self._docker("inspect", "--format", "{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}", name).split()
            if (len(status) != 3 or status[0] != "exited" or status[2] != "false"
                    or process.returncode not in (0, int(status[1]))):
                raise TestRunnerError("Test sandbox failed or exceeded its resource limits.")
            return TestRunResult(profile_id, int(status[1]), b"".join(chunks).decode("utf-8", errors="replace")[-10000:])
        except subprocess.TimeoutExpired as error:
            raise TestRunnerError("Unit test execution exceeded the timeout.") from error
        except OSError as error:
            raise TestRunnerError("Docker test execution is unavailable.") from error
        finally:
            # Remove the entire process namespace, including test descendants.
            # Also attempt cleanup if create timed out after daemon acceptance.
            try:
                if create_attempted:
                    cleanup = subprocess.run(["docker", "rm", "--force", name], capture_output=True,
                                             timeout=15, shell=False)
                    missing = b"No such container" in cleanup.stderr
                    if cleanup.returncode and (created or not missing):
                        raise TestRunnerError("Test sandbox cleanup failed; operator intervention is required.")
            except (OSError, subprocess.TimeoutExpired) as error:
                raise TestRunnerError("Test sandbox cleanup could not be confirmed.") from error
            finally:
                if process is not None:
                    if process.poll() is None:
                        process.kill()
                    process.wait(timeout=5)
                    for stream in (process.stdin, process.stdout):
                        stream.close()

    @staticmethod
    def _docker(*arguments: str) -> str:
        completed = subprocess.run(["docker", *arguments], capture_output=True, text=True,
                                   timeout=20, shell=False)
        if completed.returncode:
            raise TestRunnerError("Docker sandbox control failed.")
        return completed.stdout

    def _snapshot(self) -> bytes:
        """Pack the project code: every regular file under src/ and tests/, plus conftest.py.

        snapshot.collect reads the files (no links, no .env, size limits). Files elsewhere in
        the workspace, such as keys or databases, and the hidden paths stay out of the job.
        """
        from secure_agent.execution.snapshot import SnapshotError, collect

        try:
            files = [item for item in collect(self.workspace_root) if self._selected(item.path)]
        except SnapshotError as error:
            raise TestRunnerError("The test input could not be read.") from error
        if not any(item.path.startswith("tests/unit/") and item.path.endswith(".py") for item in files):
            raise TestRunnerError("A required test input is missing.")
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            for item in files:
                member = tarfile.TarInfo(item.path)
                member.size = len(item.data)
                member.mode = 0o444
                archive.addfile(member, io.BytesIO(item.data))
        return buffer.getvalue()

    def _selected(self, path: str) -> bool:
        if path not in INPUT_FILES and path.split("/")[0] not in INPUT_DIRECTORIES:
            return False
        name = path.casefold()
        return not any(name == hidden or name.startswith(hidden + "/") for hidden in self._hidden)
