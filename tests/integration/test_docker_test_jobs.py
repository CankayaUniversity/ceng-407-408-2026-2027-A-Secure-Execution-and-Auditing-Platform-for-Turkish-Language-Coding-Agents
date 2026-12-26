"""Real Docker job isolation; run from a trusted Linux/WSL host, not Docker.

Set RUN_DOCKER_ISOLATION_TESTS=1 after building the fixed test runtime image.
All fixture files and credentials are synthetic and disposable.
"""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shutil
import subprocess
from threading import Barrier

import pytest

from secure_agent.common.schemas import Task
from secure_agent.execution.executor import Executor
from secure_agent.execution.test_runner import TestRunner as Runner, TestRunnerError as RunnerError
from secure_agent.tasks.registry import TaskRegistry
from secure_agent.tasks.scope import TaskScope

pytestmark = pytest.mark.skipif(
    os.environ.get("RUN_DOCKER_ISOLATION_TESTS") != "1",
    reason="Requires an explicitly enabled trusted Linux/WSL Docker host",
)
ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def runner(tmp_path):
    workspace = tmp_path / "workspace"
    shutil.copytree(ROOT / "demo/sample_project", workspace)
    return Runner(workspace, ROOT / "configs/test_profiles.yaml")


def test_real_pytest_success_and_failure(runner):
    result = runner.run("unit")
    assert result.exit_code == 0 and "8 passed" in result.output
    (runner.workspace_root / "src/login.py").write_text("def login(*args): return True\n")
    result = runner.run("unit")
    assert result.exit_code == 1 and "failed" in result.output


def test_job_cannot_access_backend_or_network(runner, tmp_path, monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "SYNTHETIC_HOST_ONLY_KEY")
    secret = tmp_path / "nonce.db"
    secret.write_text("SYNTHETIC_LEDGER")
    (runner.workspace_root / ".env").write_text("SYNTHETIC_KEY")
    (runner.workspace_root / "tests/unit/test_login.py").write_text(f'''
import os, pathlib, socket
def test_boundary():
    assert os.getuid() == 10002
    for name in ({str(secret)!r}, '/app/state/nonce.db', '/app/verifier',
                 '/app/issuer', '/var/run/docker.sock', '/tmp/workspace/.env'):
        assert not pathlib.Path(name).exists()
    assert 'GEMINI_API_KEY' not in os.environ
    cgroups = pathlib.Path('/sys/fs/cgroup')
    assert (cgroups / 'memory.max').read_text().strip() == str(256 * 1024 * 1024)
    assert (cgroups / 'pids.max').read_text().strip() == '64'
    quota, period = (cgroups / 'cpu.max').read_text().split()
    assert int(quota) == int(period)
    status = pathlib.Path('/proc/self/status').read_text()
    assert 'CapEff:\\t0000000000000000' in status
    assert 'NoNewPrivs:\\t1' in status
    try:
        pathlib.Path('/outside-marker').write_text('synthetic')
    except OSError:
        pass
    else:
        assert False, 'Root filesystem was writable'
    with socket.socket() as connection:
        connection.settimeout(0.3)
        assert connection.connect_ex(('192.0.2.1', 443)) != 0
''')
    result = runner.run("unit")
    assert result.exit_code == 0, result.output
    assert secret.read_text() == "SYNTHETIC_LEDGER"
    assert not (runner.workspace_root / "outside-marker").exists()


def test_real_resource_configuration_and_cleanup(runner, monkeypatch):
    original = runner._docker
    names = []

    def observe(*args):
        output = original(*args)
        if args[0] == "create":
            name = args[args.index("--name") + 1]
            names.append(name)
            configuration = json.loads(original("inspect", name))[0]
            host = configuration["HostConfig"]
            assert host["ReadonlyRootfs"] and host["NetworkMode"] == "none"
            assert host["CapDrop"] == ["ALL"]
            assert host["Memory"] == 256 * 1024 * 1024
            assert host["MemorySwap"] == host["Memory"]
            assert host["NanoCpus"] == 1_000_000_000 and host["PidsLimit"] == 64
            assert host["SecurityOpt"] == ["no-new-privileges:true"]
            assert configuration["Config"]["User"] == "10002:10002"
            assert not configuration["Mounts"]
        return output

    monkeypatch.setattr(runner, "_docker", observe)
    assert runner.run("unit").exit_code == 0
    for name in names:
        assert subprocess.run(["docker", "inspect", name], capture_output=True).returncode != 0


def test_timeout_removes_job_and_descendants(runner, monkeypatch):
    (runner.workspace_root / "tests/unit/test_login.py").write_text('''
import subprocess, sys, time
def test_wait():
    subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])
    time.sleep(120)
''')
    runner.timeout_seconds = 2
    names = []
    original = runner._docker

    def observe(*args):
        output = original(*args)
        if args[0] == "create":
            names.append(args[args.index("--name") + 1])
        return output

    monkeypatch.setattr(runner, "_docker", observe)
    with pytest.raises(RunnerError, match="timeout"):
        runner.run("unit")
    assert names
    assert all(subprocess.run(["docker", "inspect", name], capture_output=True).returncode != 0
               for name in names)


def test_docker_failure_never_runs_local_python(runner, monkeypatch):
    def unavailable(*args):
        raise RunnerError("Docker unavailable")
    monkeypatch.setattr(runner, "_docker", unavailable)
    with pytest.raises(RunnerError):
        runner.run("unit")


def test_large_output_is_bounded_and_cleanup_failure_is_reported(runner, monkeypatch):
    (runner.workspace_root / "tests/unit/test_login.py").write_text('''
def test_output():
    print('x' * 200000)
    assert False, 'END_OUTPUT'
''')
    result = runner.run("unit")
    assert result.exit_code == 1 and len(result.output) <= 10000
    assert "END_OUTPUT" in result.output
    original = subprocess.run
    def remove_then_report_failure(command, **kwargs):
        result = original(command, **kwargs)
        if command[:3] == ["docker", "rm", "--force"]:
            return subprocess.CompletedProcess(command, 1, b"", b"synthetic cleanup error")
        return result
    monkeypatch.setattr(subprocess, "run", remove_then_report_failure)
    with pytest.raises(RunnerError, match="cleanup failed"):
        runner.run("unit")


def test_replay_starts_only_one_job(runner, permit_material, monkeypatch):
    scope = TaskScope(scope_id="tests", workspace_id="demo",
                      allowed_tools=frozenset({"secure_run_tests"}),
                      allowed_test_profiles=frozenset({"unit"}))
    registry = TaskRegistry(workspace_ids={"demo"}, scopes=[scope])
    registry.register(Task(task_id="tests", user_goal="Run tests", workspace_id="demo", scope_id="tests"))
    _, issuer, verifier = permit_material
    executor = Executor(registry=registry, workspace_roots={"demo": runner.workspace_root},
                        test_runners={"demo": runner}, permit_verifier=verifier)
    call = dict(request_id="replay", task_id="tests", tool="secure_run_tests",
                arguments={"profile_id": "unit"})
    permit = issuer.issue(call)
    barrier = Barrier(2)
    jobs = []
    original = runner._docker

    def observe(*args):
        if args[0] == "create":
            jobs.append(args)
        return original(*args)

    monkeypatch.setattr(runner, "_docker", observe)

    def execute():
        barrier.wait()
        try:
            return executor.execute(call, permit=permit).exit_code
        except PermissionError:
            return "rejected"

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: execute(), range(2)))
    assert sorted(map(str, results)) == ["0", "rejected"]
    assert len(jobs) == 1
