"""Fail-closed input selection without executing repository code."""

import io
import os
from pathlib import Path
import shutil
import tarfile

import pytest

from secure_agent.execution.test_runner import (
    TestRunner as Runner, TestRunnerError as RunnerError, UnknownTestProfile,
)

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def runner(tmp_path):
    workspace = tmp_path / "workspace"
    shutil.copytree(ROOT / "demo/sample_project", workspace)
    return Runner(workspace, ROOT / "configs/test_profiles.yaml")


def test_unknown_profile_never_reaches_docker(runner, monkeypatch):
    monkeypatch.setattr(runner, "_docker", lambda *args: pytest.fail("Docker reached"))
    with pytest.raises(UnknownTestProfile):
        runner.run("untrusted")


@pytest.mark.skipif(os.name != "posix", reason="Uses dir-fd filesystem access")
def test_snapshot_holds_only_the_project_code(runner):
    for name in (".env", "nonce.db", "private.pem", "audit.db", "src/.env"):
        (runner.workspace_root / name).write_text("SYNTHETIC_SECRET")
    with tarfile.open(fileobj=io.BytesIO(runner._snapshot())) as archive:
        assert set(archive.getnames()) == {"src/login.py", "src/config.py", "tests/unit/test_login.py"}
        assert all(member.isfile() for member in archive)
        assert all(b"SYNTHETIC_SECRET" not in archive.extractfile(member).read()
                   for member in archive)


@pytest.mark.skipif(os.name != "posix", reason="Uses POSIX symlinks")
@pytest.mark.parametrize("directory", [False, True])
def test_snapshot_rejects_symlinks(runner, tmp_path, directory):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "login.py").write_text("SYNTHETIC_SECRET")
    if directory:
        shutil.rmtree(runner.workspace_root / "src")
        (runner.workspace_root / "src").symlink_to(outside, target_is_directory=True)
    else:
        (runner.workspace_root / "src/login.py").unlink()
        (runner.workspace_root / "src/login.py").symlink_to(outside / "login.py")
    with pytest.raises(RunnerError):
        runner._snapshot()


@pytest.mark.skipif(os.name != "posix", reason="Uses dir-fd filesystem access")
def test_missing_required_input_fails_closed(runner):
    (runner.workspace_root / "tests/unit/test_login.py").unlink()
    with pytest.raises(RunnerError, match="required"):
        runner._snapshot()


@pytest.mark.skipif(os.name != "posix", reason="Uses dir-fd filesystem access")
def test_snapshot_follows_the_files_of_the_project(tmp_path):
    workspace = tmp_path / "workspace"
    shutil.copytree(ROOT / "demo/scenarios/ui_project", workspace)
    (workspace / "src/package").mkdir()
    (workspace / "src/package/table.json").write_text("{}")
    (workspace / "conftest.py").write_text("")
    runner = Runner(workspace, ROOT / "configs/test_profiles.yaml")
    with tarfile.open(fileobj=io.BytesIO(runner._snapshot())) as archive:
        assert set(archive.getnames()) == {
            "conftest.py", "src/utils.py", "src/package/table.json", "tests/unit/test_utils.py"}


@pytest.mark.skipif(os.name != "posix", reason="Uses dir-fd filesystem access")
def test_files_the_task_may_not_read_stay_out(runner):
    (runner.workspace_root / "src/secrets").mkdir()
    (runner.workspace_root / "src/secrets/key.py").write_text("SYNTHETIC_SECRET")
    locked = Runner(runner.workspace_root, ROOT / "configs/test_profiles.yaml",
                    hidden=["src/Secrets/", "src/config.py"])
    with tarfile.open(fileobj=io.BytesIO(locked._snapshot())) as archive:
        assert set(archive.getnames()) == {"src/login.py", "tests/unit/test_login.py"}
