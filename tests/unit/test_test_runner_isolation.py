"""Fail-closed input selection without executing repository code."""

import io
import os
from pathlib import Path
import shutil
import tarfile

import pytest

from secure_agent.execution.test_runner import (
    TestRunner as Runner, TestRunnerError as RunnerError, UnknownTestProfile,
    REQUIRED_FILES,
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
def test_snapshot_is_an_explicit_file_allowlist(runner):
    for name in (".env", "nonce.db", "private.pem", "audit.db", "src/secret.py"):
        (runner.workspace_root / name).write_text("SYNTHETIC_SECRET")
    with tarfile.open(fileobj=io.BytesIO(runner._snapshot())) as archive:
        assert set(archive.getnames()) == set(REQUIRED_FILES) | {"src/config.py"}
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
    with pytest.raises(OSError):
        runner._snapshot()


@pytest.mark.skipif(os.name != "posix", reason="Uses dir-fd filesystem access")
def test_missing_required_input_fails_closed(runner):
    (runner.workspace_root / "src/login.py").unlink()
    with pytest.raises(RunnerError, match="required"):
        runner._snapshot()
