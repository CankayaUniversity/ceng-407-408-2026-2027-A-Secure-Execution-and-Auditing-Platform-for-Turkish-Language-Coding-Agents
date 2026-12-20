"""TEST_CONTAINER_RUNTIME: gVisor (runsc) or Docker's default; nothing else, and no silent fallback."""

import pytest

from secure_agent.execution.test_runner import TestRunnerError
from secure_agent.execution.test_runner import test_runtime as runtime


@pytest.mark.parametrize("value, expected", [("", None), ("  ", None), ("runsc", "runsc"), ("runc", "runc")])
def test_known_runtimes(monkeypatch, value, expected):
    monkeypatch.setenv("TEST_CONTAINER_RUNTIME", value)
    assert runtime() == expected


def test_unset_means_default(monkeypatch):
    monkeypatch.delenv("TEST_CONTAINER_RUNTIME", raising=False)
    assert runtime() is None


@pytest.mark.parametrize("value", ["kata", "runsc --debug", "io.containerd.runc.v2"])
def test_other_runtimes_are_refused(monkeypatch, value):
    monkeypatch.setenv("TEST_CONTAINER_RUNTIME", value)
    with pytest.raises(TestRunnerError):
        runtime()
