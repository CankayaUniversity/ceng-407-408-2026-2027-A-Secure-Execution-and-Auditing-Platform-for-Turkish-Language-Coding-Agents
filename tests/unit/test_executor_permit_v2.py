"""Executor computes the content/base hashes itself and enforces strict mode.

Repository location: tests/unit/test_executor_permit_v2.py
"""

from __future__ import annotations

import hashlib

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from secure_agent.common.schemas import SecurityDecision, Task, parse_tool_call
from secure_agent.execution.executor import Executor
from secure_agent.security.permit_issuer import PermitIssuer
from secure_agent.security.permit_verifier import PermitVerificationError, PermitVerifier
from secure_agent.tasks.registry import TaskRegistry
from secure_agent.tasks.scope import TaskScope


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


@pytest.fixture
def world(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src/a.py").write_text("old\n", encoding="utf-8")
    scope = TaskScope(scope_id="s", workspace_id="w", allowed_tools=frozenset({"secure_read_file", "secure_edit_file"}),
                      readable_files=frozenset({"src/a.py"}), writable_files=frozenset({"src/a.py"}))
    registry = TaskRegistry(workspace_ids=["w"], scopes=[scope])
    registry.register(Task(task_id="t", user_goal="Düzelt.", workspace_id="w", scope_id="s"))
    key = Ed25519PrivateKey.generate()
    issuer = PermitIssuer(private_key=key, policy_version="v1",
                          decision_provider=lambda c: SecurityDecision(decision="ALLOW", reason_code="T"))

    def executor(strict, name):
        return Executor(registry=registry, workspace_roots={"w": tmp_path}, require_decision=strict,
                        permit_verifier=PermitVerifier(key.public_key(), tmp_path.parent / name, policy_version="v1"))
    return tmp_path, issuer, executor


def edit(content="new\n", request_id="r1"):
    return parse_tool_call({"request_id": request_id, "task_id": "t", "tool": "secure_edit_file",
                            "arguments": {"path": "src/a.py", "content": content}})


def test_strict_edit_with_correct_evidence_is_written(world):
    root, issuer, executor = world
    permit = issuer.issue(edit(), content_sha256=sha("new\n"), base_sha256=sha("old\n"), decision_ids=["e1"])
    executor(True, "a.db").execute(edit(), permit=permit)
    assert (root / "src/a.py").read_text(encoding="utf-8") == "new\n"


def test_file_changed_after_the_decision_is_refused(world):
    root, issuer, executor = world
    permit = issuer.issue(edit(), content_sha256=sha("new\n"), base_sha256=sha("old\n"), decision_ids=["e1"])
    (root / "src/a.py").write_text("someone else edited\n", encoding="utf-8")
    with pytest.raises(PermitVerificationError, match="base hash"):
        executor(True, "b.db").execute(edit(), permit=permit)
    assert (root / "src/a.py").read_text(encoding="utf-8") == "someone else edited\n"


def test_content_swapped_after_the_decision_is_refused(world):
    root, issuer, executor = world
    permit = issuer.issue(edit(), content_sha256=sha("new\n"), base_sha256=sha("old\n"), decision_ids=["e1"])
    with pytest.raises(PermitVerificationError):
        executor(True, "c.db").execute(edit("evil\n"), permit=permit)     # also fails the arguments hash
    assert (root / "src/a.py").read_text(encoding="utf-8") == "old\n"


def test_strict_mode_refuses_a_legacy_edit_permit_but_normal_mode_accepts_it(world):
    root, issuer, executor = world
    legacy = issuer.issue(edit())
    with pytest.raises(PermitVerificationError, match="decision evidence"):
        executor(True, "d.db").execute(edit(), permit=legacy)
    executor(False, "e.db").execute(edit(request_id="r2"), permit=issuer.issue(edit(request_id="r2")))
    assert (root / "src/a.py").read_text(encoding="utf-8") == "new\n"
