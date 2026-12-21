"""Permit v2: request binding, signed hashes, decision evidence, strict mode.

Repository location: tests/unit/test_permit_v2.py
"""

from __future__ import annotations

import hashlib

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from secure_agent.common.schemas import Permit, SecurityDecision, parse_tool_call
from secure_agent.security.permit_issuer import PermitIssuer, permit_signing_bytes
from secure_agent.security.permit_verifier import PermitVerificationError, PermitVerifier

H1, H2 = hashlib.sha256(b"new").hexdigest(), hashlib.sha256(b"old").hexdigest()


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


@pytest.fixture
def material(tmp_path):
    key = Ed25519PrivateKey.generate()
    issuer = PermitIssuer(private_key=key, policy_version="v1",
                          decision_provider=lambda c: SecurityDecision(decision="ALLOW", reason_code="T"))

    def verifier(name="n.db"):
        return PermitVerifier(key.public_key(), tmp_path / name, policy_version="v1")
    return issuer, verifier


def call(tool="secure_edit_file", request_id="r1", **args):
    arguments = args or {"path": "src/a.py", "content": "new"}
    return parse_tool_call({"request_id": request_id, "task_id": "t", "tool": tool, "arguments": arguments})


def test_permit_carries_and_signs_the_new_fields(material):
    issuer, _ = material
    c = call()
    permit = issuer.issue(c, content_sha256=sha("new"), base_sha256=sha("old"), decision_ids=["ev-1", "ev-2"])
    assert permit.request_id == "r1" and permit.decision_ids == ["ev-1", "ev-2"]
    for field, value in (("request_id", "r2"), ("content_sha256", H2), ("base_sha256", H1), ("decision_ids", ["x"])):
        changed = Permit(**{**permit.model_dump(mode="python"), field: value})
        assert permit_signing_bytes(changed) != permit_signing_bytes(permit)


def test_read_permit_has_empty_evidence(material):
    issuer, _ = material
    permit = issuer.issue(call("secure_read_file", path="a.py"))
    assert (permit.content_sha256, permit.base_sha256, permit.decision_ids) == (None, None, [])


def test_bad_hash_or_decision_id_is_not_signed(material):
    issuer, _ = material
    with pytest.raises(ValueError):
        issuer.issue(call(), content_sha256="xyz")
    with pytest.raises(ValueError):
        issuer.issue(call(), decision_ids=[" "])


def test_permit_is_bound_to_one_request(material):
    issuer, verifier = material
    permit = issuer.issue(call())
    with pytest.raises(PermitVerificationError, match="does not match"):
        verifier().verify_and_consume(call(request_id="r2"), permit)


def test_hashes_must_equal_the_executors_own(material):
    issuer, verifier = material
    permit = issuer.issue(call(), content_sha256=sha("new"), base_sha256=sha("old"), decision_ids=["e"])
    with pytest.raises(PermitVerificationError, match="content hash"):
        verifier("a.db").verify_and_consume(call(), permit, content_sha256=sha("other"), base_sha256=sha("old"))
    with pytest.raises(PermitVerificationError, match="base hash"):
        verifier("b.db").verify_and_consume(call(), permit, content_sha256=sha("new"), base_sha256=sha("changed"))
    with pytest.raises(PermitVerificationError, match="content hash"):    # executor cannot compute one
        verifier("c.db").verify_and_consume(call(), permit)
    verifier("d.db").verify_and_consume(call(), permit, content_sha256=sha("new"), base_sha256=sha("old"))


def test_mismatch_does_not_burn_the_nonce(material):
    issuer, verifier = material
    v = verifier()
    permit = issuer.issue(call(), content_sha256=sha("new"), base_sha256=sha("old"), decision_ids=["e"])
    with pytest.raises(PermitVerificationError):
        v.verify_and_consume(call(), permit, content_sha256=sha("x"), base_sha256=sha("old"))
    v.verify_and_consume(call(), permit, content_sha256=sha("new"), base_sha256=sha("old"))


@pytest.mark.parametrize("kwargs", [
    {},                                                                   # legacy permit, no evidence
    {"decision_ids": ["e"]},                                              # no hashes
    {"decision_ids": ["e"], "content_sha256": sha("new")},                # no base hash on an EDIT
    {"content_sha256": sha("new"), "base_sha256": sha("old")},            # no decision ids
])
def test_strict_mode_rejects_incomplete_edit_permits(material, kwargs):
    issuer, verifier = material
    permit = issuer.issue(call(), **kwargs)
    with pytest.raises(PermitVerificationError, match="decision evidence"):
        verifier().verify_and_consume(call(), permit, content_sha256=sha("new"), base_sha256=sha("old"),
                                      require_decision=True)


def test_strict_mode_accepts_a_complete_edit_permit_and_ignores_reads(material):
    issuer, verifier = material
    full = issuer.issue(call(), content_sha256=sha("new"), base_sha256=sha("old"), decision_ids=["e"])
    verifier("a.db").verify_and_consume(call(), full, content_sha256=sha("new"), base_sha256=sha("old"),
                                        require_decision=True)
    read = issuer.issue(call("secure_read_file", path="a.py"))
    verifier("b.db").verify_and_consume(call("secure_read_file", path="a.py"), read, require_decision=True)


def test_strict_test_permit_needs_decision_and_content_hash_but_no_base(material):
    issuer, verifier = material
    run = call("secure_run_tests", profile_id="unit")
    with pytest.raises(PermitVerificationError, match="decision evidence"):
        verifier("a.db").verify_and_consume(run, issuer.issue(run), require_decision=True)
    ok = issuer.issue(run, content_sha256=H1, decision_ids=["e"])
    verifier("b.db").verify_and_consume(run, ok, content_sha256=H1, require_decision=True)
