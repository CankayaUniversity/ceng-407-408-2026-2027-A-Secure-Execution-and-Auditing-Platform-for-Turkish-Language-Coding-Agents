"""Signed activation identities and fail-closed startup snapshots."""

from pathlib import Path
import sqlite3

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from secure_agent.common.schemas import Permit, SecurityDecision
from secure_agent.security.permit_issuer import PermitIssuer, permit_signing_bytes
from secure_agent.security.permit_verifier import PermitVerifier, PolicyVersionMismatch
from secure_agent.security.policy_engine import PolicyEngine, PolicyConfigurationError
from secure_agent.security.policy_version import (
    configuration_fingerprint, load_manifest, new_manifest,
    provision_demo_manifests,
)
from secure_agent.tasks.registry import create_readme_demo_registry

ROOT = Path(__file__).resolve().parents[2]


def test_signed_version_mismatch_does_not_consume_nonce(tmp_path, tool_call):
    key = Ed25519PrivateKey.generate()
    issuer = PermitIssuer(private_key=key, policy_version="old-activation",
                          decision_provider=lambda call: SecurityDecision(decision="ALLOW", reason_code="TEST"))
    permit = issuer.issue(tool_call)
    current = PermitVerifier(key.public_key(), tmp_path / "nonce.db", policy_version="new-activation")
    with pytest.raises(PolicyVersionMismatch):
        current.verify_and_consume(tool_call, permit)
    with sqlite3.connect(tmp_path / "nonce.db") as db:
        assert db.execute("SELECT count(*) FROM used_nonces").fetchone()[0] == 0
    # Same authenticated permit is valid for its original activation.
    PermitVerifier(key.public_key(), tmp_path / "nonce.db", policy_version="old-activation").verify_and_consume(tool_call, permit)


def test_version_is_required_and_authenticated(permit_material, tool_call):
    key, issuer, _ = permit_material
    permit = issuer.issue(tool_call)
    data = permit.model_dump()
    del data["policy_version"]
    with pytest.raises(ValidationError):
        Permit.model_validate(data)
    altered = Permit.model_validate({**permit.model_dump(), "policy_version": "forged"})
    import base64
    with pytest.raises(InvalidSignature):
        key.public_key().verify(base64.urlsafe_b64decode(altered.signature + "=="), permit_signing_bytes(altered))


@pytest.mark.parametrize("version", [None, "", " ", 1, True])
def test_issuer_and_verifier_require_explicit_version(tmp_path, version):
    key = Ed25519PrivateKey.generate()
    with pytest.raises((ValueError, TypeError)):
        PermitIssuer(private_key=key, policy_version=version, decision_provider=lambda call: None)
    with pytest.raises((ValueError, TypeError)):
        PermitVerifier(key.public_key(), tmp_path / "nonce.db", policy_version=version)


def test_configuration_fingerprint_is_deterministic_and_binds_scope():
    a = create_readme_demo_registry()
    b = create_readme_demo_registry()
    assert configuration_fingerprint("model", "policy", a) == configuration_fingerprint("model", "policy", b)
    b._scopes = {"readme-demo": b.get_scope("task-demo-001").model_copy(update={"readable_files": frozenset({"other.md"})})}
    assert configuration_fingerprint("model", "policy", a) != configuration_fingerprint("model", "policy", b)
    assert configuration_fingerprint("model", "policy", a) != configuration_fingerprint("new model", "policy", a)


def test_activation_identity_changes_when_restoring_identical_rules():
    first = new_manifest("a" * 64)
    middle = new_manifest("b" * 64)
    restored = new_manifest("a" * 64)
    assert len({first.policy_version, middle.policy_version, restored.policy_version}) == 3


def test_manifest_rotation_persistence_and_stale_configuration(tmp_path):
    issuer_dir, verifier_dir, config = [tmp_path / name for name in ("issuer", "verifier", "configs")]
    for path in (issuer_dir, verifier_dir, config):
        path.mkdir()
    for name in ("casbin_model.conf", "casbin_policy.csv", "critical_files.yaml"):
        (config / name).write_bytes((ROOT / "configs" / name).read_bytes())
    provision_demo_manifests(issuer_dir, verifier_dir, config_dir=config)
    initial = (issuer_dir / "policy-manifest.json").read_bytes()
    provision_demo_manifests(issuer_dir, verifier_dir, config_dir=config)
    assert (issuer_dir / "policy-manifest.json").read_bytes() == initial
    assert (verifier_dir / "policy-manifest.json").read_bytes() == initial
    registry = create_readme_demo_registry()
    engine = PolicyEngine(registry=registry, model_path=config / "casbin_model.conf",
                          policy_path=config / "casbin_policy.csv", manifest_path=issuer_dir / "policy-manifest.json")
    # Disk edits cannot relabel the already loaded snapshot.
    previous = engine.policy_version
    with (config / "casbin_policy.csv").open("a", encoding="utf-8") as stream:
        stream.write("\np, secure_read_file, deny\n")
    assert engine.policy_version == previous
    with pytest.raises(ValueError, match="manifest"):
        provision_demo_manifests(issuer_dir, verifier_dir, config_dir=config)
    with pytest.raises(PolicyConfigurationError):
        PolicyEngine(registry=registry, model_path=config / "casbin_model.conf",
                     policy_path=config / "casbin_policy.csv", manifest_path=issuer_dir / "policy-manifest.json")
    provision_demo_manifests(issuer_dir, verifier_dir, config_dir=config, rotate=True)
    assert (issuer_dir / "policy-manifest.json").read_bytes() != initial


def test_missing_partial_and_malformed_manifests_fail_closed(tmp_path):
    issuer, verifier = tmp_path / "issuer", tmp_path / "verifier"
    issuer.mkdir()
    verifier.mkdir()
    with pytest.raises(FileNotFoundError):
        load_manifest(issuer / "missing.json", "a" * 64)
    (issuer / "policy-manifest.json").write_text('{}', encoding="utf-8")
    with pytest.raises(ValueError):
        provision_demo_manifests(issuer, verifier, config_dir=ROOT / "configs")


def test_task_change_cannot_be_labeled_with_old_snapshot():
    registry = create_readme_demo_registry()
    engine = PolicyEngine(registry=registry, model_path=ROOT / "configs/casbin_model.conf",
                          policy_path=ROOT / "configs/casbin_policy.csv")
    registry._scopes = {}
    with pytest.raises(PolicyConfigurationError):
        _ = engine.policy_version


def test_appended_task_does_not_change_immutable_permission_configuration():
    from secure_agent.common.schemas import Task
    registry = create_readme_demo_registry()
    engine = PolicyEngine(registry=registry, model_path=ROOT / "configs/casbin_model.conf",
                          policy_path=ROOT / "configs/casbin_policy.csv")
    version = engine.policy_version
    registry.register(Task(task_id="additional", user_goal="Read", workspace_id="demo", scope_id="readme-demo"))
    assert engine.policy_version == version


def test_scope_drift_rejected_at_startup(tmp_path):
    registry = create_readme_demo_registry()
    model = ROOT / "configs/casbin_model.conf"
    policy = ROOT / "configs/casbin_policy.csv"
    manifest = new_manifest(configuration_fingerprint(model.read_text(), policy.read_text(), registry))
    path = tmp_path / "manifest.json"
    path.write_text(manifest.model_dump_json())
    registry._scopes = {}
    with pytest.raises(PolicyConfigurationError):
        PolicyEngine(registry=registry, model_path=model, policy_path=policy, manifest_path=path)


def test_partial_or_conflicting_manifest_pair_cannot_be_reused(tmp_path):
    import json
    issuer, verifier = tmp_path / "issuer", tmp_path / "verifier"
    issuer.mkdir()
    verifier.mkdir()
    provision_demo_manifests(issuer, verifier, config_dir=ROOT / "configs")
    path = verifier / "policy-manifest.json"
    manifest = json.loads(path.read_text())
    manifest["generation"] = "f" * 32
    path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="disagree"):
        provision_demo_manifests(issuer, verifier, config_dir=ROOT / "configs")
    path.unlink()
    with pytest.raises(FileNotFoundError):
        provision_demo_manifests(issuer, verifier, config_dir=ROOT / "configs")
