"""Immutable authorization snapshots for coordinated, offline policy activation.

Only trusted deployment code writes manifests. Services validate once at startup;
there is deliberately no watcher, hot reload, or distributed revocation claim.
"""

from pathlib import Path
from uuid import uuid4

from pydantic import Field, TypeAdapter

from secure_agent.common.canonical_json import canonical_json_hash, canonical_json_loads
from secure_agent.common.schemas import ContractModel, NonEmptyText, Sha256Hex
from secure_agent.tasks.registry import TaskRegistry


_VERSION_ADAPTER = TypeAdapter(NonEmptyText)


class PolicyManifest(ContractModel):
    generation: str = Field(pattern=r"^[0-9a-f]{32}$")
    fingerprint: Sha256Hex

    @property
    def policy_version(self) -> str:
        return f"{self.generation}:{self.fingerprint}"


def validate_policy_version(value: object) -> str:
    """Require an explicit trusted value; never default legacy permits."""
    return _VERSION_ADAPTER.validate_python(value, strict=True)


def configuration_fingerprint(model: str, policy: str, registry: TaskRegistry,
                              critical_files: tuple[str, ...] | None = None) -> str:
    payload = {
        "model": model,
        "policy": policy,
        "authorization": registry.authorization_snapshot(),
    }
    if critical_files is not None:      # a changed pattern list is a new policy generation
        payload["critical_files"] = list(critical_files)
    return canonical_json_hash(payload)


def load_manifest(path: str | Path, fingerprint: str) -> PolicyManifest:
    """Reject absent, malformed, or stale manifests before serving requests."""
    manifest = PolicyManifest.model_validate(canonical_json_loads(Path(path).read_bytes()))
    if manifest.fingerprint != fingerprint:
        raise ValueError("Policy manifest does not match the authorization configuration.")
    return manifest


def new_manifest(fingerprint: str) -> PolicyManifest:
    """A new activation gets a new identity even when restoring old rules."""
    return PolicyManifest(generation=uuid4().hex, fingerprint=fingerprint)


def provision_demo_manifests(issuer_dir: Path, verifier_dir: Path, *,
                             config_dir: Path, rotate: bool = False) -> None:
    """Provision matching manifests while both services are stopped.

    Partial writes fail closed on the next startup. Rotation is explicit and must
    not run while an old service can receive requests; see deployment guide.
    """
    from secure_agent.security.critical_files import CriticalFiles
    from secure_agent.tasks.loader import registry_from_environment
    model = (config_dir / "casbin_model.conf").read_text(encoding="utf-8")
    policy = (config_dir / "casbin_policy.csv").read_text(encoding="utf-8")
    critical = CriticalFiles.from_file(config_dir / "critical_files.yaml")
    fingerprint = configuration_fingerprint(model, policy, registry_from_environment(), critical.source)
    paths = [issuer_dir / "policy-manifest.json", verifier_dir / "policy-manifest.json"]
    if not rotate and any(path.exists() for path in paths):
        manifests = [load_manifest(path, fingerprint) for path in paths]
        if manifests[0] != manifests[1]:
            raise ValueError("Policy manifest copies disagree; activate while services are stopped.")
        return
    manifest = new_manifest(fingerprint)
    for path in paths:
        # These are trusted key/configuration volumes, never agent workspaces.
        temporary = path.with_name(path.name + ".tmp")
        temporary.write_text(manifest.model_dump_json() + "\n", encoding="utf-8")
        temporary.chmod(0o644)
        temporary.replace(path)
