# Policy generation and controlled restart

This branch requires a signed `policy_version` on every permit. Legacy permits
without it are rejected. Issuer, Verifier, schemas and fixtures must be updated
together. The field identifies an authorization activation, not SCHEMA_VERSION
or the application release tag; neither of those constants is changed here.

## Trusted snapshots

PolicyEngine reads the Casbin model and policy CSV once. It builds the Enforcer
from those exact strings and fingerprints them together with startup workspace
IDs and immutable TaskScopes. Permission sets are sorted before hashing.
Registering a new task with existing grants is allowed; existing task bindings
cannot be reassigned by the append-only registry. Runtime scope changes are not
supported. Untrusted requests cannot choose the expected version or manifest.

A manifest contains a UUID `generation` and a SHA-256 `fingerprint`. The signed
version is `generation:fingerprint`. Restoring old rules requires a NEW generation
so permits from a previous activation do not revive. Ordinary restarts reuse the
same manifest. An unavailable, malformed or stale manifest stops Compose startup.

The trusted keygen bootstrap provisions matching manifest copies in the issuer
and verifier volumes. Both are read-only in serving containers, absent from the
Agent and outside project workspaces. Executor validates its manifest against its
own configuration/scope snapshot. Files are replaced individually, not through a
distributed transaction: both services MUST be stopped during rotation.
Partial/conflicting manifest copies fail closed on ordinary provisioning.

In-process test/evaluation PolicyEngines may omit a manifest to get an ephemeral
activation; pass that engine's version explicitly to Issuer and Verifier. Neither
constructor supplies a default legacy version.

## Request and audit flow

Gateway captures the version before security assessment and checks it again in
the trusted issuance callback. An old assessment cannot be labeled with a new
activation. Issuer includes the explicit assessed version in signed bytes.
Verifier authenticates the signature and operation binding, compares its trusted
startup version, checks expiry and atomically consumes the nonce. Version mismatch
dispatches no operation and consumes no nonce. The bounded remote error protocol
preserves `POLICY_VERSION_MISMATCH` for Gateway audit records. Permit audit events
include the policy version, not signatures or nonce values. Historical reports
and their old evidence are not rewritten.

## Activation on an existing Compose project

Use the SAME project name, configuration files and optional Gemini overlay for
every command. Stop ingress and Agent work first; let jobs finish before stopping
services. Run the following from the updated trusted checkout:

```powershell
$policyProject = "your-existing-project"
docker compose -p $policyProject --profile demo stop agent gateway executor
docker compose -p $policyProject --profile demo build gateway executor keygen
docker compose -p $policyProject --profile demo run --rm --no-deps keygen python /app/scripts/run_demo.py --init-keys --rotate-policy
docker compose -p $policyProject --profile demo up --force-recreate --wait gateway executor
```

Keep key and state volumes; do NOT use `down --volumes` for a policy update.
Rotation preserves keys/nonces. All relevant replicas must be updated before
resuming ingress. The provisioning flag cannot stop other containers for you;
it is an administrative operation requiring the offline procedure above.
Normal `python scripts/run_demo.py` still uses a fresh isolated demo project and
cleans up its own volumes on success. `--keep` retains that demo for inspection.

## Limits

No hot reload, watcher, central policy service or sandbox redesign is added.
Editing disk files does not update running services. An old Executor serving
requests still trusts its old version. Checking a version does not undo an
operation or atomically authorize the filesystem commit. Protect the manifest
store against rollback; reactivating old content must never restore its old
manifest. Tool-code binding, user approval budgets and key rotation are separate.

Tests cover signed-field tampering, missing versions, mismatch before nonce and
dispatch, startup drift, ordinary restart persistence, explicit rotation,
conflicting/partial copies and new activation identities for restored rules.
