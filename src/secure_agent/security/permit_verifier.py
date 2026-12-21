"""Verify one signed permit and atomically consume its nonce before dispatch."""

import base64
import sqlite3
from collections.abc import Callable
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from secure_agent.common.canonical_json import tool_arguments_hash
from secure_agent.common.schemas import Permit, ToolCall, parse_tool_call
from secure_agent.security.permit_issuer import permit_signing_bytes
from secure_agent.security.policy_version import validate_policy_version


class PermitVerificationError(PermissionError):
    """A permit failed verification or could not be safely consumed."""

    reason_code = "PERMIT_REJECTED"


class PolicyVersionMismatch(PermitVerificationError):
    reason_code = "POLICY_VERSION_MISMATCH"


class PermitVerifier:
    def __init__(self, public_key: Ed25519PublicKey, nonce_database: str | Path, *,
                 policy_version: str,
                 clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        if not isinstance(public_key, Ed25519PublicKey):
            raise TypeError("An Ed25519 public key is required.")
        if str(nonce_database) in {"", ":memory:"}:
            raise ValueError("A persistent nonce database path is required.")
        self._key = public_key
        self._policy_version = validate_policy_version(policy_version)
        self._database = Path(nonce_database).resolve()
        self._clock = clock
        with closing(sqlite3.connect(self._database)) as connection, connection:
            connection.execute("CREATE TABLE IF NOT EXISTS used_nonces (nonce TEXT PRIMARY KEY)")

    def verify_and_consume(self, call: ToolCall, permit: object, *,
                           content_sha256: str | None = None,
                           base_sha256: str | None = None,
                           require_decision: bool = False) -> None:
        """Reject invalid or previously used permits before the tool can run.

        content_sha256 / base_sha256 are computed by the Executor itself, never taken
        from the request. A signed hash must equal the Executor's own value; a signed
        hash the Executor cannot compute is rejected. require_decision (strict mode)
        also demands decision_ids and the hashes on EDIT and TEST permits.
        """
        try:
            call = parse_tool_call(call)
            permit = Permit.model_validate(permit)
            self._key.verify(base64.urlsafe_b64decode(permit.signature + "=="),
                             permit_signing_bytes(permit))
            bound = (permit.task_id == call.task_id and permit.tool == call.tool
                     and permit.request_id == call.request_id
                     and permit.arguments_hash == tool_arguments_hash(call))
        except (InvalidSignature, ValueError, TypeError, OverflowError) as error:
            raise PermitVerificationError("Permit signature or payload is invalid.") from error
        if not bound:
            raise PermitVerificationError("Permit does not match this operation.")

        # Check only authenticated versions, before consuming a nonce or dispatch.
        if permit.policy_version != self._policy_version:
            raise PolicyVersionMismatch("Permit belongs to another policy activation.")

        if permit.content_sha256 is not None and permit.content_sha256 != content_sha256:
            raise PermitVerificationError("Permit content hash does not match.")
        if permit.base_sha256 is not None and permit.base_sha256 != base_sha256:
            raise PermitVerificationError("Permit base hash does not match.")
        if require_decision and call.tool in ("secure_edit_file", "secure_run_tests"):
            missing = (not permit.decision_ids or permit.content_sha256 is None
                       or (call.tool == "secure_edit_file" and permit.base_sha256 is None))
            if missing:
                raise PermitVerificationError("Permit carries no decision evidence.")

        try:
            # Open existing storage only. A missing ledger must not reset replay state.
            uri = self._database.as_uri() + "?mode=rw"
            with closing(sqlite3.connect(uri, uri=True)) as connection, connection:
                connection.execute("BEGIN IMMEDIATE")
                now = self._clock()
                if not isinstance(now, datetime) or now.utcoffset() is None:
                    raise PermitVerificationError("Permit verification clock is invalid.")
                if permit.expires_at <= now:
                    raise PermitVerificationError("Permit expired.")
                connection.execute("INSERT INTO used_nonces (nonce) VALUES (?)", (permit.nonce,))
        except sqlite3.IntegrityError as error:
            raise PermitVerificationError("Permit was already used.") from error
        except sqlite3.Error as error:
            raise PermitVerificationError("Nonce ledger is unavailable.") from error
