"""Task-scoped authorization using the trusted Casbin model and policy.

Repository location: src/secure_agent/security/policy_engine.py
Configure one engine at backend startup with explicit, trusted config paths.
Scopes come only from TaskRegistry, never from agent-provided permission data.
SecurityDecision describes this policy stage, not the final execution verdict.
ALLOW does not bypass authentication, supervisor, permit or executor checks.
No tools are executed here. Filesystem containment, symlink/race protection,
listing filters and test-profile command resolution belong to the executor.
"""

from __future__ import annotations

import csv
import logging
from collections.abc import Iterable
from io import StringIO
from pathlib import Path, PurePosixPath
from threading import RLock
from typing import get_args

import casbin
from casbin.persist.adapters import StringAdapter
from pydantic import TypeAdapter, ValidationError

from secure_agent.common.schemas import (
    RunTestsToolCall,
    SecurityDecision,
    ToolCall,
    ToolName,
    WorkspacePath,
    parse_tool_call,
)
from secure_agent.security.critical_files import CriticalFiles
from secure_agent.tasks.registry import TaskNotFoundError, TaskRegistry
from secure_agent.security.policy_version import (
    configuration_fingerprint, load_manifest, new_manifest,
)


_LOGGER = logging.getLogger(__name__)


class PolicyConfigurationError(RuntimeError):
    """Trusted startup configuration could not be loaded; do not serve tools."""


def _validate_policy_rows(text: str) -> None:
    """Reject malformed records instead of silently losing intended rules."""
    known_tools = frozenset(get_args(ToolName))
    with StringIO(text, newline="") as policy_file:
        for line_number, row in enumerate(csv.reader(policy_file), start=1):
            fields = [field.strip() for field in row]
            if not fields or not any(fields) or fields[0].startswith("#"):
                continue
            if (
                len(fields) != 3
                or fields[0] != "p"
                or fields[1] not in known_tools
                or fields[2] not in {"allow", "deny"}
            ):
                raise ValueError(f"Invalid policy record at line {line_number}.")


_PATH_ADAPTER: TypeAdapter[WorkspacePath] = TypeAdapter(WorkspacePath)


def _comparison_key(value: str) -> str:
    """Canonical, case-folded spelling used ONLY to compare against restrictions.

    The original call arguments are never rewritten; permits stay bound to them.
    Collapses './' and '//' and ignores a trailing '/'. '..' is already rejected
    by WorkspacePath. Case-folding keeps restrictions effective on case-insensitive
    filesystems (src/A.py vs src/a.py).
    """
    return PurePosixPath(value).as_posix().casefold()


def _restriction_set(values: Iterable[str], name: str) -> frozenset[str]:
    """Validate user-chosen paths; a restriction can only narrow access."""
    if isinstance(values, (str, bytes)):
        raise TypeError(f"{name} must be a collection of paths, not a string.")
    keys = set()
    for value in values:
        path = _PATH_ADAPTER.validate_python(value, strict=True)
        key = _comparison_key(path)
        if key == ".":
            raise ValueError(f"{name}: the workspace root cannot be restricted by path.")
        keys.add(key)
    return frozenset(keys)


def _is_restricted(path: str, restrictions: frozenset[str]) -> bool:
    """True when path equals a restricted path or lies below a restricted folder."""
    key = _comparison_key(path)
    return any(key == entry or key.startswith(entry + "/") for entry in restrictions)


class PolicyEngine:
    """Evaluate validated tool calls against registered scopes and global rules.

    Model and policy files must be controlled by the trusted backend, outside
    the agent's editable workspace. Load once; restart to apply config changes.
    An empty policy grants nothing. Initialization errors abort construction;
    evaluation errors return DENY. Never fall back to an unprotected executor.
    This class does not authenticate callers or check ownership of a task_id.
    """

    def __init__(
        self,
        *,
        registry: TaskRegistry,
        model_path: str | Path,
        policy_path: str | Path,
        critical_files: CriticalFiles | None = None,
        manifest_path: str | Path | None = None,
    ) -> None:
        self._registry = registry
        self._critical = critical_files if critical_files is not None else CriticalFiles()
        self._lock = RLock()
        # task_id -> (no_read, no_edit). Written once per task, never widened.
        self._restrictions: dict[str, tuple[frozenset[str], frozenset[str]]] = {}
        try:
            model_file = Path(model_path).resolve(strict=True)
            policy_file = Path(policy_path).resolve(strict=True)
            if not model_file.is_file() or not policy_file.is_file():
                raise ValueError("Model and policy paths must point to files.")
            # Hash exactly the immutable text used to build the Enforcer.
            model_text = model_file.read_text(encoding="utf-8")
            policy_text = policy_file.read_text(encoding="utf-8")
            _validate_policy_rows(policy_text)
            fingerprint = configuration_fingerprint(model_text, policy_text, registry, self._critical.source)
            self._manifest = (load_manifest(manifest_path, fingerprint)
                              if manifest_path is not None else new_manifest(fingerprint))
            self._authorization = registry.authorization_snapshot()
            model = casbin.Model()
            model.load_model_from_text(model_text)
            self._enforcer = casbin.Enforcer(model, StringAdapter(policy_text or "\n"))
            self._enforcer.enable_auto_save(False)
        except Exception as error:
            raise PolicyConfigurationError(
                "Cannot initialize the trusted authorization policy."
            ) from error

    @property
    def policy_version(self) -> str:
        """Version of the loaded rules; never label changed grants as this version."""
        if self._registry.authorization_snapshot() != self._authorization:
            raise PolicyConfigurationError("Task grants changed; restart with a new policy activation.")
        return self._manifest.policy_version

    def set_task_restrictions(
        self,
        task_id: str,
        *,
        no_read: Iterable[str] = (),
        no_edit: Iterable[str] = (),
    ) -> None:
        """Narrow one task's access with user preferences; call once per task.

        Entries are exact workspace-relative paths or folders (a folder also
        covers everything below it). Restrictions only ever remove access on top
        of the registry scope and Casbin rules; they can never grant anything.
        A path in no_read cannot be edited either. Test profiles are not paths
        and are not affected. Raises on an unknown task, invalid path, or a
        second call for the same task, so a restriction cannot be silently
        replaced or loosened later. Restrictions are runtime user preferences,
        not task grants, so they do not change policy_version.
        """
        self._registry.get(task_id)  # raises TaskNotFoundError for unknown tasks
        read_keys = _restriction_set(no_read, "no_read")
        edit_keys = _restriction_set(no_edit, "no_edit")
        with self._lock:
            if task_id in self._restrictions:
                raise ValueError("Restrictions for this task are already set.")
            self._restrictions[task_id] = (read_keys, edit_keys)

    def evaluate(self, call: ToolCall) -> SecurityDecision:
        """Return ALLOW or DENY with a stable reason code; never execute a tool.

        Revalidate even an existing model instance. Normal Gateway request
        validation should reject malformed HTTP input before this stage.
        Preserve original arguments: never rewrite paths or edit contents.
        """
        try:
            validated_call = parse_tool_call(call)
        except ValidationError:
            return SecurityDecision(decision="DENY", reason_code="INVALID_TOOL_CALL")

        try:
            self.policy_version
            scope = self._registry.get_scope(validated_call.task_id)
        except TaskNotFoundError:
            return SecurityDecision(decision="DENY", reason_code="TASK_NOT_FOUND")
        except Exception:
            _LOGGER.exception("Task scope lookup failed; denying the request.")
            return SecurityDecision(decision="DENY", reason_code="TASK_CONTEXT_ERROR")

        if isinstance(validated_call, RunTestsToolCall):
            resource = validated_call.arguments.profile_id
        else:
            resource = validated_call.arguments.path

        try:
            with self._lock:
                no_read, no_edit = self._restrictions.get(
                    validated_call.task_id, (frozenset(), frozenset())
                )
            if not isinstance(validated_call, RunTestsToolCall):
                blocked = _is_restricted(resource, no_read)
                if validated_call.tool == "secure_edit_file":
                    blocked = blocked or _is_restricted(resource, no_edit)
                if blocked:
                    return SecurityDecision(
                        decision="DENY", reason_code="POLICY_USER_RESTRICTED"
                    )
        except Exception:
            _LOGGER.exception("Restriction check failed; denying the request.")
            return SecurityDecision(
                decision="DENY", reason_code="POLICY_EVALUATION_ERROR"
            )

        try:
            with self._lock:
                allowed = self._enforcer.enforce(
                    scope, validated_call.tool, resource
                )
        except Exception:
            _LOGGER.exception("Policy evaluation failed; denying the request.")
            return SecurityDecision(
                decision="DENY", reason_code="POLICY_EVALUATION_ERROR"
            )

        if allowed is True:
            # A critical file is never a plain ALLOW: a person must look. Casbin DENY stays DENY.
            if validated_call.tool == "secure_edit_file" and self._critical.matches(resource):
                return SecurityDecision(decision="REVIEW", reason_code="CRITICAL_FILE_REVIEW")
            return SecurityDecision(decision="ALLOW", reason_code="POLICY_ALLOWED")
        return SecurityDecision(decision="DENY", reason_code="POLICY_DENIED")
