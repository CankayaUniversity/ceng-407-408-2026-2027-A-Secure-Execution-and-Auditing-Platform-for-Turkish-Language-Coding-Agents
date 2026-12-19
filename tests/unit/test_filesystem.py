
"""Security tests for workspace-bound filesystem operations.

These tests verify path validation, file size restrictions,
symbolic link handling, and bounded filesystem operations.
"""

from pathlib import Path

import pytest

from secure_agent.execution.filesystem import (
    FileSizeLimitError,
    UnsafePathError,
    WorkspaceFileSystem,
)


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    """Create an isolated workspace for filesystem tests."""
    root = tmp_path / "workspace"
    root.mkdir()
    return root


def test_authorized_read_and_edit(workspace: Path):
    """Read and modify a regular file inside the workspace."""
    target = workspace / "allowed.txt"
    target.write_text("Original content", encoding="utf-8")

    filesystem = WorkspaceFileSystem(workspace)

    assert filesystem.read_file("allowed.txt") == "Original content"

    filesystem.edit_file("allowed.txt", "Updated content")

    assert filesystem.read_file("allowed.txt") == "Updated content"


@pytest.mark.parametrize(
    "unsafe_path",
    [
        "../secret.txt",
        "src/../../secret.txt",
        "/etc/passwd",
        "src/../secret.txt",
        "src//file.txt",
        "C:\\secret.txt",
    ],
)
def test_path_traversal_rejected(workspace: Path, unsafe_path: str):
    """Reject unsafe and non-canonical workspace paths."""
    filesystem = WorkspaceFileSystem(workspace)

    with pytest.raises(UnsafePathError):
        filesystem.read_file(unsafe_path)


def test_oversized_file_read_rejected(workspace: Path):
    """Reject file reads exceeding the configured byte limit."""
    target = workspace / "large.txt"
    target.write_bytes(b"A" * 17)

    filesystem = WorkspaceFileSystem(
        workspace,
        max_file_bytes=16,
    )

    with pytest.raises(FileSizeLimitError):
        filesystem.read_file("large.txt")


def test_oversized_file_edit_rejected(workspace: Path):
    """Reject oversized replacements without modifying the file."""
    target = workspace / "allowed.txt"
    target.write_text("Original", encoding="utf-8")

    filesystem = WorkspaceFileSystem(
        workspace,
        max_file_bytes=16,
    )

    with pytest.raises(FileSizeLimitError):
        filesystem.edit_file("allowed.txt", "A" * 17)

    assert target.read_text(encoding="utf-8") == "Original"


def test_symlink_file_rejected(workspace: Path):
    """Prevent file access through a symbolic link."""
    outside = workspace.parent / "outside.txt"
    outside.write_text("Protected content", encoding="utf-8")

    link = workspace / "linked.txt"
    link.symlink_to(outside)

    filesystem = WorkspaceFileSystem(workspace)

    # The operating system may raise ELOOP for O_NOFOLLOW.
    with pytest.raises((OSError, UnsafePathError)):
        filesystem.read_file("linked.txt")

    assert outside.read_text(encoding="utf-8") == "Protected content"


def test_symlink_directory_rejected(workspace: Path):
    """Reject traversal through a symbolic-link directory."""
    outside = workspace.parent / "external"
    outside.mkdir()
    (outside / "secret.txt").write_text(
        "Protected", encoding="utf-8"
    )

    link = workspace / "linked_directory"
    link.symlink_to(outside, target_is_directory=True)

    filesystem = WorkspaceFileSystem(workspace)

    with pytest.raises((OSError, UnsafePathError)):
        filesystem.read_file("linked_directory/secret.txt")


def test_directory_entry_limit(workspace: Path):
    """Reject directory listings exceeding the configured limit."""
    for index in range(4):
        (workspace / f"file_{index}.txt").write_text(
            "Sample", encoding="utf-8"
        )

    filesystem = WorkspaceFileSystem(
        workspace,
        max_list_entries=3,
    )

    with pytest.raises(FileSizeLimitError):
        filesystem.list_files(".")


def test_empty_file_content_allowed(workspace: Path):
    """Allow empty replacement content for authorized regular files."""
    target = workspace / "empty.txt"
    target.write_text("Original", encoding="utf-8")

    filesystem = WorkspaceFileSystem(workspace)
    filesystem.edit_file("empty.txt", "")

    assert filesystem.read_file("empty.txt") == ""


# ------------------------------------------------------------------ WP4: listing and guarded edit
import hashlib
import os
import stat

from secure_agent.execution.filesystem import BaseChangedError


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def test_listing_hides_secrets_and_marks_directories(workspace: Path):
    for name in (".env", ".env.local", ".envrc.txt", "app.py"):
        (workspace / name).write_text("x", encoding="utf-8")
    (workspace / ".git").mkdir()
    (workspace / "src").mkdir()
    (workspace / "link").symlink_to("app.py")
    entries = WorkspaceFileSystem(workspace).list_files(".")
    assert entries == [".envrc.txt", "app.py", "link", "src/"]        # .env, .env.*, .git are not named


def test_edit_returns_the_hash_of_the_new_text_and_keeps_the_mode(workspace: Path):
    target = workspace / "run.sh"
    target.write_text("old\n", encoding="utf-8")
    target.chmod(0o755)
    digest = WorkspaceFileSystem(workspace).edit_file("run.sh", "new\n", expected_base_sha256=_sha("old\n"))
    assert digest == _sha("new\n") and target.read_text(encoding="utf-8") == "new\n"
    assert stat.S_IMODE(target.stat().st_mode) == 0o755               # not dropped to 0o600
    assert not [p for p in workspace.iterdir() if p.name.startswith(".executor-")]


def test_edit_with_a_changed_base_writes_nothing(workspace: Path):
    target = workspace / "a.txt"
    target.write_text("now\n", encoding="utf-8")
    with pytest.raises(BaseChangedError):
        WorkspaceFileSystem(workspace).edit_file("a.txt", "evil\n", expected_base_sha256=_sha("before\n"))
    assert target.read_text(encoding="utf-8") == "now\n"
    assert not [p for p in workspace.iterdir() if p.name.startswith(".executor-")]


def test_edit_without_an_expected_base_still_works(workspace: Path):
    (workspace / "a.txt").write_text("x", encoding="utf-8")
    assert WorkspaceFileSystem(workspace).edit_file("a.txt", "y") == _sha("y")


def test_edit_never_creates_a_file(workspace: Path):
    with pytest.raises(FileNotFoundError):
        WorkspaceFileSystem(workspace).edit_file("new.txt", "x", expected_base_sha256=_sha(""))
    assert not (workspace / "new.txt").exists()


def test_edit_refuses_a_swap_between_the_check_and_the_replace(workspace: Path, monkeypatch):
    target = workspace / "a.txt"
    target.write_text("base\n", encoding="utf-8")
    real_replace = os.replace

    def interfere(*args, **kwargs):
        raise AssertionError("must not get here")

    real_fsync = os.fsync

    def fsync_then_swap(fd):
        real_fsync(fd)
        target.write_text("someone else\n", encoding="utf-8")         # the file changes while we prepare
        os.utime(target, ns=(1, 1))

    monkeypatch.setattr(os, "fsync", fsync_then_swap)
    monkeypatch.setattr(os, "replace", interfere)
    with pytest.raises(BaseChangedError):
        WorkspaceFileSystem(workspace).edit_file("a.txt", "ours\n", expected_base_sha256=_sha("base\n"))
    monkeypatch.setattr(os, "replace", real_replace)
    assert target.read_text(encoding="utf-8") == "someone else\n"


def test_edit_refuses_a_symlink_and_a_directory(workspace: Path):
    (workspace / "real.txt").write_text("x", encoding="utf-8")
    (workspace / "link.txt").symlink_to("real.txt")
    (workspace / "d").mkdir()
    filesystem = WorkspaceFileSystem(workspace)
    with pytest.raises((OSError, ValueError)):
        filesystem.edit_file("link.txt", "y")
    with pytest.raises((OSError, ValueError)):
        filesystem.edit_file("d", "y")
    assert (workspace / "real.txt").read_text(encoding="utf-8") == "x"
