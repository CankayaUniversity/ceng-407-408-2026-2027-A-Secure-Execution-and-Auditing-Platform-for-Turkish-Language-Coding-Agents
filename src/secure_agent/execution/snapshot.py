"""One definition of "the files a test run starts from", shared by everyone who has to agree on it.

The Executor lists them for the Gateway (POST /test-manifest), the Gateway signs their tree hash into the
TEST permit, and the test launcher builds the same list from the same workspace and refuses to start a
container when its own hash differs. A difference in rules between the three would show up as a refused run,
so the rules live here and nowhere else.
"""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass
from pathlib import Path

MAX_FILE_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 20 * 1024 * 1024
MAX_FILES = 2000
SKIPPED_DIRECTORIES = frozenset({".git", ".venv", "node_modules", "__pycache__"})
_DIRECTORY = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
_FILE = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)


class SnapshotError(ValueError):
    """The workspace cannot be turned into a test input. Nothing is started from it."""


@dataclass(frozen=True)
class SnapshotFile:
    path: str
    data: bytes

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()


def skipped(name: str, *, directory: bool) -> bool:
    """Secrets, repository data, caches and environments never go into a test run."""
    if name == ".env" or name.startswith(".env."):
        return True
    return directory and name in SKIPPED_DIRECTORIES


def collect(root: str | Path) -> list[SnapshotFile]:
    """Every regular file under root, except the skipped names, sorted by path.

    A symbolic link, a device or another non-regular entry fails the whole snapshot: leaving it out would
    quietly change what the tests see, and following it could leave the workspace. Limits: 1 MB a file,
    20 MB in all, 2000 files.
    """
    files: list[SnapshotFile] = []
    total = 0
    top = os.open(Path(root), _DIRECTORY)

    def walk(directory_fd: int, prefix: str) -> None:
        nonlocal total
        for name in sorted(os.listdir(directory_fd)):
            info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            if stat.S_ISLNK(info.st_mode):
                raise SnapshotError("The workspace contains a symbolic link.")
            if stat.S_ISDIR(info.st_mode):
                if skipped(name, directory=True):
                    continue
                child = os.open(name, _DIRECTORY, dir_fd=directory_fd)
                try:
                    walk(child, f"{prefix}{name}/")
                finally:
                    os.close(child)
                continue
            if skipped(name, directory=False):
                continue
            if not stat.S_ISREG(info.st_mode):
                raise SnapshotError("The workspace contains a file that is not a regular file.")
            if info.st_size > MAX_FILE_BYTES:
                raise SnapshotError("A file is larger than the snapshot limit.")
            if len(files) >= MAX_FILES or total + info.st_size > MAX_TOTAL_BYTES:
                raise SnapshotError("The workspace is larger than the snapshot limit.")
            fd = os.open(name, _FILE, dir_fd=directory_fd)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise SnapshotError("The workspace changed while it was read.")
                chunks, size = [], 0
                while chunk := os.read(fd, 65536):
                    size += len(chunk)
                    if size > MAX_FILE_BYTES:
                        raise SnapshotError("A file is larger than the snapshot limit.")
                    chunks.append(chunk)
            finally:
                os.close(fd)
            total += size
            files.append(SnapshotFile(prefix + name, b"".join(chunks)))

    try:
        walk(top, "")
    except OSError as error:
        raise SnapshotError("The workspace could not be read.") from error
    finally:
        os.close(top)
    return sorted(files, key=lambda item: item.path)


def tree_sha256(files: list[SnapshotFile] | list[dict[str, str]]) -> str:
    """Hash of the sorted (path, file hash) pairs. Works on files or on manifest entries."""
    pairs = sorted((item["path"], item["sha256"]) if isinstance(item, dict) else (item.path, item.sha256)
                   for item in files)
    digest = hashlib.sha256()
    for path, sha in pairs:
        digest.update(f"{path}\0{sha}\n".encode("utf-8"))
    return digest.hexdigest()
