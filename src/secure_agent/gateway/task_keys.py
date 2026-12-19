"""Task keys: an Agent may act only for the task whose key it holds.

key = HMAC-SHA256(Gateway secret, task_id). The person who starts a task gives
the Agent its key; the secret stays with the Gateway. Print a key with:

    python -m secure_agent.gateway.task_keys --secret-file data/task_secret task-demo-001
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
from pathlib import Path


MIN_SECRET_BYTES = 32


def task_key(secret: bytes, task_id: str) -> str:
    return hmac.new(secret, task_id.encode("utf-8"), hashlib.sha256).hexdigest()


def load_secret(path: str | Path) -> bytes:
    secret = Path(path).read_bytes()
    if len(secret) < MIN_SECRET_BYTES:
        raise ValueError(f"The task secret must have at least {MIN_SECRET_BYTES} bytes.")
    return secret


def main() -> None:
    parser = argparse.ArgumentParser(description="Print the key of one task.")
    parser.add_argument("--secret-file", type=Path, required=True)
    parser.add_argument("task_id")
    args = parser.parse_args()
    print(task_key(load_secret(args.secret_file), args.task_id))


if __name__ == "__main__":
    main()
