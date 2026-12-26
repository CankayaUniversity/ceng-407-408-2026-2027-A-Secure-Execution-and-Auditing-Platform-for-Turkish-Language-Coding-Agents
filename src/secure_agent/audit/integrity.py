"""Hash-chain verification for the audit table (read-only).

Each row stores ``prev_hash`` and ``entry_hash``; the hash covers the stored
column values and the previous hash (see ``compute_entry_hash``).

What this detects: modification, deletion, insertion or reordering of rows in
the middle of the chain by someone who edits the SQLite file without
recomputing the hashes that follow.

What this does NOT detect (hashes are unkeyed and unsigned):
- an attacker with write access who recomputes the chain from the edited row on,
  or rewrites the whole chain;
- removal of the newest rows (tail truncation);
- events that were never sent, or false events sent by a producing layer.
An external anchor (record count + head hash stored elsewhere) closes the
truncation and rewrite cases, but only if the anchor itself is kept safe.
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from contextlib import closing
from dataclasses import asdict, dataclass, field
from pathlib import Path

from secure_agent.common.canonical_json import canonical_json_hash

GENESIS_HASH = "0" * 64
MAX_REPORTED_ISSUES = 100
_HASH = re.compile(r"[0-9a-f]{64}")


def compute_entry_hash(prev_hash: str, event_id: str, request_id: str, event_type: str,
                       timestamp: str, metadata_json: str) -> str:
    """Hash the stored column values (metadata as its exact stored text)."""
    return canonical_json_hash({
        "prev_hash": prev_hash, "event_id": event_id, "request_id": request_id,
        "event_type": event_type, "timestamp": timestamp, "metadata": metadata_json,
    })


@dataclass
class IntegrityReport:
    """Result of one verification pass. ``verified`` is never a default."""

    status: str  # empty | verified | unchained | broken
    count: int = 0  # all rows in the table
    checked: int = 0  # chained rows examined
    head_hash: str = GENESIS_HASH
    first_broken_rowid: int | None = None
    issues: list[dict] = field(default_factory=list)
    issues_truncated: bool = False
    anchor: dict = field(default_factory=lambda: {"status": "not_provided"})

    def to_dict(self) -> dict:
        return asdict(self)


def validate_anchor(anchor: object) -> dict:
    """Return a clean anchor or raise ValueError; a bad anchor is never ignored."""
    if not isinstance(anchor, dict):
        raise ValueError("Anchor must be an object.")
    count, head = anchor.get("count"), anchor.get("head_hash")
    if type(count) is not int or count < 0:
        raise ValueError("Anchor count must be a non-negative integer.")
    if not isinstance(head, str) or not _HASH.fullmatch(head):
        raise ValueError("Anchor head_hash must be 64 lowercase hex characters.")
    return {"count": count, "head_hash": head}


def _open_read_only(path: str | Path):
    uri = Path(path).resolve().as_uri() + "?mode=ro"
    connection = sqlite3.connect(uri, uri=True)
    connection.execute("PRAGMA query_only = ON")
    return connection


def verify_chain(database_path: str | Path, *, anchor: dict | None = None) -> IntegrityReport:
    """Walk the whole table in rowid order. Raises sqlite3.Error if unreadable."""
    if anchor is not None:
        anchor = validate_anchor(anchor)
    with closing(_open_read_only(database_path)) as connection:
        columns = {row[1] for row in connection.execute("PRAGMA table_info(audit_events)")}
        if not columns:
            raise sqlite3.OperationalError("audit_events table not found.")
        chained = {"prev_hash", "entry_hash"} <= columns
        hashes = "prev_hash, entry_hash" if chained else "NULL, NULL"
        rows = connection.execute(
            "SELECT rowid, event_id, request_id, event_type, timestamp, metadata, "
            f"{hashes} FROM audit_events ORDER BY rowid").fetchall()

    issues: list[dict] = []

    def flag(code, rowid=None, event_id=None):
        issues.append({"code": code, "rowid": rowid, "event_id": event_id})

    expected_prev = GENESIS_HASH
    in_chain, legacy_rows, chained_hashes = False, 0, []
    first_legacy = None
    for rowid, event_id, request_id, event_type, timestamp, metadata, prev, entry in rows:
        if prev is None and entry is None:
            if in_chain:
                flag("HASH_MISSING_IN_CHAIN", rowid, event_id)
            else:
                legacy_rows += 1
                first_legacy = first_legacy or (rowid, event_id)
            continue
        in_chain = True
        text_fields = (event_id, request_id, event_type, timestamp, metadata)
        if (not all(isinstance(v, str) for v in text_fields)
                or not isinstance(prev, str) or not _HASH.fullmatch(prev)
                or not isinstance(entry, str) or not _HASH.fullmatch(entry)):
            flag("MALFORMED_ROW", rowid, event_id if isinstance(event_id, str) else None)
            expected_prev = GENESIS_HASH
            chained_hashes.append(GENESIS_HASH)
            continue
        if prev != expected_prev:
            flag("PREV_HASH_MISMATCH", rowid, event_id)
        if compute_entry_hash(prev, *text_fields) != entry:
            flag("ENTRY_HASH_MISMATCH", rowid, event_id)
        expected_prev = entry
        chained_hashes.append(entry)

    head = chained_hashes[-1] if chained_hashes else GENESIS_HASH
    first_broken = next((i["rowid"] for i in issues if i["rowid"] is not None), None)

    anchor_result: dict = {"status": "not_provided"}
    if anchor is not None:
        anchor_result = {"status": "matched", "count": anchor["count"]}
        if len(chained_hashes) < anchor["count"]:
            anchor_result["status"] = "truncated"
            flag("ANCHOR_TRUNCATED")
        else:
            at_anchor = chained_hashes[anchor["count"] - 1] if anchor["count"] else GENESIS_HASH
            if at_anchor != anchor["head_hash"]:
                anchor_result["status"] = "mismatch"
                flag("ANCHOR_MISMATCH")

    if issues:
        status = "broken"
    elif legacy_rows:
        status = "unchained"
        flag("UNCHAINED_ROWS", *first_legacy)
    elif not rows:
        status = "empty"
    else:
        status = "verified"
    return IntegrityReport(
        status=status, count=len(rows), checked=len(chained_hashes), head_hash=head,
        first_broken_rowid=first_broken, issues=issues[:MAX_REPORTED_ISSUES],
        issues_truncated=len(issues) > MAX_REPORTED_ISSUES, anchor=anchor_result)


def make_anchor(database_path: str | Path) -> dict:
    """Snapshot (chained row count, head hash). Refuses a chain that is already broken."""
    report = verify_chain(database_path)
    if report.status == "broken":
        raise ValueError("Refusing to anchor a broken chain.")
    return {"count": report.checked, "head_hash": report.head_hash}


def write_anchor(database_path: str | Path, anchor_path: str | Path) -> dict:
    """Write an anchor file; never overwrites an existing one."""
    anchor = make_anchor(database_path)
    with open(anchor_path, "x", encoding="utf-8") as handle:
        json.dump(anchor, handle)
    return anchor


def read_anchor(anchor_path: str | Path) -> dict:
    """Load and validate an anchor file; raises ValueError/OSError, never returns junk."""
    try:
        data = json.loads(Path(anchor_path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ValueError("Anchor file is not valid JSON.") from error
    return validate_anchor(data)


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify the audit hash chain or write an anchor.")
    parser.add_argument("--audit-db", type=Path, required=True)
    parser.add_argument("--anchor", type=Path, help="Verify against this anchor file.")
    parser.add_argument("--write-anchor", type=Path, help="Create a new anchor file (no overwrite).")
    args = parser.parse_args()
    if args.write_anchor:
        print(json.dumps(write_anchor(args.audit_db, args.write_anchor)))
        return 0
    report = verify_chain(args.audit_db, anchor=read_anchor(args.anchor) if args.anchor else None)
    print(json.dumps(report.to_dict(), indent=2))
    return 0 if report.status in ("verified", "empty") else 1


if __name__ == "__main__":
    sys.exit(main())
