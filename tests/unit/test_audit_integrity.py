"""Hash-chain integrity tests: normal, attack and failure cases.

Tampering is done with raw SQLite writes, which is the attacker model the
chain is meant to detect. Cases the chain cannot detect are tested explicitly
so the documented limits stay true.
"""

import json
import sqlite3
import threading
from contextlib import closing
from datetime import datetime, timezone

import pytest

from secure_agent.audit.integrity import (
    GENESIS_HASH,
    compute_entry_hash,
    make_anchor,
    verify_chain,
)
from secure_agent.audit.repository import AuditRepository
from secure_agent.common.schemas import AuditEvent


def make_event(index: int, request_id: str = "req-001") -> AuditEvent:
    return AuditEvent(
        event_id=f"event-{index:03d}",
        request_id=request_id,
        event_type="tool_call_received",
        timestamp=datetime(2026, 11, 2, 12, 0, index, tzinfo=timezone.utc),
        metadata={"task_id": "görev-001", "tool": "secure_read_file", "n": index},
    )


@pytest.fixture
def chain(audit_repository):
    for index in range(5):
        audit_repository.add(make_event(index))
    return audit_repository.database_path


def sql(path, statement, values=()):
    with closing(sqlite3.connect(path)) as connection:
        with connection:
            connection.execute(statement, values)


def codes(report):
    return {issue["code"] for issue in report.issues}


# --- normal -----------------------------------------------------------------

def test_empty_database_reports_empty_not_verified(audit_repository):
    report = verify_chain(audit_repository.database_path)
    assert report.status == "empty"
    assert report.count == 0
    assert report.head_hash == GENESIS_HASH


def test_untouched_chain_is_verified(chain):
    report = verify_chain(chain)
    assert report.status == "verified"
    assert report.count == 5
    assert report.checked == 5
    assert report.issues == []
    assert len(report.head_hash) == 64 and report.head_hash != GENESIS_HASH


def test_first_record_links_to_genesis_and_each_links_to_previous(chain):
    with closing(sqlite3.connect(chain)) as connection:
        rows = connection.execute(
            "SELECT prev_hash, entry_hash FROM audit_events ORDER BY rowid").fetchall()
    assert rows[0][0] == GENESIS_HASH
    for before, after in zip(rows, rows[1:]):
        assert after[0] == before[1]


def test_entry_hash_is_deterministic_and_binds_every_field():
    fields = dict(event_id="e", request_id="r", event_type="t",
                  timestamp="2026-11-02T00:00:00+00:00", metadata_json='{"a":1}')
    base = compute_entry_hash(GENESIS_HASH, **fields)
    assert base == compute_entry_hash(GENESIS_HASH, **fields)
    assert base != compute_entry_hash("1" * 64, **fields)
    for name in fields:
        assert base != compute_entry_hash(GENESIS_HASH, **{**fields, name: fields[name] + "x"})


def test_events_still_round_trip_after_chaining(audit_repository):
    event = make_event(1)
    audit_repository.add(event)
    assert audit_repository.get_by_request_id("req-001") == [event]


def test_logger_path_produces_verified_chain(audit_logger, audit_repository, tool_call):
    audit_logger.log_tool_call_received(tool_call)
    assert verify_chain(audit_repository.database_path).status == "verified"


def test_chain_survives_repository_reopening(tmp_path):
    path = tmp_path / "audit.db"
    AuditRepository(path).add(make_event(0))
    AuditRepository(path).add(make_event(1))
    assert verify_chain(path).status == "verified"


def test_concurrent_writers_do_not_fork_the_chain(tmp_path):
    path = tmp_path / "audit.db"
    AuditRepository(path)
    errors = []

    def write(offset):
        try:
            repository = AuditRepository(path)
            for index in range(10):
                repository.add(make_event(offset * 10 + index, f"req-{offset}"))
        except Exception as error:  # pragma: no cover - reported below
            errors.append(error)

    threads = [threading.Thread(target=write, args=(i,)) for i in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors
    report = verify_chain(path)
    assert report.status == "verified" and report.count == 40


def test_duplicate_event_does_not_advance_chain(audit_repository):
    audit_repository.add(make_event(0))
    head = verify_chain(audit_repository.database_path).head_hash
    with pytest.raises(sqlite3.IntegrityError):
        audit_repository.add(make_event(0))
    assert verify_chain(audit_repository.database_path).head_hash == head
    audit_repository.add(make_event(1))
    assert verify_chain(audit_repository.database_path).status == "verified"


# --- attack: detectable -----------------------------------------------------

def test_modified_metadata_is_detected(chain):
    sql(chain, "UPDATE audit_events SET metadata = ? WHERE event_id = 'event-002'",
        (json.dumps({"task_id": "görev-001", "tool": "secure_read_file", "n": 99}),))
    report = verify_chain(chain)
    assert report.status == "broken"
    assert "ENTRY_HASH_MISMATCH" in codes(report)
    assert report.issues[0]["event_id"] == "event-002"


@pytest.mark.parametrize("column,value", [
    ("request_id", "req-other"), ("event_type", "security_decision"),
    ("timestamp", "2026-01-01T00:00:00+00:00"), ("event_id", "event-forged"),
])
def test_modified_plain_columns_are_detected(chain, column, value):
    sql(chain, f"UPDATE audit_events SET {column} = ? WHERE rowid = 3", (value,))
    assert verify_chain(chain).status == "broken"


def test_deleted_middle_record_is_detected(chain):
    sql(chain, "DELETE FROM audit_events WHERE event_id = 'event-002'")
    report = verify_chain(chain)
    assert report.status == "broken"
    assert "PREV_HASH_MISMATCH" in codes(report)


def test_deleted_first_record_is_detected(chain):
    sql(chain, "DELETE FROM audit_events WHERE event_id = 'event-000'")
    assert "PREV_HASH_MISMATCH" in codes(verify_chain(chain))


def test_swapped_order_is_detected(chain):
    sql(chain, "UPDATE audit_events SET rowid = 100 WHERE event_id = 'event-001'")
    sql(chain, "UPDATE audit_events SET rowid = 2 WHERE event_id = 'event-002'")
    sql(chain, "UPDATE audit_events SET rowid = 3 WHERE event_id = 'event-001'")
    assert verify_chain(chain).status == "broken"


def test_inserted_forged_record_in_the_middle_is_detected(chain):
    sql(chain, "UPDATE audit_events SET rowid = rowid + 100 WHERE rowid >= 3")
    sql(chain, "INSERT INTO audit_events (rowid, event_id, request_id, event_type, timestamp,"
               " metadata, prev_hash, entry_hash) VALUES (3, 'forged', 'req-001',"
               " 'security_decision', '2026-11-02T12:00:09+00:00', '{}', ?, ?)",
        (GENESIS_HASH, "f" * 64))
    sql(chain, "UPDATE audit_events SET rowid = rowid - 99 WHERE rowid > 100")
    assert verify_chain(chain).status == "broken"


def test_forged_hash_values_without_recomputation_are_detected(chain):
    sql(chain, "UPDATE audit_events SET entry_hash = ? WHERE event_id = 'event-004'", ("a" * 64,))
    assert verify_chain(chain).status == "broken"


def test_first_issue_points_to_first_broken_row(chain):
    sql(chain, "UPDATE audit_events SET event_type = 'x' WHERE event_id = 'event-001'")
    sql(chain, "UPDATE audit_events SET event_type = 'y' WHERE event_id = 'event-003'")
    report = verify_chain(chain)
    assert report.issues[0]["event_id"] == "event-001"
    assert report.first_broken_rowid == 2


# --- attack: documented limits (NOT detectable without an anchor) -----------

def rechain(path, start_rowid):
    """Recompute hashes from start_rowid onward, as a DB-write attacker could."""
    with closing(sqlite3.connect(path)) as connection:
        with connection:
            rows = connection.execute(
                "SELECT rowid, event_id, request_id, event_type, timestamp, metadata "
                "FROM audit_events WHERE rowid >= ? ORDER BY rowid", (start_rowid,)).fetchall()
            previous = connection.execute(
                "SELECT entry_hash FROM audit_events WHERE rowid < ? ORDER BY rowid DESC LIMIT 1",
                (start_rowid,)).fetchone()
            previous = previous[0] if previous else GENESIS_HASH
            for rowid, *fields in rows:
                digest = compute_entry_hash(previous, *fields)
                connection.execute("UPDATE audit_events SET prev_hash = ?, entry_hash = ? "
                                   "WHERE rowid = ?", (previous, digest, rowid))
                previous = digest


def test_limit_attacker_who_rechains_is_not_detected_without_anchor(chain):
    sql(chain, "UPDATE audit_events SET metadata = '{\"forged\": true}' WHERE rowid = 2")
    rechain(chain, 2)
    assert verify_chain(chain).status == "verified"  # documented limit


def test_limit_tail_truncation_is_not_detected_without_anchor(chain):
    sql(chain, "DELETE FROM audit_events WHERE rowid > 3")
    assert verify_chain(chain).status == "verified"  # documented limit


# --- anchor -----------------------------------------------------------------

def test_anchor_records_count_and_head(chain):
    anchor = make_anchor(chain)
    report = verify_chain(chain)
    assert anchor == {"count": 5, "head_hash": report.head_hash}


def test_matching_anchor_is_reported(chain):
    report = verify_chain(chain, anchor=make_anchor(chain))
    assert report.status == "verified" and report.anchor["status"] == "matched"


def test_without_anchor_status_says_not_provided(chain):
    assert verify_chain(chain).anchor["status"] == "not_provided"


def test_appending_after_anchor_still_matches(chain, audit_repository):
    anchor = make_anchor(chain)
    audit_repository.add(make_event(7))
    report = verify_chain(chain, anchor=anchor)
    assert report.status == "verified" and report.anchor["status"] == "matched"


def test_anchor_detects_tail_truncation(chain):
    anchor = make_anchor(chain)
    sql(chain, "DELETE FROM audit_events WHERE rowid > 3")
    report = verify_chain(chain, anchor=anchor)
    assert report.status == "broken"
    assert report.anchor["status"] == "truncated"
    assert "ANCHOR_TRUNCATED" in codes(report)


def test_anchor_detects_rechained_rewrite(chain):
    anchor = make_anchor(chain)
    sql(chain, "UPDATE audit_events SET metadata = '{\"forged\": true}' WHERE rowid = 2")
    rechain(chain, 2)
    report = verify_chain(chain, anchor=anchor)
    assert report.status == "broken"
    assert report.anchor["status"] == "mismatch"
    assert "ANCHOR_MISMATCH" in codes(report)


@pytest.mark.parametrize("anchor", [
    {}, {"count": 5}, {"head_hash": "a" * 64}, {"count": -1, "head_hash": "a" * 64},
    {"count": "5", "head_hash": "a" * 64}, {"count": 5, "head_hash": "short"}, "text", None,
])
def test_malformed_anchor_is_rejected_not_ignored(chain, anchor):
    if anchor is None:
        assert verify_chain(chain, anchor=None).anchor["status"] == "not_provided"
        return
    with pytest.raises(ValueError):
        verify_chain(chain, anchor=anchor)


# --- failure ----------------------------------------------------------------

def test_missing_database_raises_not_clean(tmp_path):
    with pytest.raises(sqlite3.Error):
        verify_chain(tmp_path / "missing.db")


def test_missing_table_raises_not_clean(tmp_path):
    path = tmp_path / "other.db"
    sql(path, "CREATE TABLE unrelated (x TEXT)")
    with pytest.raises(sqlite3.Error):
        verify_chain(path)


def test_verification_never_modifies_database(chain):
    before = open(chain, "rb").read()
    verify_chain(chain)
    assert open(chain, "rb").read() == before


def test_corrupt_hash_column_type_is_reported_as_broken(chain):
    sql(chain, "UPDATE audit_events SET entry_hash = 12345 WHERE rowid = 2")
    report = verify_chain(chain)
    assert report.status == "broken"
    assert codes(report) & {"MALFORMED_ROW", "ENTRY_HASH_MISMATCH"}


def test_null_metadata_cannot_be_inserted_but_bad_json_is_malformed(chain):
    sql(chain, "UPDATE audit_events SET metadata = 'not json' WHERE rowid = 2")
    assert verify_chain(chain).status == "broken"


# --- legacy (pre-chain) databases ------------------------------------------

LEGACY_TABLE = """
    CREATE TABLE audit_events (
        event_id TEXT PRIMARY KEY NOT NULL, request_id TEXT NOT NULL,
        event_type TEXT NOT NULL, timestamp TEXT NOT NULL, metadata TEXT NOT NULL)
"""


def legacy_db(path, rows=2):
    sql(path, LEGACY_TABLE)
    for index in range(rows):
        sql(path, "INSERT INTO audit_events VALUES (?, 'req-001', 'tool_call_received',"
                  " '2026-11-02T12:00:00+00:00', '{}')", (f"legacy-{index}",))


def test_legacy_database_without_hash_columns_is_unchained_not_verified(tmp_path):
    path = tmp_path / "legacy.db"
    legacy_db(path)
    report = verify_chain(path)
    assert report.status == "unchained"
    assert "UNCHAINED_ROWS" in codes(report)
    assert report.checked == 0


def test_repository_upgrades_legacy_database_in_place_and_keeps_old_rows(tmp_path):
    path = tmp_path / "legacy.db"
    legacy_db(path)
    repository = AuditRepository(path)
    repository.add(make_event(5))
    report = verify_chain(path)
    assert report.status == "unchained"  # legacy prefix is never counted as verified
    assert report.checked == 1 and report.count == 3
    assert len(repository.get_by_request_id("req-001")) == 3


def test_unchained_row_after_chained_rows_is_broken(chain):
    sql(chain, "UPDATE audit_events SET prev_hash = NULL, entry_hash = NULL WHERE rowid = 4")
    report = verify_chain(chain)
    assert report.status == "broken"
    assert "HASH_MISSING_IN_CHAIN" in codes(report)
