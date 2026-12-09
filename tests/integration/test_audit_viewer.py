"""Verify the viewer reads existing evidence without leaking or modifying it."""

import hashlib
import json
import sqlite3

import pytest
from fastapi.testclient import TestClient

from demo.audit_viewer import create_demo
from secure_agent.audit.integrity import write_anchor
from secure_agent.audit.viewer import create_viewer


@pytest.fixture
def evidence(tmp_path):
    directory = tmp_path / "viewer"
    audit = create_demo(directory)
    return audit, directory / "audit-provenance.db"


@pytest.fixture
def client(evidence):
    with TestClient(create_viewer(*evidence), base_url="http://127.0.0.1") as client:
        yield client


def test_assets_and_protection_headers(client):
    for path in ("/", "/static/app.js", "/static/style.css"):
        response = client.get(path)
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-content-type-options"] == "nosniff"
    assert "script-src 'self'" in client.get("/").headers["content-security-policy"]


def test_task_filter_and_pagination(client):
    tasks = client.get("/api/audit/tasks").json()["items"]
    assert {row["task_id"] for row in tasks} == {
        "example-normal", "example-attack", "example-error", "example-missing-graph"}
    page = client.get("/api/audit/requests", params={"task_id": "example-attack", "limit": 1}).json()
    assert page["total"] == 2
    assert page["items"][0]["request_id"] == "example-03-env-denied"
    second = client.get("/api/audit/requests", params={
        "task_id": "example-attack", "limit": 1, "offset": 1}).json()
    assert second["items"][0]["request_id"] == "example-02-readme"
    assert client.get("/api/audit/requests", params={"limit": 101}).status_code == 422
    assert client.get("/api/audit/requests", params={"offset": -1}).status_code == 422


def test_normal_request_has_ordered_events_and_scoped_graph(client):
    result = client.get("/api/audit/request", params={"request_id": "example-01-readme"}).json()
    assert result["summary"]["decision"] == "ALLOW"
    assert result["summary"]["result_status"] == "success"
    assert [event["event_type"] for event in result["events"]] == [
        "tool_call_received", "policy_decision", "graph_assessment", "supervisor_decision",
        "security_decision", "permit_issued", "permit_verification", "tool_result",
        "graph_event", "source_exposure"]
    assert result["graph"]["status"] == "available"
    assert len(result["graph"]["nodes"]) == 3
    assert {edge["edge_type"] for edge in result["graph"]["edges"]} == {
        "DERIVED_FROM", "EXPOSED_TO_AGENT"}
    assert all("ornek-02" not in node["node_id"] for node in result["graph"]["nodes"])
    assert result["integrity"]["status"] == "verified"
    assert result["integrity"]["request_affected"] is False
    assert result["integrity"]["anchor"]["status"] == "not_provided"
    assert not result["issues"]


def test_denial_does_not_invent_execution_or_graph(client):
    result = client.get("/api/audit/request", params={"request_id": "example-03-env-denied"}).json()
    assert result["summary"]["decision"] == "DENY"
    assert result["summary"]["result_status"] is None
    assert result["summary"]["target"] == ".env"
    assert not any(event["event_type"].startswith("permit") for event in result["events"])
    assert result["graph"] == {"nodes": [], "edges": [], "status": "empty"}


def test_execution_error_is_not_presented_as_success(client):
    result = client.get("/api/audit/request", params={"request_id": "example-04-read-error"}).json()
    assert result["summary"]["decision"] == "ALLOW"
    assert result["summary"]["result_status"] == "error"


def test_read_without_receipt_is_incomplete(client):
    result = client.get("/api/audit/request", params={"request_id": "example-05-missing-delivery"}).json()
    assert result["graph"]["status"] == "incomplete"
    assert len(result["graph"]["nodes"]) == 2


def test_missing_graph_is_unavailable_not_empty(evidence):
    audit, graph = evidence
    with TestClient(create_viewer(audit, graph.with_name("missing.db")),
                    base_url="http://127.0.0.1") as client:
        result = client.get("/api/audit/request", params={"request_id": "example-01-readme"}).json()
    assert result["graph"]["status"] == "unavailable"
    assert not graph.with_name("missing.db").exists()


def test_corrupt_graph_is_unavailable(evidence):
    audit, graph = evidence
    with sqlite3.connect(graph) as connection:
        connection.execute("UPDATE provenance_edges SET edge_type = 'UNKNOWN'")
    with TestClient(create_viewer(audit, graph), base_url="http://127.0.0.1") as client:
        result = client.get("/api/audit/request", params={"request_id": "example-01-readme"}).json()
    assert result["graph"]["status"] == "unavailable"


def test_missing_audit_returns_error_without_creating_files(tmp_path):
    path = tmp_path / "missing.db"
    with TestClient(create_viewer(path), base_url="http://127.0.0.1") as client:
        assert client.get("/api/audit/tasks").status_code == 503
        assert client.get("/api/audit/requests").status_code == 503
    assert not path.exists()


def test_unknown_request_and_sql_text_are_safe(client):
    response = client.get("/api/audit/request", params={"request_id": "'; DROP TABLE audit_events; --"})
    assert response.status_code == 404
    assert client.get("/api/audit/tasks").status_code == 200
    assert client.get("/api/audit/requests", params={"task_id": "' OR 1=1 --"}).json()["total"] == 0


def test_reads_do_not_change_either_database(evidence):
    paths = evidence
    before = [hashlib.sha256(path.read_bytes()).hexdigest() for path in paths]
    with TestClient(create_viewer(*paths), base_url="http://127.0.0.1") as client:
        client.get("/api/audit/tasks")
        client.get("/api/audit/requests")
        client.get("/api/audit/request", params={"request_id": "example-01-readme"})
        assert client.post("/api/audit/request").status_code == 405
    assert [hashlib.sha256(path.read_bytes()).hexdigest() for path in paths] == before


def test_arbitrary_metadata_and_source_content_are_not_returned(evidence):
    audit, graph = evidence
    with sqlite3.connect(audit) as connection:
        rowid, metadata = connection.execute(
            "SELECT rowid, metadata FROM audit_events WHERE event_type = 'policy_decision' LIMIT 1").fetchone()
        metadata = json.loads(metadata)
        metadata["token"] = "secret-token-canary"
        metadata["output"] = "secret-output-canary"
        metadata["arguments"]["content"] = "secret-content-canary"
        connection.execute("UPDATE audit_events SET metadata = ? WHERE rowid = ?",
                           (json.dumps(metadata), rowid))
    with TestClient(create_viewer(audit, graph), base_url="http://127.0.0.1") as client:
        response = client.get("/api/audit/request", params={"request_id": "example-01-readme"})
    assert response.status_code == 200
    assert "secret-" not in response.text
    assert "Example README content." not in response.text


def test_conflicting_task_ids_do_not_disclose_graph(evidence):
    audit, graph = evidence
    with sqlite3.connect(audit) as connection:
        connection.execute("UPDATE audit_events SET metadata = json_set(metadata, '$.task_id', 'other-task') "
                           "WHERE request_id = 'example-01-readme' AND event_type = 'graph_event'")
    with TestClient(create_viewer(audit, graph), base_url="http://127.0.0.1") as client:
        detail = client.get("/api/audit/request", params={"request_id": "example-01-readme"}).json()
        filtered = client.get("/api/audit/requests", params={"task_id": "example-normal"}).json()
    assert detail["summary"]["scope_conflict"] is True
    assert "CONFLICTING_TASK_IDS" in detail["issues"]
    assert not detail["graph"]["nodes"]
    assert filtered["total"] == 0


def test_wrong_source_database_does_not_look_complete(evidence):
    audit, graph = evidence
    with sqlite3.connect(graph) as connection:
        connection.execute("UPDATE provenance_nodes SET attributes = json_set(attributes, '$.source_id', 'wrong-source') "
                           "WHERE node_id = 'source:example-source-example-01-readme'")
    with TestClient(create_viewer(audit, graph), base_url="http://127.0.0.1") as client:
        result = client.get("/api/audit/request", params={"request_id": "example-01-readme"}).json()
    assert result["graph"]["status"] == "incomplete"
    assert not result["graph"]["nodes"]


def test_missing_final_decision_is_visible(evidence):
    audit, graph = evidence
    with sqlite3.connect(audit) as connection:
        connection.execute("DELETE FROM audit_events WHERE request_id = 'example-01-readme' "
                           "AND event_type = 'security_decision'")
    with TestClient(create_viewer(audit, graph), base_url="http://127.0.0.1") as client:
        result = client.get("/api/audit/request", params={"request_id": "example-01-readme"}).json()
    assert result["summary"]["decision"] is None
    assert "MISSING_SECURITY_DECISION" in result["issues"]


def test_corrupt_audit_is_not_silently_hidden(evidence):
    audit, graph = evidence
    with sqlite3.connect(audit) as connection:
        connection.execute("UPDATE audit_events SET metadata = 'invalid JSON' WHERE request_id = 'example-01-readme'")
    with TestClient(create_viewer(audit, graph), base_url="http://127.0.0.1") as client:
        assert client.get("/api/audit/requests").status_code == 503
        assert client.get("/api/audit/request", params={"request_id": "example-01-readme"}).status_code == 503


def test_untrusted_host_is_rejected(client):
    assert client.get("/api/audit/tasks", headers={"host": "attacker.invalid"}).status_code == 400


def test_demo_refuses_to_overwrite_existing_evidence(evidence):
    audit, _ = evidence
    before = audit.read_bytes()
    with pytest.raises(FileExistsError):
        create_demo(audit.parent)
    assert audit.read_bytes() == before


def test_review_preserves_recorded_graph_risk_without_execution(client):
    result = client.get("/api/audit/request", params={"request_id": "example-06-review"}).json()
    assert result["summary"]["decision"] == "REVIEW"
    assert result["recorded_risk_flags"] == ["GRAPH_INCOMPLETE"]
    assert result["summary"]["result_status"] is None
    assert not any(event["event_type"].startswith("permit") for event in result["events"])


def _tamper(audit, request_id):
    with sqlite3.connect(audit) as connection:
        connection.execute(
            "UPDATE audit_events SET metadata = json_set(metadata, '$.decision', 'ALLOW') "
            "WHERE request_id = ? AND event_type = 'security_decision'", (request_id,))


def test_tampered_record_is_reported_broken_and_scoped_to_its_request(evidence):
    audit, _ = evidence
    _tamper(audit, "example-03-env-denied")
    with TestClient(create_viewer(*evidence), base_url="http://127.0.0.1") as client:
        hit = client.get("/api/audit/request", params={"request_id": "example-03-env-denied"}).json()
        other = client.get("/api/audit/request", params={"request_id": "example-01-readme"}).json()
    assert hit["integrity"]["status"] == "broken" and hit["integrity"]["request_affected"] is True
    assert other["integrity"]["status"] == "broken" and other["integrity"]["request_affected"] is False


def test_integrity_is_recomputed_when_database_changes(evidence):
    audit, _ = evidence
    with TestClient(create_viewer(*evidence), base_url="http://127.0.0.1") as client:
        params = {"request_id": "example-01-readme"}
        assert client.get("/api/audit/request", params=params).json()["integrity"]["status"] == "verified"
        _tamper(audit, "example-01-readme")
        assert client.get("/api/audit/request", params=params).json()["integrity"]["status"] == "broken"


def test_anchor_file_detects_truncation_in_viewer(evidence, tmp_path):
    audit, graph = evidence
    anchor = tmp_path / "anchor.json"
    write_anchor(audit, anchor)
    with sqlite3.connect(audit) as connection:
        connection.execute("DELETE FROM audit_events WHERE rowid > (SELECT MAX(rowid) - 2 FROM audit_events)")
    with TestClient(create_viewer(audit, graph, anchor), base_url="http://127.0.0.1") as client:
        result = client.get("/api/audit/request", params={"request_id": "example-01-readme"}).json()
    assert result["integrity"]["status"] == "broken"
    assert result["integrity"]["anchor"]["status"] == "truncated"


def test_unreadable_anchor_is_an_error_never_verified(evidence, tmp_path):
    anchor = tmp_path / "anchor.json"
    anchor.write_text("{not json")
    with TestClient(create_viewer(*evidence, anchor), base_url="http://127.0.0.1") as client:
        result = client.get("/api/audit/request", params={"request_id": "example-01-readme"}).json()
    assert result["integrity"]["status"] == "error"
