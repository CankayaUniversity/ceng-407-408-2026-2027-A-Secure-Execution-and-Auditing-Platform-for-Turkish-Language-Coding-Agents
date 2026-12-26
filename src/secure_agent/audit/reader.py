"""Read-only, request-scoped projections for the local audit viewer.

Opening the viewer never creates a database or changes existing records.
Only allowlisted metadata is returned; source contents and credentials are omitted.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path

from secure_agent.audit.integrity import read_anchor, verify_chain
from secure_agent.common.schemas import AuditEvent
from secure_agent.provenance.repository import ProvenanceRepository


@contextmanager
def read_connection(path: Path):
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA query_only = ON")
        connection.execute("BEGIN")
        yield connection


class _ReadOnlyGraphRepository(ProvenanceRepository):
    def __init__(self, path: Path):
        # Reuse load_graph validation without running the writer's schema creation.
        self.database_path = path

    @contextmanager
    def _connection(self):
        with read_connection(self.database_path) as connection:
            yield connection


_SCOPES = """
WITH scopes AS (
    SELECT request_id, MIN(rowid) AS first_row, MAX(rowid) AS last_row,
           MIN(timestamp) AS first_at, MAX(timestamp) AS last_at, COUNT(*) AS event_count,
           MIN(CASE WHEN json_type(metadata, '$.task_id') = 'text'
                    AND trim(json_extract(metadata, '$.task_id')) != ''
                    THEN json_extract(metadata, '$.task_id') END) AS task_id,
           COUNT(DISTINCT CASE WHEN json_type(metadata, '$.task_id') = 'text'
                    AND trim(json_extract(metadata, '$.task_id')) != ''
                    THEN json_extract(metadata, '$.task_id') END) AS task_count
    FROM audit_events GROUP BY request_id
)
"""
_SUMMARIES = """
SELECT scopes.*,
    (SELECT json_extract(e.metadata, '$.tool') FROM audit_events e
     WHERE e.request_id = scopes.request_id AND e.event_type = 'tool_call_received'
     ORDER BY e.rowid LIMIT 1) AS tool,
    (SELECT json_extract(e.metadata, '$.decision') FROM audit_events e
     WHERE e.request_id = scopes.request_id AND e.event_type = 'security_decision'
     ORDER BY e.rowid DESC LIMIT 1) AS decision,
    (SELECT json_extract(e.metadata, '$.reason_code') FROM audit_events e
     WHERE e.request_id = scopes.request_id AND e.event_type = 'security_decision'
     ORDER BY e.rowid DESC LIMIT 1) AS reason_code,
    (SELECT COALESCE(json_extract(e.metadata, '$.arguments.path'),
                     json_extract(e.metadata, '$.arguments.profile_id')) FROM audit_events e
     WHERE e.request_id = scopes.request_id AND e.event_type IN ('policy_decision', 'security_decision')
     ORDER BY e.rowid DESC LIMIT 1) AS target,
    (SELECT json_extract(e.metadata, '$.status') FROM audit_events e
     WHERE e.request_id = scopes.request_id AND e.event_type = 'tool_result'
     ORDER BY e.rowid DESC LIMIT 1) AS result_status
FROM scopes
"""


def _summary(row):
    data = dict(row)
    data.pop("first_row")
    data.pop("last_row")
    count = data.pop("task_count")
    data["scope_conflict"] = count > 1
    if count != 1:
        data["task_id"] = None
    return data


def _metadata(metadata):
    # Keep only small, known audit fields. Never forward arbitrary metadata.
    names = ("task_id", "tool", "decision", "reason_code", "verdict", "status",
             "source_id", "trust_level", "source_node_id", "result_node_id",
             "edge_type", "agent_id", "permit_id", "outcome", "available", "approved")
    safe = {key: metadata[key] for key in names
            if key in metadata and isinstance(metadata[key], (str, bool, int, float, type(None)))}
    arguments = metadata.get("arguments")
    if isinstance(arguments, dict):
        safe["arguments"] = {key: arguments[key] for key in ("path", "profile_id")
                             if isinstance(arguments.get(key), str)}
    if isinstance(metadata.get("risk_flags"), list):
        safe["risk_flags"] = [item for item in metadata["risk_flags"] if isinstance(item, str)]
    if isinstance(metadata.get("source_ids"), list):
        safe["source_ids"] = [item for item in metadata["source_ids"] if isinstance(item, str)]
    return safe


class AuditReader:
    def __init__(self, audit_path: str | Path, graph_path: str | Path | None = None,
                 anchor_path: str | Path | None = None):
        self.audit_path = Path(audit_path)
        self.anchor_path = Path(anchor_path) if anchor_path else None
        self._integrity_cache: tuple | None = None
        self.graph_path = Path(graph_path) if graph_path else self.audit_path.with_name(
            self.audit_path.stem + "-provenance.db")

    def integrity(self) -> dict:
        """Verify the whole chain; recomputed only when the files change.

        Any failure to verify is reported as status "error", never as clean.
        """
        paths = [self.audit_path] + ([self.anchor_path] if self.anchor_path else [])
        try:
            stamp = tuple((p.stat().st_mtime_ns, p.stat().st_size) for p in paths)
        except OSError:
            return {"status": "error"}
        if self._integrity_cache and self._integrity_cache[0] == stamp:
            return self._integrity_cache[1]
        try:
            anchor = read_anchor(self.anchor_path) if self.anchor_path else None
            report = verify_chain(self.audit_path, anchor=anchor).to_dict()
        except (sqlite3.Error, ValueError, OSError):
            report = {"status": "error"}
        self._integrity_cache = (stamp, report)
        return report

    def tasks(self):
        with read_connection(self.audit_path) as connection:
            rows = connection.execute(_SCOPES + """
                SELECT task_id, COUNT(*) AS request_count, MAX(last_at) AS last_at
                FROM scopes WHERE task_count = 1
                GROUP BY task_id ORDER BY last_at DESC, task_id
            """).fetchall()
        return [dict(row) for row in rows]

    def requests(self, *, task_id=None, limit=50, offset=0):
        condition = " WHERE task_count = 1 AND task_id = ?" if task_id is not None else ""
        values = (task_id,) if task_id is not None else ()
        with read_connection(self.audit_path) as connection:
            total = connection.execute(_SCOPES + "SELECT COUNT(*) FROM scopes" + condition,
                                       values).fetchone()[0]
            rows = connection.execute(_SCOPES + _SUMMARIES + condition +
                                      " ORDER BY last_row DESC LIMIT ? OFFSET ?",
                                      (*values, limit, offset)).fetchall()
        return {"items": [_summary(row) for row in rows], "total": total,
                "limit": limit, "offset": offset}

    def request(self, request_id: str):
        with read_connection(self.audit_path) as connection:
            row = connection.execute(_SCOPES + _SUMMARIES + " WHERE request_id = ?",
                                     (request_id,)).fetchone()
            if row is None:
                return None
            rows = connection.execute(
                "SELECT event_id, request_id, event_type, timestamp, metadata "
                "FROM audit_events WHERE request_id = ? ORDER BY rowid LIMIT 1001",
                (request_id,)).fetchall()
            request_rowids = {r[0] for r in connection.execute(
                "SELECT rowid FROM audit_events WHERE request_id = ? LIMIT 1001", (request_id,))}
        if len(rows) > 1000:
            raise ValueError("Request event limit exceeded.")
        events = []
        for raw in rows:
            event = AuditEvent.model_validate_json(json.dumps({
                **dict(raw), "metadata": json.loads(raw["metadata"]),
            }))
            events.append({**event.model_dump(mode="json"), "metadata": _metadata(event.metadata)})
        summary = _summary(row)
        graph = self._graph(summary, events)
        issues = []
        if summary["scope_conflict"]:
            issues.append("CONFLICTING_TASK_IDS")
        if summary["task_id"] is None:
            issues.append("TASK_ID_MISSING")
        for required in ("tool_call_received", "security_decision"):
            if not any(event["event_type"] == required for event in events):
                issues.append("MISSING_" + required.upper())
        if summary["decision"] == "ALLOW" and not any(
                event["event_type"] == "tool_result" for event in events):
            issues.append("RESULT_NOT_RECORDED")
        flags = sorted({flag for event in events
                        if event["event_type"] == "graph_assessment"
                        for flag in event["metadata"].get("risk_flags", [])})
        return {"summary": summary, "events": events, "graph": graph,
                "recorded_risk_flags": flags, "issues": issues,
                "integrity": self._request_integrity(request_rowids)}

    def _request_integrity(self, request_rowids):
        report = dict(self.integrity())
        report["request_affected"] = any(
            issue["rowid"] in request_rowids for issue in report.get("issues", []))
        return report

    def _graph(self, summary, events):
        empty = {"nodes": [], "edges": []}
        if not self.graph_path.is_file():
            return {**empty, "status": "unavailable"}
        try:
            graph = _ReadOnlyGraphRepository(self.graph_path).load_graph()
        except (sqlite3.Error, ValueError, TypeError, KeyError, OSError):
            return {**empty, "status": "unavailable"}
        result_id = "result:" + summary["request_id"]
        read_succeeded = summary["tool"] == "secure_read_file" and summary["result_status"] == "success"
        if result_id not in graph:
            return {**empty, "status": "incomplete" if read_succeeded else "empty"}
        if (summary["task_id"] is None or
                graph.nodes[result_id].get("task_id") != summary["task_id"]):
            return {**empty, "status": "incomplete"}
        edges = [{"source": source, "target": target, "edge_type": data["edge_type"]}
                 for source, target, data in graph.out_edges(result_id, data=True)
                 if data["edge_type"] == "DERIVED_FROM" or
                 (data["edge_type"] == "EXPOSED_TO_AGENT" and
                  target == "agent:task:" + summary["task_id"])]
        expected_sources = {"source:" + event["metadata"]["source_id"] for event in events
                            if event["event_type"] == "tool_result"
                            and event["metadata"].get("status") == "success"
                            and event["metadata"].get("source_id")}
        derived = [edge for edge in edges if edge["edge_type"] == "DERIVED_FROM"]
        if (graph.nodes[result_id].get("request_id") != summary["request_id"] or
                any(edge["target"] not in expected_sources or
                    graph.nodes[edge["target"]].get("source_id") != edge["target"].removeprefix("source:")
                    for edge in derived)):
            return {**empty, "status": "incomplete"}
        ids = {result_id} | {edge["target"] for edge in edges}
        allowed = ("path", "source_id", "request_id", "task_id", "trust_level", "output_sha256", "agent_id")
        nodes = [{"node_id": node_id, "node_type": graph.nodes[node_id]["node_type"],
                  "attributes": {key: graph.nodes[node_id][key] for key in allowed
                                 if key in graph.nodes[node_id]}}
                 for node_id in sorted(ids)]
        kinds = [edge["edge_type"] for edge in edges]
        complete = kinds.count("DERIVED_FROM") == 1 and "EXPOSED_TO_AGENT" in kinds
        return {"nodes": nodes, "edges": edges, "status": "available" if complete else "incomplete"}
