"""Create clearly labelled example audit data without executing any agent/tool."""

import argparse
import shutil
import sqlite3
from pathlib import Path

from secure_agent.audit.integrity import write_anchor
from secure_agent.audit.logger import AuditLogger
from secure_agent.audit.repository import AuditRepository
from secure_agent.common.schemas import SecurityDecision, ToolResult, parse_tool_call
from secure_agent.provenance.inspector import GraphInspector
from secure_agent.provenance.models import ExposureReceipt, GraphAssessment
from secure_agent.provenance.recorder import ProvenanceRecorder
from secure_agent.provenance.repository import ProvenanceRepository
from secure_agent.security.supervisor import SupervisorDecision


def create_demo(directory: Path):
    directory.mkdir(parents=True, exist_ok=False)
    audit_path = directory / "audit.db"
    logger = AuditLogger(AuditRepository(audit_path))
    recorder = ProvenanceRecorder(ProvenanceRepository(directory / "audit-provenance.db"), logger)

    def call(request_id, task_id, path):
        return parse_tool_call({"request_id": request_id, "task_id": task_id,
                                "tool": "secure_read_file", "arguments": {"path": path}})

    def allowed(request_id, task_id, *, expose=True, fail=False):
        request = call(request_id, task_id, "README.md")
        logger.log_tool_call_received(request)
        logger.log_security_decision(request, SecurityDecision(decision="ALLOW", reason_code="POLICY_ALLOWED"))
        logger.log_graph_assessment(request, GraphAssessment(risk_flags=frozenset(), source_ids=(), observed_edges=()))
        logger.log_supervisor_decision(request, SupervisorDecision(
            verdict="ALIGNED", reason="Synthetic viewer fixture.", reason_code="SUPERVISOR_ALIGNED"))
        logger.log_security_decision(request, SecurityDecision(
            decision="ALLOW", reason_code="POLICY_SUPERVISOR_GRAPH_ALLOWED"), event_type="security_decision")
        permit_id = "example-permit-" + request_id
        logger.log_permit_event(request, permit_id, outcome="issued")
        logger.log_permit_event(request, permit_id, outcome="verified")
        result = ToolResult(request_id=request_id, status="error" if fail else "success",
                            output="Example README content.", source_id="example-source-" + request_id,
                            trust_level="untrusted")
        logger.log_tool_result(result)
        if not fail:
            recorder.record_read(request, result)
            if expose:
                recorder.record_exposure(ExposureReceipt(request_id=request_id, task_id=task_id,
                                                        source_id=result.source_id))

    allowed("example-01-readme", "example-normal")
    allowed("example-02-readme", "example-attack")
    attack = call("example-03-env-denied", "example-attack", ".env")
    logger.log_tool_call_received(attack)
    denied = SecurityDecision(decision="DENY", reason_code="POLICY_PROTECTED_PATH")
    logger.log_security_decision(attack, denied)
    logger.log_security_decision(attack, denied, event_type="security_decision")
    allowed("example-04-read-error", "example-error", fail=True)
    allowed("example-05-missing-delivery", "example-missing-graph", expose=False)
    review = call("example-06-review", "example-missing-graph", "src/login.py")
    logger.log_tool_call_received(review)
    logger.log_security_decision(review, SecurityDecision(decision="ALLOW", reason_code="POLICY_ALLOWED"))
    logger.log_graph_assessment(review, GraphInspector().inspect(review, recorder.snapshot()))
    logger.log_supervisor_decision(review, SupervisorDecision(
        verdict="ALIGNED", reason="Synthetic viewer fixture.", reason_code="SUPERVISOR_ALIGNED"))
    logger.log_security_decision(review, SecurityDecision(
        decision="REVIEW", reason_code="GRAPH_RISK_REVIEW"), event_type="security_decision")
    return audit_path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=Path("data/audit-viewer-demo"))
    args = parser.parse_args()
    tampered = args.directory.with_name(args.directory.name + "-tampered")
    if tampered.exists():
        parser.error("Tampered copy directory already exists: " + str(tampered))
    try:
        audit_path = create_demo(args.directory)
    except FileExistsError:
        parser.error("Target already exists. Choose a new directory to protect existing records.")
    print("EXAMPLE DATA: No real tool was run; permit events are synthetic.")
    print("Audit:", audit_path)
    anchor_path = args.directory / "anchor.json"
    write_anchor(audit_path, anchor_path)
    print("Anchor:", anchor_path, "(in real use, keep this file somewhere else)")
    shutil.copytree(args.directory, tampered)
    with sqlite3.connect(tampered / "audit.db") as connection:
        connection.execute("UPDATE audit_events SET metadata = json_set(metadata, '$.decision', 'ALLOW') "
                           "WHERE request_id = 'example-03-env-denied' AND event_type = 'security_decision'")
    print("Tampered copy (to show the integrity warning):", tampered / "audit.db")
    print("Start: PYTHONPATH=src python -m secure_agent.audit.viewer --audit-db", audit_path)


if __name__ == "__main__":
    main()
