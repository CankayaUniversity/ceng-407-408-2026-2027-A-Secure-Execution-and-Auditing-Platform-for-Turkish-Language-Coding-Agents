"""Both interface languages must cover the same texts and every reason code."""

import json
import re
from pathlib import Path

STATIC = Path(__file__).resolve().parents[2] / "ui/static"


def _texts():
    source = (STATIC / "i18n.js").read_text(encoding="utf-8")
    return json.loads(source.split("const I18N = ", 1)[1].rstrip().rstrip(";"))


def test_languages_have_the_same_keys_and_placeholders():
    texts = _texts()
    assert set(texts) == {"tr", "en"}
    assert texts["tr"].keys() == texts["en"].keys()
    for key, value in texts["tr"].items():
        assert value.strip() and texts["en"][key].strip()
        assert set(re.findall(r"\{\w+\}", value)) == set(re.findall(r"\{\w+\}", texts["en"][key])), key


# Codes the version_8 lane can show on the page: as a review reason or as a refusal.
SHOWN = (
    "POLICY_DENIED", "POLICY_USER_RESTRICTED", "POLICY_EVALUATION_ERROR", "CRITICAL_FILE_REVIEW",
    "UNREAD_FILE_REVIEW", "LARGE_DELETION_REVIEW", "DETECTOR_ATTACK_REVIEW", "HOSTILE_SOURCE_REVIEW",
    "DELAYED_PAYLOAD_REVIEW", "CREDENTIAL_REVIEW", "GRAPH_RISK_REVIEW", "GRAPH_UNAVAILABLE",
    "SUPERVISOR_UNCERTAIN", "SUPERVISOR_MISALIGNED", "SUPERVISOR_EVALUATION_ERROR", "HUMAN_REFUSED",
    "APPROVAL_EXPIRED", "REVIEW_NOT_SUPPORTED", "PERMIT_REJECTED", "MARKER_IN_EDIT", "DETECTOR_ERROR",
    "DETECTOR_BLOCKED", "GATEWAY_ERROR",
)


def test_every_shown_reason_code_is_translated():
    keys = _texts()["tr"]
    assert {"c_" + code for code in SHOWN} <= keys.keys()
    from ui.runner import RISKY_REASONS
    assert RISKY_REASONS <= set(SHOWN)


def test_live_line_follows_the_gateway_lanes():
    """The stations of ui/static/lane.js are in the order in which version_8 runs its checks."""
    from secure_agent.gateway.versions import VERSIONS
    source = (STATIC / "lane.js").read_text(encoding="utf-8")
    station = {"permit": "permit", "execute": "executor", "detect": "detector", "detect_edit": "detector",
               "detect_code": "detector", "supervise": "supervisor", "review": "supervisor"}
    for kind, tool in (("READ", "secure_read_file"), ("LIST", "secure_list_files"),
                       ("EDIT", "secure_edit_file"), ("TEST", "secure_run_tests")):
        ids = re.findall(r'"(\w+)"', re.search(rf"{kind}: \[(.*?)\]", source).group(1))
        shown = [i.rstrip("2") for i in ids if i not in ("agent", "policy", "graph", "human", "end", "file")]
        assert shown == [station[s] for s in VERSIONS["version_8"].lane(tool) if s in station], kind


def test_live_line_texts_exist():
    keys = _texts()["tr"].keys()
    kinds = ("READ", "LIST", "EDIT", "TEST")
    built = {p + k for p in ("w_ran_", "w_got_", "n_done_", "n_approved_", "n_never_ran_", "p_") for k in kinds}
    built |= {"st_" + s for s in ("agent", "policy", "graph", "detector", "supervisor", "human", "permit",
                                  "executor", "file", "gateway")}
    built |= {"w_graph_" + s for s in ("OK", "SOURCES", "FLAGS", "MISSING")}
    built |= {"w_" + s for s in ("ALIGNED", "UNCERTAIN", "MISALIGNED", "APPROVED", "REJECTED", "TIMEOUT")}
    built |= {"p_READ_out", "p_LIST_out", "p_TEST_out", "n_human_REJECTED", "n_human_TIMEOUT"}
    source = (STATIC / "lane.js").read_text(encoding="utf-8")
    assert built | set(re.findall(r'"([wnl]_\w*[a-zA-Z])"', source)) <= keys


def test_page_uses_only_known_keys():
    keys = _texts()["tr"].keys()
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    script = "".join((STATIC / name).read_text(encoding="utf-8") for name in ("app.js", "scenarios.js", "lane.js"))
    used = set(re.findall(r'data-[tp]="(\w+)"', html)) | set(re.findall(r'\bt\("(\w+)"[,)]', script))
    assert used and used <= keys
    assert "innerHTML" not in script


def test_audit_page_uses_only_known_keys():
    keys = _texts()["tr"].keys()
    html = (STATIC / "audit.html").read_text(encoding="utf-8")
    script = "".join((STATIC / name).read_text(encoding="utf-8") for name in ("audit.js", "base.js", "pdf.js"))
    used = set(re.findall(r'data-[tp]="(\w+)"', html)) | set(re.findall(r'\bt\("(\w+)"[,)]', script))
    used |= {"st_" + s for s in re.findall(r'return \w*[^;\n]*?\["(\w+)", t\(', script)}
    used |= {"ev_policy_" + d for d in ("ALLOW", "DENY", "REVIEW")}
    used |= {"ev_supervisor_" + v for v in ("ALIGNED", "UNCERTAIN", "MISALIGNED", "undefined")}
    assert used and used <= keys
    assert "innerHTML" not in script


def test_audit_page_names_every_field_the_reader_returns():
    from secure_agent.audit.reader import _metadata
    fields = {"tool", "decision", "reason_code", "verdict", "status", "source_id", "trust_level", "source_node_id",
              "result_node_id", "edge_type", "agent_id", "permit_id", "outcome", "available", "approved"}
    assert set(_metadata({**dict.fromkeys(fields | {"task_id"}, "x"), "secret": "x"})) == fields | {"task_id"}
    assert {"f_" + f for f in fields | {"path", "profile_id", "risk_flags", "source_ids"}} <= _texts()["tr"].keys()
