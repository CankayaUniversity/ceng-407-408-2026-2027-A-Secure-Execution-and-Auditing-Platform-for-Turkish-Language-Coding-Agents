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


def test_page_uses_only_known_keys():
    keys = _texts()["tr"].keys()
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    used = set(re.findall(r'data-[tp]="(\w+)"', html)) | set(re.findall(r'\bt\("(\w+)"[,)]', script))
    assert used and used <= keys
    assert "innerHTML" not in script
