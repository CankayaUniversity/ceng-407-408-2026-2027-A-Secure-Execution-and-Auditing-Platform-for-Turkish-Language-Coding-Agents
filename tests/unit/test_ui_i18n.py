"""Both interface languages must cover the same texts and every reason code."""

import json
import re
from pathlib import Path

from secure_agent.security.supervision import codes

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


def test_every_outbound_reason_code_is_translated():
    keys = _texts()["tr"]
    inbound = {"SUPERVISOR_LINES_CLEAN", "SUPERVISOR_LINES_KEPT", "SUPERVISOR_LINES_CUT",
               "SUPERVISOR_LINE_LLM_ERROR", "SUPERVISOR_LINE_INPUT_TOO_LARGE",
               "SUPERVISOR_LINE_INVALID_RESPONSE"}
    values = {v for k, v in vars(codes).items() if k.isupper() and isinstance(v, str)}
    assert {"c_" + code for code in values - inbound} <= keys.keys()


def test_page_uses_only_known_keys():
    keys = _texts()["tr"].keys()
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    used = set(re.findall(r'data-[tp]="(\w+)"', html)) | set(re.findall(r'\bt\("(\w+)"[,)]', script))
    assert used and used <= keys
    assert "innerHTML" not in script
