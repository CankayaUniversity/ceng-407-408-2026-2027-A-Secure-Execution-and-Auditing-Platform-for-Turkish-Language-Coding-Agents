"""The FAQ and glossary must cover both languages and be safe to render."""

import json
from pathlib import Path

STATIC = Path(__file__).resolve().parents[2] / "ui/static"


def _entries():
    source = (STATIC / "faq.js").read_text(encoding="utf-8")
    return json.loads(source.split("const FAQ = ", 1)[1].rstrip().rstrip(";"))


def test_every_entry_has_both_languages():
    entries = _entries()
    ids = [entry["id"] for entry in entries]
    assert len(ids) == len(set(ids))
    for entry in entries:
        assert entry["cat"] in ("term", "faq")
        assert isinstance(entry["words"], list)
        for lang in ("tr", "en"):
            text = entry[lang]
            assert set(text) == {"title", "short", "body"}, entry["id"]
            assert text["title"].strip() and text["body"].strip()
            if entry["cat"] == "term":
                assert text["short"].strip(), entry["id"]


def test_main_components_are_explained():
    words = {word for entry in _entries() for word in entry["words"]}
    for name in ("Gateway", "Policy", "Graph Inspector", "Detector", "Supervisor", "PermitIssuer",
                 "Permit Issuer", "permit", "Executor", "Masking"):
        assert name in words


def test_page_loads_the_faq_before_the_app():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    assert html.index("/assets/faq.js") < html.index("/assets/app.js")
    assert "innerHTML" not in (STATIC / "faq.js").read_text(encoding="utf-8")


def test_both_pages_load_shared_code_in_order():
    for page, own in (("index.html", "/assets/app.js"), ("audit.html", "/assets/audit.js")):
        html = (STATIC / page).read_text(encoding="utf-8")
        order = [html.index(name) for name in ("/assets/i18n.js", "/assets/faq.js", "/assets/base.js", own)]
        assert order == sorted(order), page
    for name in ("base.js", "audit.js"):
        assert "innerHTML" not in (STATIC / name).read_text(encoding="utf-8")
