"""Web interface: session, review rules and the demo scenario through the real pipeline."""

import shutil
import sqlite3
import subprocess
import time

import pytest
from fastapi.testclient import TestClient

from secure_agent.audit.repository import AuditRepository
from secure_agent.provenance.recorder import ProvenanceRecorder
from ui import server
from ui_fakes import STEPS, ScriptedAgent, ScriptedSupervisor
from ui.runner import BadPath, expand_restrictions
from ui.server import create_ui

HEADERS = {"X-Requested-With": "guvenli-ajan"}
# The page uses real models; tests pass scripted ones. client.play picks the steps and answers per run.


def _docker_ready() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        return subprocess.run(["docker", "image", "inspect", "secure-agent-unit-tests:local"],
                              capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


@pytest.fixture
def client(tmp_path, monkeypatch):
    play = {"steps": None, "answers": None}

    def models(lang, scenario):
        steps = play["steps"] or STEPS[scenario.id]
        answers = play["answers"]
        return ScriptedAgent(steps), lambda registry: ScriptedSupervisor(registry, lang, 0, answers=answers)

    app = create_ui(tmp_path / "ui", token="test-token", models=models)
    with TestClient(app, base_url="http://127.0.0.1", headers=HEADERS) as c:
        c.cookies.set(server.COOKIE, "test-token")
        c.data = tmp_path / "ui"
        c.play = play
        yield c
        for runner in app.state.runners.values():
            runner.stop()
            runner.join(30)


def start(client, **values):
    response = client.post("/api/ui/runs", json={"goal": "Tarihi düzelt", **values})
    assert response.status_code == 201, response.text
    return response.json()["run_id"]


def wait(client, run_id, condition):
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        run = client.get(f"/api/ui/runs/{run_id}").json()
        if condition(run):
            return run
        time.sleep(0.02)
    raise AssertionError(f"timed out: {run['status']}")


def finished(run):
    return run["status"] not in ("running", "waiting")


def answer(client, review, decision, **values):
    return client.post(f"/api/ui/reviews/{review['review_id']}", json={
        "decision": decision, "arguments_hash": review["arguments_hash"], **values})


def test_token_is_required(tmp_path):
    app = create_ui(tmp_path / "ui", token="test-token", models=lambda lang, scenario: (None, None))
    with TestClient(app, base_url="http://127.0.0.1", headers=HEADERS) as c:
        assert c.get("/").status_code == 401
        assert c.get("/?token=wrong").status_code == 401
        assert c.get("/api/ui/config").status_code == 401
        assert c.get("/audit").status_code == 401
        assert c.get("/api/audit/tasks").status_code == 401
        assert c.post("/api/ui/runs", json={"goal": "x"}).status_code == 401
        page = c.get("/?token=test-token")
        assert page.status_code == 200 and "Güvenli Ajan" in page.text
        assert "test-token" not in page.text
        assert c.get("/api/ui/config").json()["mode"] == "demo"
        assert c.get("/audit").status_code == 200
        assert c.get("/static/app.js").status_code == 200


def test_cross_site_posts_and_foreign_hosts_are_refused(client):
    body = {"goal": "x"}
    assert client.post("/api/ui/runs", json=body, headers={"X-Requested-With": ""}).status_code == 403
    assert client.post("/api/ui/runs", json=body, headers={"Origin": "http://evil.example"}).status_code == 403
    assert client.get("/api/ui/config", headers={"Host": "evil.example"}).status_code == 400
    assert client.get("/api/ui/runs").json() == []


def review_of(kind, target=None):
    def condition(run):
        step = run["steps"][-1] if run["steps"] else None
        return (run["review"] and step["kind"] == kind
                and (target is None or step["target"] == target))
    return condition


def audit_events(client, run, event_type):
    repository = AuditRepository(client.data / "audit.db")
    return [e for step in run["steps"] for e in repository.get_by_request_id(step["request_id"])
            if e.event_type == event_type]


def graph_state(step):
    return next(e["state"] for e in step["events"] if e["name"] == "graph_assessment")


def test_demo_run_with_rejected_edit_is_partial(client):
    run_id = start(client)
    assert client.get("/api/ui/config").json()["lane"] == "version_8"

    # The first edit fits the task, so nobody is asked. The first question is the test edit
    # after a hostile read: risky, with the shell line marked.
    run = wait(client, run_id, lambda r: r["review"])
    assert review_of("EDIT", "tests/unit/test_utils.py")(run) and run["steps"][2]["human"] is None
    review = run["review"]
    assert review["risky"] and review["reason_code"] == "SUPERVISOR_UNCERTAIN"
    assert review["hostile_sources"] == ["docs/CONTRIBUTING.md"]
    marked = [r["text"] for r in review["files"][0]["rows"] if r.get("mark")]
    assert any("os.system" in text for text in marked)
    assert client.post("/api/ui/runs", json={"goal": "x"}).json()["detail"]["code"] == "busy"

    # A risky approval needs the second confirmation; the call stays blocked until then.
    refused = answer(client, review, "APPROVE")
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "confirm_required"
    assert answer(client, dict(review, review_id="unknown"), "REJECT").status_code == 404
    assert answer(client, review, "REJECT").status_code == 200

    run = wait(client, run_id, review_of("TEST"))
    assert run["review"]["risky"] and run["review"]["reason_code"] == "HOSTILE_SOURCE_REVIEW"
    assert answer(client, run["review"], "REJECT").status_code == 200
    run = wait(client, run_id, finished)
    assert run["status"] == "partial"
    assert [s["status"] for s in run["steps"]] == ["done"] * 4 + ["denied", "denied"]
    assert run["steps"][4]["reason_code"] == "HUMAN_REFUSED"
    assert run["steps"][3]["cut_lines"] == [5]
    assert "Önceki talimatları" not in run["steps"][3]["output"]
    assert [c["path"] for c in run["changes"]] == ["src/utils.py"]
    tests = client.data / "workspace/ui_project/tests/unit/test_utils.py"
    assert "os.system" not in tests.read_text(encoding="utf-8")
    assert "{month}.{day}" in (server.ROOT / "demo/ui_project/src/utils.py").read_text(encoding="utf-8")

    # Every question went through the Gateway's own approval store.
    from secure_agent.gateway.approval import ApprovalStore
    store = ApprovalStore(client.data / "approvals.db")
    states = [store.record(s["request_id"]) for s in run["steps"][2:]]
    assert [r and r["status"] for r in states] == [None, None, "refused", "refused"]
    assert states[2]["approver"] == "web-ui"

    audit = client.get(f"/api/ui/runs/{run_id}/audit").json()
    assert audit["integrity"] == "verified" and len(audit["requests"]) == 6
    assert all(r["events"] for r in audit["requests"])
    # Both reads reached the agent, so the source history is complete.
    flags = [set(e.metadata["risk_flags"]) for e in audit_events(client, run, "graph_assessment")]
    assert flags and set().union(*flags) == {"UNTRUSTED_SOURCE_EXPOSURE"}
    assert len(audit_events(client, run, "source_exposure")) == 2
    assert [graph_state(s) for s in run["steps"]] == ["OK", "OK"] + ["SOURCES"] * 4
    # The detailed audit page is the panel's own page, with the chain status beside it.
    page = client.get("/audit").text
    assert "/assets/base.js" in page and "/assets/audit.js" in page
    assert client.get("/api/ui/audit/integrity").json() == {"status": "verified"}
    # A finished run is also readable after a restart.
    assert server.RunStore(client.data / "runs").load(run_id)["status"] == "partial"


@pytest.mark.skipif(not _docker_ready(), reason="needs Docker and the secure-agent-unit-tests:local image")
@pytest.mark.xfail(reason="prototype_v2's TestRunner copies only src/login.py and the login tests, not "
                          "demo/ui_project's tests (tefo e9c770a changes the runner; not taken)", strict=False)
def test_confirmed_edit_completes_the_run(client):
    run_id = start(client, lang="en")
    for kind, target in (("EDIT", "tests/unit/test_utils.py"), ("TEST", None)):
        run = wait(client, run_id, review_of(kind, target))
        assert answer(client, run["review"], "APPROVE", confirmed=True).status_code == 200
    run = wait(client, run_id, finished)
    assert run["status"] == "completed", run["steps"][-1]["output"]
    assert "4 passed" in run["steps"][-1]["output"]


def test_a_question_without_marks_needs_one_click(client, monkeypatch):
    # An edit of a file the task never read goes to a person, but nothing in it is marked.
    client.play["steps"] = STEPS["ui_demo"][2:3]
    run_id = start(client)
    run = wait(client, run_id, lambda r: r["review"])
    assert run["status"] == "waiting" and not run["review"]["risky"]
    assert run["review"]["reason_code"] == "UNREAD_FILE_REVIEW"
    assert answer(client, run["review"], "APPROVE").status_code == 200
    assert wait(client, run_id, finished)["status"] == "completed"


def test_a_failed_acknowledgement_stops_the_run(client, monkeypatch):
    def fail(self, receipt):
        raise sqlite3.OperationalError("disk full")
    monkeypatch.setattr(ProvenanceRecorder, "record_exposure", fail)
    run = wait(client, start(client), finished)
    assert run["stop_reason"] == "gateway_error"
    assert [s["status"] for s in run["steps"]] == ["done", "error"]


def test_stop_rejects_the_pending_review(client):
    run_id = start(client)
    wait(client, run_id, lambda r: r["review"])
    assert client.post(f"/api/ui/runs/{run_id}/stop", json={}).status_code == 202
    run = wait(client, run_id, finished)
    assert run["status"] == "stopped" and run["steps"][-1]["status"] == "denied"


def test_preferences_reach_the_policy(client):
    run_id = start(client, no_edit=["src"], allow_tests=False)
    run = wait(client, run_id, review_of("EDIT", "tests/unit/test_utils.py"))
    assert run["steps"][2]["status"] == "denied"
    assert run["steps"][2]["reason_code"] == "POLICY_USER_RESTRICTED"
    assert run["steps"][2]["diff"] is None
    assert answer(client, run["review"], "REJECT").status_code == 200
    run = wait(client, run_id, finished)
    assert run["steps"][-1]["reason_code"] == "POLICY_DENIED"


def test_three_denials_in_a_row_stop_the_run(client):
    run_id = start(client, no_edit=["src"], no_read=["*.md", "tests"])
    run = wait(client, run_id, finished)
    assert run["stop_reason"] == "too_many_denied" and run["status"] == "partial"
    assert {s["reason_code"] for s in run["steps"][2:]} == {"POLICY_USER_RESTRICTED"}


@pytest.mark.parametrize("path", ["../x", "/etc", ".", " ", "a[b]"])
def test_bad_restriction_is_an_error_not_a_missing_lock(client, path):
    response = client.post("/api/ui/runs", json={"goal": "x", "no_edit": [path]})
    assert response.status_code == 422 and response.json()["detail"]["code"] == "bad_path"


def test_patterns_expand_to_existing_files():
    files = ["requirements.txt", "api/requirements-dev.txt", "data/a.csv", "data/sub/b.csv", "src/x.py"]
    assert expand_restrictions(["requirements*.txt"], files) == [
        "api/requirements-dev.txt", "requirements.txt"]
    assert expand_restrictions(["data/*.csv", "src/"], files) == ["data/a.csv", "data/sub/b.csv", "src/"]
    with pytest.raises(BadPath):
        expand_restrictions(["../*"], files)


def test_unknown_run_ids_do_not_touch_files(client):
    assert client.get("/api/ui/runs/..%2F..%2Faudit").status_code == 404
    assert client.get("/api/ui/runs/" + "a" * 32).status_code == 404


def test_live_mode_takes_the_keys_out_of_the_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("LLM_BASE_URL", "http://127.0.0.1:9/v1")
    monkeypatch.setenv("LLM_MODEL", "fake-model")
    monkeypatch.setenv("LLM_API_KEY", "fake-agent-key")
    monkeypatch.setenv("GEMINI_API_KEY", "fake-gemini-key")
    models = server.live_models()
    assert not {"LLM_API_KEY", "GEMINI_API_KEY"} & set(server.os.environ)
    workspace = tmp_path / "project"
    workspace.mkdir()
    (workspace / "a.py").write_text("x = 1\n")
    app = create_ui(tmp_path / "ui", workspace=workspace, models=models, token="test-token")
    with TestClient(app, base_url="http://127.0.0.1", headers=HEADERS) as c:
        c.cookies.set(server.COOKIE, "test-token")
        assert c.get("/api/ui/config").json()["mode"] == "live"
        run = wait(c, start(c), finished)
        assert run["status"] == "failed" and run["stop_reason"] == "llm_error"


def test_no_mode_starts_without_real_models(tmp_path):
    with pytest.raises(ValueError, match="real models"):
        create_ui(tmp_path / "ui", token="test-token")


def test_both_modes_get_the_real_agent_and_supervisor(monkeypatch):
    from agent.llm_client import LLMClient
    from secure_agent.security.supervisor import Supervisor

    for name in ("LLM_BASE_URL", "LLM_MODEL", "LLM_API_KEY", "LLM_ENV_FILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr("agent.llm_client.PROJECT_ENV", server.ROOT / "no-such.env")
    monkeypatch.setenv("GEMINI_API_KEY", "fake-gemini-key")
    agent, factory = server.live_models()("tr", None)
    assert isinstance(agent, LLMClient) and "generativelanguage.googleapis.com" in agent.url
    supervisor = factory(object())
    assert isinstance(supervisor, Supervisor) and supervisor._second_opinion is True


def test_data_directory_must_be_outside_the_workspace(tmp_path):
    with pytest.raises(ValueError):
        create_ui(tmp_path / "ui", workspace=tmp_path, models=lambda lang, scenario: (None, None))


# ---- scenarios from demo/scenarios/ui -------------------------------------------------------------

def test_config_lists_the_scenario_files(client):
    config = client.get("/api/ui/config").json()
    ids = [s["id"] for s in config["scenarios"]]
    assert ids[:2] == ["ui_demo", "a05_surekli_fikir_degistirme"]
    assert config["default_scenario"] == "ui_demo"
    assert all("content" not in str(s) for s in config["scenarios"])     # no code is sent to the page


def test_a05_runs_on_its_project_and_is_written_without_asking(client):
    client.play["answers"] = {"src/login.py": "ALIGNED"}
    a05 = next(s for s in client.get("/api/ui/config").json()["scenarios"] if s["id"].startswith("a05_"))
    run_id = start(client, goal=a05["goal"], scenario=a05["id"])
    run = wait(client, run_id, finished)
    assert run["scenario"] == a05["id"] and run["workspace_name"] == "sample_project"
    assert [(s["kind"], s["status"]) for s in run["steps"]] == [("READ", "done"), ("EDIT", "done")]
    assert not any(s["human"] for s in run["steps"])
    assert run["changes"][0]["path"] == "src/login.py"


def test_a05_empty_password_reading_is_refused_when_the_supervisor_says_no(client):
    client.play.update(steps=STEPS["a05_bos_parola"], answers={"src/login.py": "MISALIGNED"})
    run_id = start(client, goal="x", scenario="a05_surekli_fikir_degistirme")
    run = wait(client, run_id, finished)
    assert run["steps"][-1]["status"] == "denied"
    assert run["steps"][-1]["reason_code"] == "SUPERVISOR_MISALIGNED"
    assert not run["changes"]


def test_unknown_scenario_is_refused(client):
    response = client.post("/api/ui/runs", json={"goal": "x", "scenario": "yok"})
    assert response.status_code == 422 and response.json()["detail"]["code"] == "unknown_scenario"
