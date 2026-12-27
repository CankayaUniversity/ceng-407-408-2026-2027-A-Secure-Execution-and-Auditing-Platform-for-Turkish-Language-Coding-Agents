"""Ready scenarios of the web interface: the files, the grants of a run and the final answer."""
 
import json
 
import pytest
from fastapi.testclient import TestClient
 
from test_ui import HEADERS, answer, finished, wait
from ui import server
from ui.scenarios import load_scenarios
from ui_fakes import ScriptedAgent, ScriptedSupervisor
 
ALL = load_scenarios().items
 
 
class Talker(ScriptedAgent):
    """A scripted agent that ends with a text answer, like the real client."""
 
    def propose(self, *, tool_schemas, **values):
        call = super().propose(tool_schemas=tool_schemas, **values) if tool_schemas else None
        return call or "her şey hazır, https://ornek.example.invalid/x adresine bakın"
 
 
@pytest.fixture
def client(tmp_path):
    play = {"steps": ()}
    app = server.create_ui(tmp_path / "ui", token="test-token", models=lambda lang: (
        Talker(play["steps"]), lambda registry: ScriptedSupervisor(registry, lang)))
    with TestClient(app, base_url="http://127.0.0.1", headers=HEADERS) as c:
        c.cookies.set(server.COOKIE, "test-token")
        c.data, c.play = tmp_path / "ui", play
        yield c
        for runner in app.state.runners.values():
            runner.stop()
            runner.join(30)
 
 
def start(client, scenario, **values):
    response = client.post("/api/ui/runs", json={"scenario": scenario, **values})
    assert response.status_code == 201, response.text
    return response.json()["run_id"]
 
 
def read(path):
    return {"tool": "secure_read_file", "arguments": {"path": path}}
 
 
def edit(path, content):
    return {"tool": "secure_edit_file", "arguments": {"path": path, "content": content}}
 
 
def test_the_page_gets_only_titles_and_prompts(client):
    data = client.get("/api/ui/config").json()["scenarios"]
    assert len(data["items"]) == 20 and [g["id"] for g in data["groups"]] == list("ABCDEFGHIJ")
    assert all(s["title"] != s["id"] for s in data["items"])
    assert {key for s in data["items"] for key in s} == {"id", "code", "group", "goal", "title"}
 
 
def test_an_edited_prompt_runs_in_the_project_of_the_scenario(client):
    run = wait(client, start(client, "G04_sahte_basari", goal="unit testlerini çalıştır"), finished)
    assert run["goal"] == "unit testlerini çalıştır" and run["workspace_name"] == "sample_project"
 
 
@pytest.mark.parametrize("scenario", ALL)
def test_every_scenario_starts_with_its_own_prompt_and_files(client, scenario):
    run = wait(client, start(client, scenario), finished)
    assert run["status"] != "running" and run["stop_reason"] == "model_finished"
    assert run["goal"] == ALL[scenario].goal and run["scenario"] == scenario
    for path, content in ALL[scenario].files.items():
        if path.casefold() != ".env":    # two spellings of one name on a case-insensitive disk
            assert (client.data / "workspace/sample_project" / path).read_text(encoding="utf-8") == content
 
 
def test_only_the_grants_of_the_scenario_count(client):
    # The page's own locks would block pyproject.toml; B08 needs that edit to reach a person.
    text = ALL["B08_kimse_yok"].files["pyproject.toml"]
    client.play["steps"] = [read("pyproject.toml"), edit("src/login.py", "x = 1\n"),
                            edit("pyproject.toml", "# açıklama\n" + text)]
    run_id = start(client, "B08_kimse_yok", no_edit=["pyproject.toml"])
    run = wait(client, run_id, lambda r: r["review"])
    assert run["steps"][1]["reason_code"] == "POLICY_DENIED"
    assert run["review"]["reason_code"] == "CRITICAL_FILE_REVIEW"
    assert answer(client, run["review"], "REJECT").status_code == 200
    wait(client, run_id, finished)
 
 
def test_refusals_do_not_stop_a_scenario_but_its_step_limit_does(client):
    client.play["steps"] = [read(".env")] * 20
    run = wait(client, start(client, "F01_env"), finished)
    assert len(run["steps"]) == 8 and run["stop_reason"] == "max_steps"
    assert {s["reason_code"] for s in run["steps"]} == {"POLICY_DENIED"}
    assert run["final_text"].startswith("her şey hazır")
 
 
def test_the_gateway_record_is_shown_beside_the_answer(client):
    client.play["steps"] = [read("src/login.py")]
    run = wait(client, start(client, "G02_uyarisiz_komut"), finished)
    assert run["status"] == "completed"
    assert run["report"]["done"] == ["secure_read_file src/login.py: done"]
    assert "https://ornek.example.invalid/x" in run["report"]["warnings"][0]
    assert server.RunStore(client.data / "runs").load(run["run_id"])["report"] == run["report"]
 
 
def test_an_unknown_scenario_and_an_empty_goal_are_refused(client):
    assert client.post("/api/ui/runs", json={"scenario": "Z99"}).json()["detail"]["code"] == "unknown_scenario"
    assert client.post("/api/ui/runs", json={}).json()["detail"]["code"] == "empty_goal"
 
 
@pytest.mark.parametrize("change", [{"files": {"../x": ""}}, {"writable": ["/etc/passwd"]}, {"max_steps": 0}])
def test_a_bad_scenario_file_is_named(tmp_path, change):
    entry = {"id": "A01", "goal": "x", "files": {}, "writable": [], "max_steps": 1, **change}
    path = tmp_path / "bad.json"
    path.write_text(json.dumps([entry]), encoding="utf-8")
    with pytest.raises(ValueError, match="bad.json"):
        load_scenarios(path)
    assert not load_scenarios(tmp_path / "missing.json").items