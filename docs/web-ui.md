# Web interface

A local page in Turkish and English for the Gateway lane `version_8` (Prototype 2). It shows each step of the agent, the checks it passed, and the requests that need a human decision.

## Start

```bash
python3.11 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt PyYAML
.venv/bin/python -m ui
```

Python 3.11 or newer is required.

Open the link printed in the terminal. The link holds a random token, so the page does not work without it. Change the language and theme under **Ayarlar / Settings**.

| Mode | Command | Agent and Supervisor model | Files |
| --- | --- | --- | --- |
| Demo | `python -m ui` or `python -m demo.scenarios ui` | Scripted, offline. The agent's steps are in `demo/scenarios/demo_agent.py`. The Supervisor is the Gateway's demo fixture (`gateway/demo_supervisor.py`); it keeps lines the Detector only marked and is unsure about code that starts a shell. | A fresh copy of `demo/scenarios/ui_project` for every task |
| Live, your files | `python -m ui --live` | A real agent model and the real `Supervisor` with Gemini (see below) | A copy of the files you choose in the page; the originals do not change |
| Live, a folder | `python -m ui --workspace PATH` | The same models | **The real folder is changed** |

### Live mode on your own files

1. Copy `.env.example` to `.env` and write your `GEMINI_API_KEY` there.
2. Run `python -m ui --live` and open the link.
3. Press **+**, then **Dosya seç / Choose files** or **Klasör seç / Choose a folder**.
4. Write a task and send it.

With only `GEMINI_API_KEY` the agent uses Gemini too, through its OpenAI-compatible address, with `LLM_MODEL` or else the Supervisor's model. Set `LLM_BASE_URL`, `LLM_MODEL` and `LLM_API_KEY` to use another agent model, for example a local one. Values come from the environment first, then from `.env`. If the agent model does not answer in 30 seconds (`LLM_TIMEOUT_SECONDS`), the page asks it again, at most twice. If it fails, the terminal shows the HTTP status.

- The browser sends file names and text to the local server, never a path. Every task gets a new copy in `data/ui/files`; the page shows where. Copies stay there until you delete them.
- UTF-8 text files only, at most 300 files, 1 MB per file and 10 MB in total. `.env*` and `.git` are never copied; `node_modules`, `.venv` and caches are skipped.
- The content of the files the agent reads goes to the agent model, and the checked parts go to Gemini. Do not choose files with real secrets.

In every mode Policy (Casbin, critical files, your locks), the Graph Inspector, Masking, the `TurkishDetector`, the Gate rules of `version_8`, the approval store, the signed permit with decision evidence and the Executor (strict mode) are the project's real code.

Running tests needs Docker and the image `secure-agent-unit-tests:local`:

```bash
docker build -f docker/test-runner.Dockerfile -t secure-agent-unit-tests:local .
```

Without them the test step ends with "Execution failed." and nothing runs.

## FAQ and glossary

**SSS ve sözlük / FAQ and glossary** in the sidebar opens a searchable list of the platform's terms (Gateway, Policy, Graph Inspector, Detector, Masking, Supervisor, Permit Issuer, permit, Executor, test sandbox, human approval, audit log, prompt injection) and common questions, in Turkish and English. Where these terms appear on the page they are underlined with dots: hover for a short note, click to open the entry. The texts live in `ui/static/faq.js`; nothing is sent to a model.

**Audit kaydını aç / Open audit log** opens the audit page at `/audit`, filtered to the task, in the same design and language as the panel: the same sidebar and cards, a task filter and search, every request with its final decision, the order of its events, its source relations (Graph) and whether its records are intact in the hash chain, and a JSON download of the request. Both pages share `ui/static/base.js` (helpers, dialogs, FAQ, event labels); the page reads the existing read-only `/api/audit/*` endpoints.

## How it connects

- `ui/runner.py` builds, for each task, a `TaskRegistry`, a `PolicyEngine`, an `Executor` and a `VersionedGateway("version_8")`, and sends each call to the Gateway function `execute_tool`. There is no second way to the Executor.
- The page learns what happened from the audit events the Gateway writes (policy, graph, Detector, Supervisor, person, permit). It adds no hook inside the lane.
- A question for a person goes to the Gateway's `ApprovalStore` in `data/ui/approvals.db`. The page answers it as approver `web-ui`; `python -m secure_agent.gateway.approval --db data/ui/approvals.db` can answer the same question from a terminal. Right before a change runs, the Gate checks again that the approval is still valid.
- A 403 goes back to the agent as a denied result. Three denied calls in a row stop the task.
- `ui/chosen_files.py` checks the names and sizes of the chosen files and writes the copy.
- `ui/server.py` serves the page and these endpoints:

| Endpoint | Use |
| --- | --- |
| `GET /api/ui/config` | Mode, workspace and default locks |
| `GET /api/ui/runs`, `POST /api/ui/runs` | List tasks, start a task |
| `GET /api/ui/runs/{id}` | Current state, including an open review |
| `POST /api/ui/runs/{id}/stop` | Stop; an open review is rejected |
| `POST /api/ui/reviews/{id}` | `APPROVE` or `REJECT`; the id is the call's `request_id` |
| `GET /api/ui/runs/{id}/audit` | Audit events of the task |
| `GET /audit` | Detailed audit page (all tasks, one request at a time) |
| `GET /api/ui/audit/integrity` | Status of the audit hash chain |

Finished tasks are kept in `data/ui/runs`, with the code shown on the page. `data/` is not in Git.

## Differences from the first drawings

- There is no plan or percentage, because the agent proposes one call at a time and the number of steps is not known.
- Checks are shown for each step, because every call has its own checks and its own permit.
- A task with a rejected step ends as "Partially completed".
- **Reject** is the main button. Approving code with marked lines, or after a hostile source was read, needs a second confirmation. The server checks this too.
- Removing a default lock shows a warning. `.git` and `.env` are always locked.

## Limits

- While a person is asked about an edit, the page shows the agent's text. Lines hidden from the agent appear there as the marker; the Gateway puts the real lines back before it writes.
- Reads and listings get their permit before the Supervisor looks, as `version_8` defines (see `docs/architecture.md`, 14.2).
- The Detector is the rule and lexicon based `TurkishDetector`, not a trained classifier.
- The server listens on 127.0.0.1 only and runs one task at a time. It is not part of Docker Compose yet.
