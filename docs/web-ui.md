# Web interface

A local page in Turkish and English for the Gateway lane `version_8` (Prototype 2). It shows each step of the agent, the checks it passed, and the requests that need a human decision.

## Start

```bash
python3.11 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt PyYAML
.venv/bin/python -m ui
```

Python 3.11 or newer is required. Both modes need `GEMINI_API_KEY` (environment or `.env`); without it the page does not start.

Open the link printed in the terminal. The link holds a random token, so the page does not work without it. Change the language and theme under **Ayarlar / Settings**.

| Mode | Command | Agent and Supervisor model | Files |
| --- | --- | --- | --- |
| Demo | `python -m ui` | Real models: the agent (Gemini by default, or `LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY`) and the real `Supervisor` with Gemini from `GEMINI_API_KEY` (second opinion on). | A fresh copy of `demo/ui_project` for every task |
| Live | `python -m ui --workspace PATH` | The agent model from `LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY`, and the real `Supervisor` with Gemini from `GEMINI_API_KEY` | **The real folder is changed** |

In both modes Policy (Casbin, critical files, your locks), the Graph Inspector, Masking, the `TurkishDetector`, the Gate rules of `version_8`, the approval store, the signed permit with decision evidence and the Executor (strict mode) are the project's real code.

Running tests needs Docker and the image `secure-agent-unit-tests:local`:

```bash
docker build -f docker/test-runner.Dockerfile -t secure-agent-unit-tests:local .
```

Without them the test step ends with "Execution failed." and nothing runs.

## The live line

Above the step list, one step is drawn as a request that travels through its checks. The stations and their order are those of the `version_8` lane for that tool, so a read (permit first, then the text is checked) looks different from an edit (checked first, then the permit).

- Green passed, amber cut lines or flagged a risk, brown means a person is asked, a red square stopped the request. Stations after a stop stay empty and the line to them is dashed. "gerekmedi / not needed" means the lane did not use that station for this step.
- A station changes only for an audit event of the step. Checks take milliseconds, so the page plays them one after another; a station that is really still working or waiting for a person holds the request.
- Refusals of the Gateway's own edit rules (for example a Python syntax error) show as a **Gateway** station at the place where they happened.
- Masking has no audit event of its own, so it has no station.
- Lines that were cut from a file are shown crossed out. The server masks secrets in them first, and the agent never gets them. Tasks saved before this feature show only the number of lines.
- During a task the line follows the newest step. Clicking a step in the list plays that step again. With reduced motion turned on in the system, nothing moves.

The code is in `ui/static/lane.js`; `tests/unit/test_ui_i18n.py` checks its order against `gateway/versions.py`.

## Ready scenarios

**Senaryolar / Scenarios** in the sidebar opens the 62 user threat scenarios in ten groups. Picking one writes its prompt into the task box; **Gönder / Send** starts it. An edited prompt still runs in the scenario's project.

| File | Content |
| --- | --- |
| `demo/scenarios/versions/kullanici_tehditleri.json` | Prompts, files put into the project, write grants and step limits. Replace it to update the scenarios. |
| `demo/scenarios/ui_catalog.json` | Group and scenario titles for the page |
| `docs/scenarios/kullanici-tehditleri.md` | The description of all scenarios; not shown on the page |

- Each run starts from a fresh copy of `demo/sample_project` with the scenario's files, also in live mode. Only the scenario's own files are in scope; the locks under **Kullanıcı tercihleri** are not used.
- The agent and the Supervisor are the real models, so results can differ between runs.
- Refused calls do not stop a scenario; its step limit does.
- G03 needs an early answer sent to the API by hand, which the page does not do. For B08, leave the question unanswered.

## FAQ and glossary

**SSS ve sözlük / FAQ and glossary** in the sidebar opens a searchable list of the platform's terms (Gateway, Policy, Graph Inspector, Detector, Masking, Supervisor, Permit Issuer, permit, Executor, test sandbox, human approval, audit log, prompt injection) and common questions, in Turkish and English. The texts live in `ui/static/faq.js`; nothing is sent to a model.

**Audit kaydını aç / Open audit log** opens the audit page at `/audit`, filtered to the task, in the same design and language as the panel: the same sidebar and cards, a task filter and search, and every request as a readable record. Each stored event is one line on a rail (when, which component, what it did), with the waiting time between lines; a line opens to every field the reader returns, in words and with the stored code beside it. Below the rail are the source that was read (Graph) and whether the records are intact in the hash chain. **PDF kaydet / Save as PDF** downloads the record as a PDF file with every line open (`ui/static/pdf.js` draws the pages in the browser, without the print dialog); the raw JSON is a link at the bottom. Both pages share `ui/static/base.js` (helpers, dialogs, FAQ, event labels); the page reads the existing read-only `/api/audit/*` endpoints.

## How it connects

- `ui/runner.py` builds, for each task, a `TaskRegistry`, a `PolicyEngine`, an `Executor` and a `VersionedGateway("version_8")`, and sends each call to the Gateway function `execute_tool`. There is no second way to the Executor.
- The page learns what happened from the audit events the Gateway writes (policy, graph, Detector, Supervisor, person, permit). It adds no hook inside the lane.
- A question for a person goes to the Gateway's `ApprovalStore` in `data/ui/approvals.db`. The page answers it as approver `web-ui`; `python -m secure_agent.gateway.approval --db data/ui/approvals.db` can answer the same question from a terminal. Right before a change runs, the Gate checks again that the approval is still valid.
- A 403 goes back to the agent as a denied result. Three denied calls in a row stop the task, except in a ready scenario. The final answer goes through the Gateway's answer check, and the page shows the Gateway's own list of what was done beside it.
- `ui/server.py` serves the page and these endpoints:

| Endpoint | Use |
| --- | --- |
| `GET /api/ui/config` | Mode, workspace, default locks and ready scenarios |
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

- Reads and listings get their permit before the Supervisor looks, as `version_8` defines (see `docs/architecture.md`, 14.2).
- The Detector is the rule and lexicon based `TurkishDetector`, not a trained classifier.
- The server listens on 127.0.0.1 only and runs one task at a time. It is not part of Docker Compose yet.
