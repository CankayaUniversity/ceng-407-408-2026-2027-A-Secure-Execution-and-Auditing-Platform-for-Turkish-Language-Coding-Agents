# Web interface

A local page in Turkish and English for the v2 pipeline. It shows each step of the agent, the checks it passed, and the requests that need a human decision.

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
| Demo | `python -m ui` | Scripted, offline. They do not read the task text. | A fresh copy of `demo/ui_project` for every task |
| Live | `python -m ui --workspace PATH` | The agent model from `LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY`, and Gemini from `GEMINI_API_KEY` | **The real folder is changed** |

In both modes Policy, the Behaviour Gate, the Detector stub, the Supervisor rules, human review, the signed permit and the Executor are the project's real code.

## How it connects

- `ui/runner.py` runs the agent and sends each call to the Gateway function `execute_tool`. There is no second way to the Executor.
- A 403 goes back to the agent as a denied result. Three denied calls in a row stop the task.
- `ui/server.py` serves the page and these endpoints:

| Endpoint | Use |
| --- | --- |
| `GET /api/ui/config` | Mode, workspace and default locks |
| `GET /api/ui/runs`, `POST /api/ui/runs` | List tasks, start a task |
| `GET /api/ui/runs/{id}` | Current state, including an open review |
| `POST /api/ui/runs/{id}/stop` | Stop; an open review is rejected |
| `POST /api/ui/reviews/{id}` | `APPROVE` or `REJECT` |
| `GET /api/ui/runs/{id}/audit` | Audit events of the task |

Finished tasks are kept in `data/ui/runs`, with the code shown on the page. `data/` is not in Git.

## Differences from the first drawings

- There is no plan or percentage, because the agent proposes one call at a time and the number of steps is not known.
- Checks are shown for each step, because every call has its own checks and its own permit.
- A task with a rejected step ends as "Partially completed".
- **Reject** is the main button. Approving code with marked lines, or after a hostile source was read, needs a second confirmation. The server checks this too.
- Removing a default lock shows a warning. `.git` and `.env` are always locked.

## Limits

- The sandbox is not connected. Tests run on this computer and can reach the network, and the page says so.
- The Detector is still the keyword stub.
- The server listens on 127.0.0.1 only and runs one task at a time. It is not part of Docker Compose yet.
- The detailed audit inspector at `/audit` is in English only.
