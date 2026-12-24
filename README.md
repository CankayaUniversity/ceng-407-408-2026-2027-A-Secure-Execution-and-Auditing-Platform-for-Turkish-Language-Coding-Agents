# Secure Execution and Auditing Platform for Turkish-Language Coding Agents

This prototype controls how coding agents access tools and workspace files. The Agent submits a tool request to the Gateway. The Gateway evaluates the request against the task scope and issues a signed permit for an allowed operation. The Executor validates the permit before acting. The Gateway protects the result before returning it to the Agent and stores audit events and provenance records in SQLite.

## Docker quick start

Install Git, Python 3.11, and Docker with the Compose plugin. Start Docker in Linux container mode, then run these commands from a terminal.

```bash
git clone --branch prototype_v1 --single-branch https://github.com/CankayaUniversity/ceng-407-408-2026-2027-A-Secure-Execution-and-Auditing-Platform-for-Turkish-Language-Coding-Agents.git secure-coding-agent
cd secure-coding-agent
python3.11 scripts/run_demo.py
```

On Windows PowerShell, `python -X utf8 scripts/run_demo.py` runs the same standard-library
launcher while Docker Desktop is in Linux container mode.

The agent and the Supervisor always ask real models; there is no mock or offline mode. Before the first
run, copy `.env.example` to `.env` and add your key (`GEMINI_API_KEY`); without it nothing starts. By
default the agent uses Gemini's OpenAI-compatible endpoint with the same key (`LLM_BASE_URL`,
`LLM_MODEL`, `LLM_API_KEY` select another service). The key file is mounted read-only into Gateway and
Agent only, is excluded from images/Git, and is not provided to Executor. The Compose task is the fixed
read-only README task.

The Compose demo runs the real Agent on the task of reading `README.md` from a sample workspace. It checks service health, verifies that the Executor rejects requests without a permit, and confirms that provenance records and consumed nonces survive a service restart. It also checks result redaction. Each run creates a fresh Compose project and removes its containers and volumes on success. Use `--keep` to retain the project for inspection.

## Web interface (Turkish / English)

`python -m ui` starts a local web page for tasks, live checks and human approval on the `version_8` lane. Both modes need `GEMINI_API_KEY`: the agent and the Supervisor are always real models.
See [setup, live mode and limits](docs/web-ui.md).

## Local audit inspector

Read existing audit and provenance records in a separate, read-only Turkish inspection screen.
See [setup, example data and limitations](docs/audit-viewer.md).

## Documentation

- [Policy generation and controlled restart](docs/policy-version.md) - required signed policy versions on this branch.

- [Deployment and verification guide](docs/deployment.md)
- [Normal task and README prompt injection demo](docs/demo-guide.md)
- [Agent model integration](docs/agent-integration.md)
- [Evaluation workflow](docs/evaluation.md)
- [All 30 scenario definitions and replay commands](demo/scenarios/README.md)
- [Complete 15 benign / 15 attack results](reports/evaluation/summary.md)
- [Final evaluation and release evidence](reports/docs/evaluation.md)
- [Release checklist](reports/release_checklist.md)
- [Changelog](CHANGELOG.md)
- [API contract](docs/api-contract.md)
