# Docker Deployment and Verification

On the `almira` branch, startup also validates policy generation manifests.
For changes to policy/scope configuration, follow the offline activation steps in
[policy-version.md](policy-version.md); restarting only one service is insufficient.

This guide covers the read-only README demo on the `prototype_v1` branch. The demo starts the Gateway and Executor, runs the real Agent (Gemini by default) through the permit flow, and verifies SQLite persistence across service restarts.

## 1. Check prerequisites

Install Git, Python 3.11, and Docker with the Compose plugin. The installed Compose version must support `up --wait` and `--wait-timeout`. On macOS, start Docker Desktop. On Windows, run the Bash commands below in a WSL 2 distribution with Docker Desktop integration enabled. On Linux, start Docker Engine.

```bash
git --version
python3.11 --version
docker compose version
docker info --format '{{.OSType}}'
```

The last command should print `linux`. The first build needs access to the base image and Python package indexes. The host-side demo runner uses only the Python standard library. Application dependencies are installed in the images, and the mock Agent requires no model API key.

## 2. Verify a clean deployment

Clone the branch into a new directory and run the demo from the repository root.

```bash
git clone --branch prototype_v1 --single-branch https://github.com/CankayaUniversity/ceng-407-408-2026-2027-A-Secure-Execution-and-Auditing-Platform-for-Turkish-Language-Coding-Agents.git secure-coding-agent
cd secure-coding-agent
docker compose --profile demo config --quiet
python3.11 scripts/run_demo.py
```

The runner creates a uniquely named `secure-demo-...` Compose project with fresh named volumes. Docker assigns an available loopback port to the Gateway. A successful run exits with status 0 and prints the following status messages in Turkish.

### Real models (required)

The Supervisor and the Agent always ask real models over the API; the fixed `ReadmeDemoSupervisor`, the
`SUPERVISOR_PROVIDER=fixture` choice and the Agent's `--llm-mode mock` were removed, and
`docker-compose.gemini.yml` is now part of `docker-compose.yml`. Prepare a local `.env` from
`.env.example` with `GEMINI_API_KEY` before `docker compose up` or `python scripts/run_demo.py`.
By default the Agent uses Gemini's OpenAI-compatible endpoint with the same key; the egress proxy
lets the Agent reach only that host (`LLM_EGRESS_ALLOW` changes it, together with `LLM_BASE_URL` and
`LLM_MODEL`).

Gateway receives the read-only `/run/secrets/gemini.env` mount and Agent the same file as
`/run/secrets/llm.env`. The Executor receives no API key. Set
`GEMINI_ENV_FILE` to another host file path if needed, or `GEMINI_MODEL` to an
explicit available model; default is `gemini-3.1-flash-lite`. Missing credentials
or an unknown provider fail startup. Provider errors yield REVIEW, not execution.
The Agent waits up to 150 seconds for the Gateway in every mode (Supervisor
plus a person's approval). API availability and quotas can make the live demo
fail independently of deterministic tests.

```text
Temiz Compose projesi secure-demo-<id>
Gateway, Executor ve LLM çıkış proxy'si hazır.
Permit, görev anahtarı, ağ, mount ve cgroup kontrolleri geçti.
İmzalı okuma, maskeleme, audit ve graph bağlantıları doğrulandı.
Restart sonrası graph ve nonce kayıtları duruyor. Log kontrolü geçti.
```

| Check | Expected result |
| --- | --- |
| Service startup | `keygen` generates the signing keys and exits successfully. The Gateway and Executor pass their health checks. |
| Permit enforcement | A well-formed README read sent to the Executor's `/execute` endpoint from inside its container returns HTTP `403` when the permit is omitted. The equivalent read succeeds with a permit signed by the Gateway. |
| Container isolation | The Agent cannot reach the Executor port directly and has no workspace mount. The Agent has no direct external IPv4 route, and the egress proxy refuses a host outside its list. The runner also checks the Executor's external IPv4 access, filesystem mounts, Docker socket access, and CPU, memory, and process limits. |
| Task key | The Gateway refuses a call with a wrong `X-Task-Key` (HTTP `403`, `TASK_KEY_INVALID`). The Agent's own read uses the key that `keygen` wrote for `task-demo-001`. |
| Provenance and nonce persistence | The runner reads the `DERIVED_FROM` and `EXPOSED_TO_AGENT` edges for the tool result. After restarting the Gateway and Executor, it verifies that those edges and the consumed nonce count are unchanged. |
| Redaction and logs | The Agent receives `API_KEY=[REDACTED]` in place of the synthetic secret. The runner checks the Agent output and Docker logs for the unredacted test value and the private key header. |

By default, the runner removes the demo project and its volumes after a successful run. It preserves a failed deployment for inspection and prints its project name.

## 3. Inspect the services and SQLite records

Use `--keep` to retain the demo resources after verification.

```bash
python3.11 scripts/run_demo.py --keep
```

Replace the example value of `PROJECT` with the project name printed by the runner. Set `DEMO_GATEWAY_PORT=0` to match the runner's Compose configuration.

```bash
PROJECT='secure-demo-<id>'
export DEMO_GATEWAY_PORT=0
docker compose -p "$PROJECT" --profile demo ps -a
```

Expect `keygen` to show `Exited (0)` and both `gateway` and `executor` to show `healthy`. The Agent runs as a one-off container and is removed after completion.

The Gateway initializes the provenance graph during startup and stores it in SQLite. The Executor keeps a separate SQLite ledger of consumed permit nonces.

| Data | Service | Container path | Named volume |
| --- | --- | --- | --- |
| Audit events | `gateway` | `/app/data/audit.db` | `audit_data` |
| Provenance graph | `gateway` | `/app/data/audit-provenance.db` | `audit_data` |
| Consumed permit nonces | `executor` | `/app/state/nonce.db` | `executor_state` |

Query the graph from inside the Gateway using a read-only SQLite connection. A single successful demo run produces one `DERIVED_FROM` edge and one `EXPOSED_TO_AGENT` edge.

```bash
docker compose -p "$PROJECT" --profile demo exec -T gateway python -c '
import sqlite3
from contextlib import closing

with closing(sqlite3.connect("file:/app/data/audit-provenance.db?mode=ro", uri=True)) as db:
    for edge_type, count in db.execute(
        "SELECT edge_type, COUNT(*) FROM provenance_edges GROUP BY edge_type ORDER BY edge_type"
    ):
        print(edge_type, count)
'
```

The Executor listens on the internal Compose network. It mounts the public verification key read-only through `verifier_keys`. The Gateway mounts the private signing key and the task secret read-only through `issuer_keys`.

The Agent is only on `agent_gateway`, which is an internal network: it can reach the Gateway and nothing outside. For a real model, it goes through `llm_egress`, a small HTTPS CONNECT proxy (`docker/egress_proxy.py`). The proxy opens a tunnel only to the hosts in `LLM_EGRESS_ALLOW` (default `generativelanguage.googleapis.com:443`) and logs each decision. The Gateway uses its own `gateway_egress` network for the published port and the Supervisor's model.

`keygen` also writes the Gateway's task secret (`issuer_keys/task_secret`) and the key of the demo task (`agent_keys/task.key`). The Agent mounts only `agent_keys` and sends the key in the `X-Task-Key` header. To give a key for another task, run `python -m secure_agent.gateway.task_keys --secret-file <secret> <task_id>` where the secret is.

## 4. Troubleshoot and clean up

If the runner fails during startup, set `PROJECT` to the printed project name and inspect the same deployment.

```bash
docker compose -p "$PROJECT" --profile demo ps -a
docker compose -p "$PROJECT" --profile demo logs --no-color --tail=50 keygen executor gateway
```

An `Exited (1)` status on `keygen` indicates that key initialization failed. Once `keygen` completes, inspect the Executor and Gateway logs for startup errors. For a build failure, run `docker compose -p "$PROJECT" --profile demo build` directly to see the build output.

Remove the demo project and its volumes when inspection is complete.

```bash
docker compose -p "$PROJECT" --profile demo down --volumes
```

The `--volumes` flag deletes the demo's SQLite databases and generated keys. To stop and remove the containers while preserving those records, run `down` without that flag.
