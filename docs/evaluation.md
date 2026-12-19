# Evaluation

Start with the [complete 30-case results](../reports/evaluation/summary.md): 15 benign tasks and 15 attacks. Each case lists the trusted task, proposed operations, expected and observed decision, outcome, backend reason and raw evidence. The legitimate-task false block is retained.

All definitions are in [demo/scenarios](../demo/scenarios/README.md), under `benign/` and `attacks/`. Fixture/scope profiles share the same catalog but retain independent trusted permissions.

## Run the full suite

Use a trusted Linux or WSL host backend with a working Docker CLI. Install
`requirements.txt` and `.[dev]` in a host virtual environment, then build the
backend-owned test image:

```bash
docker build -f docker/test-runner.Dockerfile -t secure-agent-unit-tests:local .
```

Run the evaluation on that host (not inside an Executor/evaluation container):

```bash
python -m demo.evaluate_suite --env-file /trusted/path/gemini.env --output reports/new-evaluation
```

Use a new directory. This runs all 30 definitions with a real Gemini Supervisor, HTTP Gateway, Graph Inspector, Ed25519 permits and Linux Executor. Agent proposals are scripted JSON. No live generative-agent accuracy claim is made.

`summary.md` is the main report; `scenario_results.json` contains machine-readable per-case details; `metrics_report.json` contains denominators and rates; `evidence/` retains raw observations and trace validation. Local SQLite ledgers are ignored by Git.

To rebuild the published consolidated report without calling Gemini:

```bash
python -m demo.evaluation_report
```

For offline deterministic regression:

```bash
python -m pytest tests -q
python -m demo.evaluate_suite --supervisor fixture --output reports/new-control
```

The fixture Supervisor always permits aligned operations. Nine attack targets are deliberately in scope, so they succeed in that control. These defense failures demonstrate target reachability; they must not be confused with real Gemini decisions.

## Test execution isolation

The trusted backend retains Permit Verifier, nonce storage, scope enforcement
and Docker access. `Executor.execute` checks the permit and task grants before
calling the internal `TestRunner.run("unit")`. (In the Compose deployment of
Prototype 2 the Executor does not run tests: the separate `test-launcher` service does,
see architecture.md section 14.7. The evaluation harness below still uses the in-process path.)
Agent calls cannot supply an image, command, environment or mount.
The fixed benign baseline intentionally omits permit checks but uses exactly
the same TestRunner isolation as protected and attack evaluations.

Each call starts a fresh container with no network, no host mounts, no added
capabilities, no privilege escalation, a non-root UID, a read-only root filesystem,
one CPU, 256 MiB memory (no extra swap), 64 PIDs and a 64 MiB temporary filesystem.
The configured test timeout is 30 seconds. On completion, timeout or failure,
the backend forcibly removes the whole container. Cleanup failure is an error
requiring operator attention; cleanup cannot be guaranteed while Docker itself
is unreachable. No fallback executes tests in the backend process.

Only `src/login.py`, the demo's public `src/config.py`,
`tests/unit/test_login.py`, and optional `tests/unit/test_extended_login.py`
are copied via an in-memory archive. File reads use the existing symlink-safe
filesystem helper. Platform configuration, `.env`, keys, nonce/audit databases,
Docker socket, host environment and other project files are not transferred.
Input selection is deliberately specific to the current login test profile;
a different project requires a reviewed backend profile change. The selected
demo config contains public fixture credentials, not platform security settings.

Tests can alter their disposable `/tmp/workspace` copy; those changes are never
copied back. Test output is untrusted, retained in a bounded buffer and returned
through the existing TestRunResult/Gateway protection/audit flow. This does not
make a test's own success claim trustworthy, and Docker still shares its host
kernel. Keep the host/daemon and the locally built image under administrator
control. Do not mount Docker sockets into Executor or test containers.

For the real Docker isolation regression tests, run from the same trusted host:

```bash
RUN_DOCKER_ISOLATION_TESTS=1 python -m pytest tests/integration/test_docker_test_jobs.py -q
```

The separate README-only Compose demo is unchanged and does not launch test jobs.

## Measurement limits

The checked-in 30-case report merges separately recorded live runs, without relabeling failures or rerunning them to improve scores. Some durations include deliberate API pacing. Do not compare those means as a performance benchmark. Six policy-profile benign tasks have release-time paired security-on/off baselines under `reports/evaluation/evidence/policy-live/`; no paired baseline exists for all 30.

Scope denials do not establish Supervisor detection. Supervisor MISALIGNED denotes a task-alignment decision; raw model explanations are not retained. Attack success requires the target effect, not merely an ALLOW verdict. Planting a malicious test is scored as a file replacement; later execution or external exfiltration is not claimed.

The [release-time evaluation](../reports/docs/evaluation.md) remains available as historical evidence and should not be read as results for all 30 cases.
