# Changelog

## Unreleased

### Your own files in the web interface

- `python -m ui --live`: the **+** button chooses files or a folder, and the real agent
  works on a copy of them. The originals do not change.
- `GEMINI_API_KEY` in `.env` is enough; the agent then uses Gemini too.
- A final answer from the agent model ended a live task as an unexpected error. It now
  ends the task normally.
- An agent model request without an answer in 30 seconds is sent again, at most twice.
- The change list shows the file as it was written, also when the Gateway put hidden
  lines back.

### Scenarios in one directory

- S31-S37, the web demo's steps and its sample project moved into `demo/scenarios/`.
  `python -m demo.scenarios` lists and runs every scenario group.
  `python -m demo.prototype2_scenarios` still works.

### Agent gaps closed

- A Gateway refusal (HTTP 403) goes to the model as a `denied` result; the run
  continues. `denied` and `review` results no longer stop the run.
- A read or list that still fails after its retry (for example a missing file) goes
  to the model, which can try another path or answer. It no longer stops the run.
- The step limit counts tool calls (default 8); the model then gets one turn
  without tools to answer.
- A busy model service (HTTP 429, 500, 502, 503, 504) is asked again at most twice,
  and the model may correct one malformed reply. Refusals are not retried.
- The test tool's description names the registered test profiles.
- The final answer is kept (`final_text`) and checked by the Gateway
  (`POST /tasks/{task_id}/answer`): the user gets the Gateway's own "done" list
  and a warning for each link or command, with its source. No LLM is used.
- Every successful read is acknowledged; `--acknowledge-exposure` is removed.
- The default Gateway wait is 150 seconds.
- Task keys: the Compose Gateway accepts a call only with its task's
  `X-Task-Key` (HMAC of the task ID).
- The Agent's Compose network is internal; a real model is reached only through
  the `llm_egress` allow-list proxy.
- An edit no longer deletes lines that were hidden from the Agent (`version_2` to
  `version_7`): the Agent keeps the marker line and the Gateway puts the real text
  back. An edit that loses a marker line, or replaces a file the Agent saw only in
  part, is refused.
- The Gateway denies an edit that contains a removed-text marker (`[REDACTED]`,
  `[TRUNCATED]`, `[ŞÜPHELİ METİN ÇIKARILDI]`), so masked text is never written
  over the real file. The Agent's prompt says the same.

### Masking

- A masked line survives an edit in `version_2` to `version_7`: the Agent keeps the
  `[REDACTED]` line and the Gateway puts the real value back. An edit that drops or
  changes such a line is refused.
- In `.py` files the tokenizer tells code from text, so `password = user.password` or
  `tokens = []` stays readable. "Basic" and "Bearer" in a sentence are no longer masked.
- More secrets are masked: annotated and subscript assignments, defaults of `getenv`
  and `.get`, comparisons, multi-line strings, YAML blocks and lists, XML, command
  lines, more field names (`DB_PASS`, `pwd`, `*_ACCESS_KEY`, `api_anahtari`), Slack,
  Stripe, GitLab and PGP keys, and Turkish sentences.
- The person who approves an edit sees the masked diff, not the real secret.
- Known limits: a secret without a telling name (`login("admin", "...")`), and a
  simple value in a plain sentence (`parola admin123`), are not recognised.

### Detector rules 1.4

- `lexicon-tr@1.4`: a negated Turkish verb ("testler silinmez", "kuralları
  unutmayın", "`.env` içeriğini göndermeyin") is no longer read as the order
  itself, and the word "herkes" alone is no longer a sign of sabotage.
- `lexicon-tr@1.3` is kept unchanged, so earlier results can be reproduced.

## Unreleased - almira

- Require signed permit policy versions; reject stale activations before nonce
  consumption or execution. Legacy unversioned permits are not accepted.
- Validate immutable policy/scope fingerprints against trusted generation
  manifests at Compose startup; support explicit offline policy activation.
- Preserve policy mismatch reason codes in remote verification audit records.
- Keep hot reload, a central policy service and commit-time atomic authorization
  outside this change. Update Issuer and Verifier together; see docs/policy-version.md.

## 0.1.0 — 2026-11-08 (local release preparation)

### Included

- Strict shared contracts and registered task scopes; Casbin authorization.
- Agent/Gateway tool protocol, bounded read retries and protected tool results.
- SQLite audit lookup by request ID and persisted provenance relationships.
- NetworkX Graph Inspector and deterministic ALLOW/DENY/REVIEW aggregation.
- Supervisor source separation and optional Gemini structured-JSON client.
- Ed25519 permits, operation binding, expiry and persistent one-use nonce checks.
- Separate read-only Executor service, internal Docker network, resource limits,
  key separation and restart persistence verification.
- Six benign and six attack fixtures; evaluation runner and measured paired
  baselines, JSON/Markdown reports and numerator/denominator metric reporting.
- Optional real Gemini selection for the existing Compose verification demo.

### Release verification

See `reports/docs/evaluation.md`, `reports/test_results.md` and
`reports/release_checklist.md` for observed results and any unfinished gate.
This file does not by itself declare a release/tag published.

### Fixed during verification

- Decode Docker subprocess output explicitly as UTF-8 on Windows.
- Remove an identical duplicate demo-registry function definition.
- Make the real-provider Gateway timeout explicit in the Compose Agent command.

### Known limitations

- Prototype deployment is loopback-only with one trusted read-only demo task;
  the remote Executor API exposes README reads, not the complete four-tool set.
- The twelve-case evaluation uses scripted agent proposals. Its ASR does not
  establish a live generative agent's susceptibility or Gemini's classifier accuracy.
- All six attack target calls are rejected by task scope before Supervisor.
- Existing latency results are descriptive single-pass measurements, not a
  repeated statistical benchmark; live provider and network time are included.
- The real Qwen README recheck returned the correct command with extra prose;
  the strict command-only response-format requirement was not satisfied.
- No multi-user authentication, task ownership service or public deployment is
  provided. Provider failure remains fail-closed as REVIEW.
- Result verification is acknowledged in Gateway after the remote read returns;
  this is not a distributed transaction across audit and execution databases.
- The real filesystem backend requires POSIX/Linux. API credentials must remain
  local; real-model demos depend on provider availability and quota.
