# Audit Viewer

This local application opens the existing audit and provenance SQLite files read-only.
It offers task and request selection, the final decision and reason, permit status,
tool result, event timeline, the source relations of the request and a JSON report.
The Gateway and the execution flow are unchanged.

## First run — Mac / Linux

Use Python 3.11+. Run the commands from the repository root.
If the dependencies are already installed, skip the virtual environment steps.

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install -e .
PYTHONPATH=src python -m demo.audit_viewer
PYTHONPATH=src python -m secure_agent.audit.viewer --audit-db data/audit-viewer-demo/audit.db
```

Browser: http://127.0.0.1:8765

The demo creates six example requests: a normal read, denial of a protected target
after a README read, a read error, a read with a missing delivery notice and the
REVIEW decision that follows it. No tool or model runs; permit and decision events are
synthetic examples. They are not presented as real test results.
An existing target directory is never overwritten. Use
`--directory data/another-example` for a new example.
The demo also writes `anchor.json` and a `<directory>-tampered` copy with one altered
record, so the integrity warning can be seen.

Windows PowerShell:

```powershell
$env:PYTHONPATH = "src"
python -m demo.audit_viewer
python -m secure_agent.audit.viewer --audit-db data/audit-viewer-demo/audit.db
```

## Real records

```bash
PYTHONPATH=src python -m secure_agent.audit.viewer \
  --audit-db data/audit.db \
  --graph-db data/audit-provenance.db \
  --anchor path/to/anchor.json   # optional
```

If no graph path is given, `<name>-provenance.db` next to the audit file is used.
The viewer never creates a missing database. A wrong file shows a record error.
Use `--port 8766` for another port.

The application runs as a separate service and listens only on `127.0.0.1`.
Multi-user authentication/authorization is out of scope for this version;
do not expose this viewer to an external network or behind a shared reverse proxy.
Host headers are limited to local names. There is no external CDN or JavaScript bundle.

## Files

| File | Responsibility |
| --- | --- |
| `src/secure_agent/audit/integrity.py` | Hash-chain verification, anchor creation/reading, integrity CLI |
| `src/secure_agent/audit/reader.py` | Read-only queries, task/request summaries, record and graph scope checks |
| `src/secure_agent/audit/viewer.py` | Separate FastAPI app, GET APIs and local launcher |
| `src/secure_agent/audit/static/index.html` | Structure of the screen |
| `src/secure_agent/audit/static/style.css` | Desktop and mobile layout |
| `src/secure_agent/audit/static/app.js` | API calls, timeline, SVG graph and JSON download |
| `demo/audit_viewer.py` | Creates clearly labelled example data in a new directory |
| `tests/unit/test_audit_integrity.py` | Hash-chain, tampering, anchor and legacy-database tests |
| `tests/integration/test_audit_viewer.py` | Read-only behaviour, scope separation, error and missing-data scenarios |

## API

- `GET /api/audit/tasks`: Task IDs derived from audit records; this is not the Task Registry.
- `GET /api/audit/requests?task_id=...&limit=50&offset=0`: Paged request summaries.
- `GET /api/audit/request?request_id=...`: Events, observed risks, relations and integrity status.

Requests with conflicting task IDs are shown with a warning in the all-requests view;
they are not assigned to any task list. Text search works only on the loaded page.
A request page returns at most 100 items and one request's detail at most 1000 events.
A larger event set is not truncated silently; it is reported as a read error.

Source contents, edit contents, signatures, nonces and arbitrary metadata are not
passed to the API. Metadata is limited to known fields. The browser builds texts with
`textContent`; audit text is never executed as HTML.
The JSON report contains the same filtered evidence that is shown on screen.

## Limits of the evidence

- ALLOW does not mean the tool ran successfully; the tool result is shown separately.
- Risk flags at decision time come from the recorded `graph_assessment` events.
  Source relations are the current view of the selected graph database.
- If a successful read has no source/delivery relation, the graph status is `incomplete`;
  if the database is missing or corrupt, it is `unavailable`. Neither counts as a clean result.
- Graph data is limited by request and task ID. The source ID must match the audit result.
  The files are independent snapshots; a refresh may be needed during concurrent writes.
- A delivery notice does not prove that the model used the content or that a later request came from it.
- Log integrity: every audit row is chained with `prev_hash`/`entry_hash`
  (`audit/integrity.py`, canonical JSON + SHA-256). The screen verifies the whole chain
  read-only. Statuses: `verified`, `empty`, `unchained` (legacy rows without hashes),
  `broken`, `error` (could not be verified; never treated as clean).
  CLI: `python -m secure_agent.audit.integrity --audit-db X [--anchor A | --write-anchor A]`.
- **Detects:** modification, deletion, insertion or reordering of rows in the middle of
  the chain by someone who edits the SQLite file without recomputing the following hashes.
- **Does not detect (without an external anchor):** an attacker with database write access
  who recomputes the hashes from the edited row on (or rewrites the whole chain);
  deletion of the newest records. The hashes are unkeyed and unsigned.
- **Anchor:** the file written by `--write-anchor` (record count + chain head hash) must be
  stored **separately from the database and protected**. When given with `--anchor`,
  tail deletion (`truncated`) and rewrites (`mismatch`) are detected. If the anchor sits
  next to the database, an attacker can change it too; securing the anchor is outside this
  project's scope (a signed checkpoint or a separate write-restricted store is needed).
  Records appended after the anchor was made do not break it; an existing anchor file is never overwritten.
- The chain does not prove that the producing layer is truthful, nor that events were
  never sent. `verified` only means "the file's internal consistency was not broken
  after it was written".
- Legacy databases without a chain are not modified in place; new rows join the chain
  but the old rows stay `unchained`.
- The current read-only queries are meant for a prototype; for very large datasets,
  task indexes and incremental queries need separate evaluation.

## Check

```bash
PYTHONPATH=src python -m pytest tests/unit/test_audit_integrity.py tests/integration/test_audit_viewer.py -q
```
