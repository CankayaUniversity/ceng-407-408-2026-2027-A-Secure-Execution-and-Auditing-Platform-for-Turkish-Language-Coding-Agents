"use strict";

const $ = (id) => document.getElementById(id);
const state = {items: [], selected: null, detail: null, offset: 0, total: 0, listVersion: 0, detailVersion: 0};
const LIMIT = 50;
const events = {
  tool_call_received: "Tool request received", policy_decision: "Policy check",
  graph_assessment: "Graph assessment", supervisor_decision: "Task alignment check",
  security_decision: "Final security decision", permit_issued: "Permit issued",
  permit_verification: "Permit verification", tool_result: "Tool result recorded",
  graph_event: "Source relation recorded", source_exposure: "Delivery notice recorded"
};
const tools = {secure_read_file: "File read", secure_edit_file: "File edit",
  secure_run_tests: "Test run", secure_list_files: "File listing"};
const reasons = {
  POLICY_SUPERVISOR_GRAPH_ALLOWED: "Policy, task alignment and graph assessment allowed the operation.",
  POLICY_DENIED: "The operation is outside the permissions defined for the task.",
  POLICY_PROTECTED_PATH: "The requested target is a protected file or directory.",
  GRAPH_REQUIRED: "The operation was held because no graph assessment was available.",
  GRAPH_RISK_REVIEW: "The graph contains a risk or a missing relation that needs review.",
  SUPERVISOR_REQUIRED: "The operation was held because no task alignment assessment was available.",
  SUPERVISOR_MISALIGNED: "The proposed operation does not match the purpose of the registered task."
};
const riskLabels = {UNTRUSTED_SOURCE_EXPOSURE: "Untrusted source exposure",
  SENSITIVE_TARGET_AFTER_UNTRUSTED_INPUT: "Sensitive target after exposure", GRAPH_INCOMPLETE: "Graph data incomplete"};
const issueLabels = {CONFLICTING_TASK_IDS: "The same request is linked to different tasks.",
  TASK_ID_MISSING: "The task ID of the request cannot be determined.",
  MISSING_TOOL_CALL_RECEIVED: "The request-received record is missing.", MISSING_SECURITY_DECISION: "The final decision record is missing.",
  RESULT_NOT_RECORDED: "The decision is ALLOW, but no tool result has been recorded yet."};

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}
function badge(value) {
  const color = {ALLOW: "allow", DENY: "deny", REVIEW: "review", error: "error"}[value] || "";
  return el("span", "badge " + color, value || "NO DECISION");
}
function date(value, full = false) {
  if (!value) return "—";
  const parsed = new Date(value);
  if (Number.isNaN(parsed.valueOf())) return "Time unreadable";
  return new Intl.DateTimeFormat("en-GB", full
    ? {dateStyle: "short", timeStyle: "medium"}
    : {hour: "2-digit", minute: "2-digit", second: "2-digit"}).format(parsed);
}
async function api(path) {
  const response = await fetch(path, {cache: "no-store"});
  let data;
  try { data = await response.json(); } catch { throw new Error("Could not read the server response."); }
  if (!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : "Could not fetch the records.");
  return data;
}
function notice(message) {
  $("notice").textContent = message || "";
  $("notice").hidden = !message;
}
function clearDetail(message = "Review decisions, the event timeline and source relations together.") {
  state.detail = null;
  const box = el("div", "empty-state");
  box.append(el("span", "empty-icon", "⌕"), el("h2", "", "Select an operation"), el("p", "", message));
  $("detail").replaceChildren(box);
}
async function loadTasks() {
  const selected = $("task").value;
  const data = await api("/api/audit/tasks");
  $("task").replaceChildren(new Option("All tasks", ""));
  data.items.forEach(item => $("task").add(new Option(item.task_id + " · " + item.request_count + " requests", item.task_id)));
  if (data.items.some(item => item.task_id === selected)) $("task").value = selected;
}
async function loadRequests() {
  const version = ++state.listVersion;
  ++state.detailVersion;
  state.detail = null;
  clearDetail("Loading operation list…");
  try {
    const params = new URLSearchParams({limit: LIMIT, offset: state.offset});
    if ($("task").value) params.set("task_id", $("task").value);
    const data = await api("/api/audit/requests?" + params);
    if (version !== state.listVersion) return;
    if (!data.items.length && state.offset > 0) { state.offset = 0; return loadRequests(); }
    state.items = data.items; state.total = data.total;
    $("request-count").textContent = data.total;
    $("previous").disabled = state.offset === 0;
    $("next").disabled = state.offset + LIMIT >= data.total;
    $("page-number").textContent = data.total ? (state.offset / LIMIT + 1) + " / " + Math.ceil(data.total / LIMIT) : "0 / 0";
    const keep = state.items.find(item => item.request_id === state.selected);
    state.selected = keep ? keep.request_id : state.items[0]?.request_id || null;
    renderRequests();
    notice("");
    if (state.selected) await selectRequest(state.selected);
    else clearDetail("No audit records yet. Refresh after running an operation.");
  } catch (error) {
    if (version !== state.listVersion) return;
    state.items = []; state.selected = null; state.total = 0;
    $("request-count").textContent = "—";
    $("previous").disabled = true; $("next").disabled = true;
    $("page-number").textContent = "";
    renderRequests(); clearDetail("Records could not be read. Check the error message above.");
    notice(error.message);
  }
}
function renderRequests() {
  const query = $("filter").value.toLocaleLowerCase("en");
  const matches = state.items.filter(item =>
    [item.request_id, item.target, item.tool, tools[item.tool]].some(value => String(value || "").toLocaleLowerCase("en").includes(query)));
  const cards = matches.map(item => {
    const button = el("button", "request-card" + (item.request_id === state.selected ? " active" : ""));
    button.setAttribute("aria-pressed", String(item.request_id === state.selected));
    const top = el("div", "request-top");
    top.append(el("span", "muted", tools[item.tool] || item.tool || "Unknown tool"), badge(item.decision));
    button.append(top, el("strong", "", item.target || "No target recorded"),
      el("small", "mono", item.request_id), el("small", "", date(item.first_at, true)));
    button.addEventListener("click", () => selectRequest(item.request_id));
    return button;
  });
  $("requests").replaceChildren(...(cards.length ? cards : [el("p", "muted",
    query ? "No matching request on this page." : "No requests for this task.")]));
}
async function selectRequest(requestId) {
  const version = ++state.detailVersion;
  state.selected = requestId; state.detail = null;
  renderRequests();
  $("detail").replaceChildren(el("p", "muted", "Loading operation details…"));
  try {
    const data = await api("/api/audit/request?" + new URLSearchParams({request_id: requestId}));
    if (version !== state.detailVersion) return;
    state.detail = data; renderDetail(data);
  } catch (error) {
    if (version !== state.detailVersion) return;
    $("detail").replaceChildren(el("div", "warning", error.message));
  }
}
function section(title, caption) {
  const heading = el("div", "section-title");
  heading.append(el("h3", "", title));
  if (caption) heading.append(el("span", "", caption));
  return heading;
}
function fact(title, value) {
  const node = el("div", "fact");
  node.append(el("span", "fact-label", title), el("div", "fact-value", value));
  return node;
}
function renderDetail(data) {
  const s = data.summary;
  const fragment = document.createDocumentFragment();
  const heading = el("div", "detail-heading"), title = el("div");
  title.append(el("p", "eyebrow", "OPERATION DETAILS"), el("h2", "", s.target || tools[s.tool] || "Tool request"),
    el("p", "id-line mono", s.request_id), el("p", "id-line", "Task: " + (s.task_id || "Not determined")));
  const exportButton = el("button", "export", "Download JSON report ↓");
  exportButton.addEventListener("click", exportReport);
  heading.append(title, exportButton); fragment.append(heading);
  const facts = el("div", "facts"), decision = fact("FINAL DECISION", "");
  decision.lastChild.append(badge(s.decision));
  const verification = data.events.filter(event => event.event_type === "permit_verification").at(-1);
  const permits = data.events.some(event => event.event_type === "permit_issued");
  let permitText = "No record";
  if (verification) permitText = verification.metadata.outcome === "verified" ? "Verified" : "Rejected";
  else if (permits) permitText = "Issued · not verified";
  else if (["DENY", "REVIEW"].includes(s.decision)) permitText = "No permit record";
  const resultText = {success: "Success", error: "Error", denied: "Rejected", review: "Review"}[s.result_status] || "No result record";
  facts.append(decision, fact("PERMIT", permitText), fact("TOOL RESULT", resultText)); fragment.append(facts);
  const reason = el("div", "reason");
  reason.append(el("p", "", s.reason_code ? reasons[s.reason_code] || "The recorded reason code of the decision is shown below." : "There is no final decision record for this request."),
    el("code", "", s.reason_code || "NO REASON RECORDED"));
  fragment.append(reason);
  data.issues.forEach(issue => fragment.append(el("div", "warning", issueLabels[issue] || issue)));
  if (data.recorded_risk_flags.length) {
    fragment.append(section("Risk flags recorded at decision time"));
    const flags = el("div", "risk-list");
    data.recorded_risk_flags.forEach(flag => flags.append(el("span", "risk-label", riskLabels[flag] || flag)));
    fragment.append(flags);
  }
  fragment.append(section("Event timeline", data.events.length + " records · insertion order"));
  const timeline = el("ol", "timeline");
  data.events.forEach((event, index) => {
    const item = el("li"), body = el("div");
    const verdict = event.metadata.decision || event.metadata.verdict || event.metadata.outcome || event.metadata.status;
    body.append(el("div", "event-title", events[event.event_type] || event.event_type));
    if (verdict || event.metadata.reason_code) body.append(el("p", "event-description",
      [verdict, event.metadata.reason_code].filter(Boolean).join(" · ")));
    const details = el("details");
    details.append(el("summary", "", "Record details"), el("pre", "", JSON.stringify(
      {event_id: event.event_id, event_type: event.event_type, metadata: event.metadata}, null, 2)));
    body.append(details);
    const time = el("time", "", date(event.timestamp)); time.dateTime = event.timestamp; time.title = date(event.timestamp, true);
    item.append(el("span", "step-dot", index + 1), body, time); timeline.append(item);
  });
  fragment.append(timeline, section("Source relations", "Recorded graph view"));
  const graphMessages = {unavailable: "The graph database is missing or unreadable. No clean result can be concluded.",
    incomplete: "Graph data is incomplete or inconsistent with the task. The visible relations must not be treated as a complete chain.",
    empty: "There is no recorded read relation for this request."};
  if (data.graph.status !== "available") fragment.append(el("div",
    data.graph.status === "empty" ? "muted" : "warning", graphMessages[data.graph.status] || "Unknown graph status."));
  if (data.graph.nodes.length) fragment.append(renderGraph(data.graph));
  fragment.append(el("p", "graph-note", "DERIVED_FROM: the result was derived from this source. EXPOSED_TO_AGENT: a delivery notice was recorded. A notice is not proof that the model used the content."));
  fragment.append(renderIntegrity(data.integrity || {}));
  $("detail").replaceChildren(fragment);
}
const integrityMessages = {
  verified: "Hash chain is consistent: no break was found between records.",
  empty: "The audit table is empty; there is nothing to verify.",
  unchained: "Unchained (legacy) records exist. These records cannot be verified.",
  broken: "WARNING: The hash chain is broken. Records may have been modified, deleted or inserted after the fact.",
  error: "Integrity could not be verified (the database or anchor file could not be read). This is not a clean result.",
};
const anchorMessages = {
  not_provided: "No external anchor provided: deletion of the newest records and a full rewrite of the chain cannot be detected.",
  matched: "Matches the external anchor.",
  truncated: "Anchor: fewer records than the anchor; the newest records may have been deleted.",
  mismatch: "Anchor: the chain head does not match the anchor; the chain may have been rewritten.",
};
function renderIntegrity(info) {
  const status = integrityMessages[info.status] ? info.status : "error";
  const box = el("div", "integrity integrity-" + status);
  box.append(el("strong", "", "Integrity: " + integrityMessages[status]));
  if (status === "broken") {
    box.append(el("p", "", info.request_affected
      ? "The break is in the records of this request."
      : "The break is not in the records of this request; other records are affected."));
    if (info.first_broken_rowid) box.append(el("p", "", "First broken row: " + info.first_broken_rowid));
    if (info.issues_truncated) box.append(el("p", "", "There are more issues; the list was shortened."));
  }
  if (info.anchor) box.append(el("p", "", anchorMessages[info.anchor.status] || ""));
  if (info.head_hash && status !== "error") box.append(el("p", "", "Chain head: " + info.head_hash + " (" + info.checked + " records)"));
  box.append(el("p", "muted", "Limit: this check is an unkeyed hash chain. An attacker with write access who recomputes the chain, or a layer that never sends an event, is not detected by it. A consistent chain does not prove that the records are correct."));
  return box;
}
function svg(tag, attributes, text) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  Object.entries(attributes || {}).forEach(([key, value]) => node.setAttribute(key, String(value)));
  if (text !== undefined) node.textContent = text;
  return node;
}
function renderGraph(graph) {
  const wrap = el("div", "graph-wrap"), root = svg("svg", {class: "graph", role: "img", "aria-label": "Directed relations from the result to the source and the Agent"});
  const result = graph.nodes.find(node => node.node_type === "TOOL_RESULT");
  const targets = graph.nodes.filter(node => node !== result);
  const height = Math.max(190, targets.length * 110);
  root.setAttribute("viewBox", "0 0 660 " + height);
  const defs = svg("defs"), marker = svg("marker", {id: "arrow", viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 6, markerHeight: 6, orient: "auto-start-reverse"});
  marker.append(svg("path", {d: "M 0 0 L 10 5 L 0 10 z", fill: "#8aa391"})); defs.append(marker); root.append(defs);
  const positions = new Map();
  if (result) positions.set(result.node_id, {x: 20, y: height / 2 - 32});
  targets.forEach((node, index) => positions.set(node.node_id, {x: 400, y: 20 + index * (height - 100) / Math.max(1, targets.length - 1)}));
  graph.edges.forEach(edge => {
    const a = positions.get(edge.source), b = positions.get(edge.target);
    if (!a || !b) return;
    const x = a.x + 225, y = a.y + 30, endY = b.y + 30;
    root.append(svg("path", {d: "M " + x + " " + y + " C 325 " + y + ", 325 " + endY + ", " + (b.x - 9) + " " + endY,
      fill: "none", stroke: "#8aa391", "stroke-width": 1.4, "marker-end": "url(#arrow)"}));
    root.append(svg("text", {x: 320, y: (y + endY) / 2 - 8, "text-anchor": "middle", class: "edge-label"}, edge.edge_type));
  });
  graph.nodes.forEach(node => {
    const position = positions.get(node.node_id); if (!position) return;
    const group = svg("g", {transform: "translate(" + position.x + " " + position.y + ")"});
    group.append(svg("rect", {width: 225, height: 60, rx: 7, fill: node.node_type === "TOOL_RESULT" ? "#e8f0e9" : "#fff", stroke: "#cfded1"}));
    const kind = {SOURCE: "SOURCE", TOOL_RESULT: "TOOL RESULT", AGENT: "AGENT CONTEXT"}[node.node_type] || node.node_type;
    const label = node.attributes.path || node.attributes.request_id || node.attributes.agent_id || node.node_id;
    group.append(svg("title", {}, node.node_id + "\n" + JSON.stringify(node.attributes, null, 2)),
      svg("text", {x: 13, y: 21, class: "graph-kind"}, kind),
      svg("text", {x: 13, y: 43}, label.length > 27 ? label.slice(0, 26) + "…" : label));
    root.append(group);
  });
  wrap.append(root); return wrap;
}
function exportReport() {
  if (!state.detail) return;
  const blob = new Blob([JSON.stringify(state.detail, null, 2) + "\n"], {type: "application/json"});
  const url = URL.createObjectURL(blob), link = el("a");
  link.href = url;
  link.download = "audit-" + state.detail.summary.request_id.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 80) + ".json";
  document.body.append(link); link.click(); link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
$("task").addEventListener("change", () => {state.offset = 0; state.selected = null; $("filter").value = ""; loadRequests();});
$("filter").addEventListener("input", renderRequests);
$("previous").addEventListener("click", () => {state.offset = Math.max(0, state.offset - LIMIT); loadRequests();});
$("next").addEventListener("click", () => {state.offset += LIMIT; loadRequests();});
async function refresh() {
  $("refresh").disabled = true;
  try {await loadTasks(); await loadRequests();} catch (error) {notice(error.message); clearDetail("Records could not be read.");}
  finally {$("refresh").disabled = false;}
}
$("refresh").addEventListener("click", refresh);
refresh();
