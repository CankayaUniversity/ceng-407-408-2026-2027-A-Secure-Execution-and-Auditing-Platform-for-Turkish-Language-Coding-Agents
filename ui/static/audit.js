"use strict";
// The detailed audit page, in the panel's design. Read-only: it only calls GET endpoints.

const LIMIT = 30;
const state = {tasks: [], goals: {}, items: [], total: 0, offset: 0, selected: null, detail: null, integrity: null};

async function get(path) {
  let response;
  try { response = await fetch(path, {cache: "no-store"}); } catch { throw {code: "offline"}; }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw {code: response.status === 401 ? "unauthorized" : response.status === 503 ? "audit_unavailable" : "other"};
  return data;
}
function showError(error) {
  const box = $("error");
  box.hidden = !error;
  if (error) box.textContent = t(I18N.tr["err_" + error.code] ? "err_" + error.code : "err_other");
}
const taskName = (id) => state.goals[id] || (id ? id.slice(0, 8) : t("auditNoTask"));
const isAnswer = (summary) => summary.request_id.startsWith("answer:");
const title = (summary) => (isAnswer(summary) ? t("auditAnswer") : toolLabel(summary.tool));
const targetName = (summary) => (summary.tool === "secure_run_tests" && summary.target ? t("t_profile", {p: summary.target})
  : summary.target === "." ? t("auditRoot") : summary.target || "");
const toolLabel = (tool) => (I18N[prefs.lang]["tool_" + tool] ? t("tool_" + tool) : tool || "—");

/* ---- sidebar ---- */
function renderTasks() {
  const select = $("task");
  const chosen = select.value;
  select.replaceChildren(h("option", {value: ""}, t("auditAllTasks")),
    ...state.tasks.map((task) => h("option", {value: task.task_id, selected: task.task_id === chosen},
      `${taskName(task.task_id)} (${task.request_count})`)));
}
function renderList() {
  const words = fold($("filter").value).split(/\s+/).filter(Boolean);
  const shown = state.items.filter((item) => {
    const text = fold([item.request_id, item.target, targetName(item), title(item), isAnswer(item) ? "" : decisionWord(item.decision), taskName(item.task_id)].join(" "));
    return words.every((w) => text.includes(w));
  });
  $("count").textContent = state.total ? `(${state.total})` : "";
  $("requests").replaceChildren(...(shown.length ? shown.map((item) => {
    const look = decisionLook(item.decision);
    return h("button", {type: "button", "aria-current": String(item.request_id === state.selected), onclick: () => select(item.request_id)},
      h("span", {class: "req"}, h("span", {}, title(item)), h("small", {}, targetName(item))),
      !isAnswer(item) && h("small", {class: look[1]}, decisionWord(item.decision)));
  }) : [h("small", {}, t(state.items.length ? "faqEmpty" : "auditNoRecords"))]));
  const page = Math.floor(state.offset / LIMIT) + 1, pages = Math.max(1, Math.ceil(state.total / LIMIT));
  $("page").textContent = t("pageOf", {p: page, n: pages});
  $("previous").disabled = state.offset === 0;
  $("next").disabled = state.offset + LIMIT >= state.total;
}

/* ---- detail ---- */
const intact = (data) => data.integrity.status === "verified" && !data.integrity.request_affected;
// The final answer is a single record outside the lane; it has no request or decision to miss.
const issuesOf = (data) => (isAnswer(data.summary) ? [] : data.issues);
const longDate = (iso) => new Date(iso).toLocaleDateString(prefs.lang, {day: "numeric", month: "long", year: "numeric", weekday: "long"});
function renderDetail() {
  const panel = $("panel");
  const data = state.detail;
  if (!data) {
    panel.replaceChildren(h("div", {class: "empty"}, icon("shield"), h("h3", {}, t("auditPick")), h("p", {}, t("auditPickText"))));
    return;
  }
  const s = data.summary;
  const look = decisionLook(s.decision);
  const issues = issuesOf(data);
  panel.replaceChildren(...[
    h("div", {class: "head record-head"}, h("h2", {}, title(s), targetName(s) && h("span", {}, targetName(s))),
      h("button", {class: "ghost", type: "button", onclick: savePdf}, icon("download"), t("auditSave"))),
    h("p", {class: "muted"}, t("auditTaskLine", {g: taskName(s.task_id)})),
    !isAnswer(s) && h("p", {class: "verdict"}, h("b", {class: look[1]}, decisionWord(s.decision) + "."), s.reason_code && " " + reason(s.reason_code)),
    !intact(data) && h("p", {class: "result red"}, icon("x"), h("span", {}, t("auditBroken"))),
    issues.length > 0 && h("div", {class: "note"}, icon("warn"), h("span", {}, issues.map((code) => t("is_" + code)).join(" "))),
    h("p", {class: "record-when"}, longDate(s.first_at)),
    record(data.events),
    sources(data.graph),
    h("div", {class: "record-foot"},
      intact(data) && h("p", {class: "c-green"}, icon("check"), t("auditIntact")),
      h("small", {}, `request_id: ${s.request_id}`), h("small", {}, `task_id: ${s.task_id || "—"}`),
      h("button", {class: "link", type: "button", onclick: download}, t("auditDownload"))),
  ].filter(Boolean));
}

/* ---- the record: one line per stored event, everything stored about it behind the line ---- */
const time = (iso, options = {}) => new Date(iso).toLocaleTimeString(prefs.lang, {hourCycle: "h23", ...options});
const PAUSE = 1;   // seconds; shorter gaps between two records are not worth a line
const pauseText = (gap) => t("auditPause", {n: gap.toLocaleString(prefs.lang, {maximumFractionDigits: gap < 10 ? 1 : 0})});
function record(events) {
  let before = null;
  return h("ol", {class: "record"}, events.flatMap((e) => {
    const [station, text, look, extra] = describeEvent(e);
    const at = Date.parse(e.timestamp), gap = before === null ? 0 : (at - before) / 1000;
    const sameSecond = before !== null && time(e.timestamp) === time(before);
    before = at;
    return [
      gap >= PAUSE && h("li", {class: "pause"}, pauseText(gap)),
      h("li", {}, h("details", {},
        h("summary", {}, h("time", {datetime: e.timestamp, class: sameSecond ? "same" : ""}, time(e.timestamp)),
          h("span", {class: "mark " + look[1]}, icon(look[0])),
          h("b", {}, station ? t("st_" + station) : "—"),
          h("span", {class: "line"}, text, extra && h("small", {}, extra)), icon("chevron")),
        fields(e))),
    ];
  }));
}
const known = (prefix, value) => (I18N[prefs.lang][prefix + value] ? t(prefix + value) : null);
// Stored codes with a text of their own; the code stays beside the text.
const WORDS = {
  tool: (v) => known("tool_", v), decision: (v) => known("d_", v), verdict: (v) => known("v_", v), status: (v) => known("rs_", v),
  reason_code: (v) => known("c_", v.split(" ")[0]), risk_flags: (v) => known("rf_", v), edge_type: (v) => known("edge_", v),
  trust_level: (v) => known("trust_", v), outcome: (v) => known("out_", v), available: (v) => t(v ? "yes" : "no"), approved: (v) => t(v ? "yes" : "no"),
};
// [label, [[words or null, stored code or null], ...]] for everything the reader returned about one event.
function fieldRows(e) {
  const {arguments: args = {}, task_id: _, ...rest} = e.metadata || {};
  const row = (key, value) => {
    const values = (Array.isArray(value) ? value : [value]).map((v) => [
      v !== null && WORDS[key] ? WORDS[key](v) : null, typeof v === "boolean" ? null : v === null ? "—" : String(v)]);
    return [known("f_", key) || key, values.length ? values : [[null, "—"]]];
  };
  return [row("time", time(e.timestamp, {hour: "2-digit", minute: "2-digit", second: "2-digit", fractionalSecondDigits: 3})),
    ...Object.entries({...args, ...rest}).map(([k, v]) => row(k, v)),
    row("event_type", e.event_type), row("event_id", e.event_id)];
}
const fields = (e) => h("dl", {}, fieldRows(e).map(([label, values]) => h("div", {}, h("dt", {}, label),
  h("dd", {}, values.map(([words, code]) => h("span", {}, words, words && code && " ", code && h("code", {}, code)))))));
// Lines about the source a read came from, or null when the request has none.
function sourceOf(graph) {
  if (!graph || graph.status === "empty") return null;
  const from = graph.edges.filter((edge) => edge.edge_type === "DERIVED_FROM").map((edge) => graph.nodes.find((n) => n.node_id === edge.target)).filter(Boolean);
  return [...from.map(({attributes: a}) => [a.path || a.source_id || "—", a.trust_level && (known("trust_", a.trust_level) || a.trust_level)]),
    graph.edges.some((edge) => edge.edge_type === "EXPOSED_TO_AGENT") && [null, t("auditShown")],
    graph.status !== "available" && [null, t("graph_" + graph.status)]].filter(Boolean);
}
function sources(graph) {
  const lines = sourceOf(graph);
  return lines && h("section", {class: "record-source"}, h("h3", {}, t("auditGraph")),
    lines.map(([name, note]) => h("p", {}, name && h("b", {}, name), note && h("span", {class: "muted"}, note))));
}
function saveFile(blob, name) {
  const url = URL.createObjectURL(blob);
  const link = h("a", {href: url, download: name});
  document.body.append(link); link.click(); link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60000);   // Safari may ask where to save first
}
function savePdf() {
  const data = state.detail;
  if (!data) return;
  const name = [t("auditPage"), title(data.summary), targetName(data.summary)].filter(Boolean).join(" - ");
  saveFile(pdfBlob(recordPages(data), name), name.replace(/[\\/:*?"<>|]/g, "_").slice(0, 120) + ".pdf");
}
function download() {
  const data = state.detail;
  if (!data) return;
  const blob = new Blob([JSON.stringify(data, null, 2) + "\n"], {type: "application/json"});
  saveFile(blob, "audit-" + data.summary.request_id.replace(/[^\w-]/g, "_").slice(0, 80) + ".json");
}
/* ---- data ---- */
async function loadIntegrity() {
  try {
    state.integrity = (await get("/api/ui/audit/integrity")).status;
  } catch { state.integrity = "error"; }
  const ok = state.integrity === "verified";
  $("integrity").textContent = t(ok ? "i_ok" : "i_bad");
  $("integrity").className = "badge " + (ok ? "c-green" : "c-red");
}
async function loadList() {
  const task = $("task").value;
  const query = new URLSearchParams({limit: LIMIT, offset: state.offset});
  if (task) query.set("task_id", task);
  const data = await get("/api/audit/requests?" + query);
  state.items = data.items; state.total = data.total;
  renderList();
}
async function select(id) {
  state.selected = id;
  $("sidebar").classList.remove("open");
  renderList();
  try {
    state.detail = await get("/api/audit/request?" + new URLSearchParams({request_id: id}));
    showError(null);
  } catch (error) { state.detail = null; showError(error); }
  renderDetail();
  $("panel").scrollTop = 0;
}
async function refresh() {
  try {
    const [tasks, runs] = await Promise.all([get("/api/audit/tasks"), get("/api/ui/runs")]);
    state.tasks = tasks.items;
    state.goals = Object.fromEntries(runs.map((r) => [r.run_id, r.goal]));
    renderTasks();
    await loadList();
    await loadIntegrity();
    if (state.selected) await select(state.selected);
    showError(null);
  } catch (error) { showError(error); }
}
function applyLanguage() {
  document.documentElement.lang = prefs.lang;
  document.documentElement.dataset.theme = prefs.theme;
  document.title = t("auditPage") + " · " + t("appName");
  for (const el of document.querySelectorAll("[data-t]")) el.textContent = t(el.dataset.t);
  for (const el of document.querySelectorAll("[data-p]")) { el.placeholder = t(el.dataset.p); el.setAttribute("aria-label", t(el.dataset.p)); }
  $("menu").setAttribute("aria-label", t("menu"));
}

/* ---- start ---- */
for (const el of document.querySelectorAll("[data-icon]")) el.append(icon(el.dataset.icon));
applyLanguage();
renderDetail();
$("task").addEventListener("change", () => { state.offset = 0; loadList().catch(showError); });
$("filter").addEventListener("input", renderList);
$("previous").addEventListener("click", () => { state.offset = Math.max(0, state.offset - LIMIT); loadList().catch(showError); });
$("next").addEventListener("click", () => { state.offset += LIMIT; loadList().catch(showError); });
$("refresh").addEventListener("click", refresh);
$("faq-btn").addEventListener("click", () => openFaq());
$("menu").addEventListener("click", () => $("menu").setAttribute("aria-expanded", String($("sidebar").classList.toggle("open"))));
// The panel links here with ?request=<id> to open one request directly.
// The panel opens this page with ?task=<run id>; ?request=<id> opens one request directly.
const params = new URLSearchParams(location.search);
refresh().then(async () => {
  const task = params.get("task");
  if (task && state.tasks.some((x) => x.task_id === task)) {
    $("task").value = task;
    await loadList().catch(showError);
  }
  const wanted = params.get("request") || (state.items[0] && state.items[0].request_id);
  if (wanted) select(wanted);
});
