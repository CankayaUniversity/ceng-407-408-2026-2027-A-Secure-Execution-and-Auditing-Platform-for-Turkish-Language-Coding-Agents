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
    const text = fold([item.request_id, item.target, toolLabel(item.tool), decisionWord(item.decision), taskName(item.task_id)].join(" "));
    return words.every((w) => text.includes(w));
  });
  $("count").textContent = state.total ? `(${state.total})` : "";
  $("requests").replaceChildren(...(shown.length ? shown.map((item) => {
    const look = decisionLook(item.decision);
    return h("button", {type: "button", "aria-current": String(item.request_id === state.selected), onclick: () => select(item.request_id)},
      h("span", {class: "req"}, h("span", {}, toolLabel(item.tool)), h("small", {}, item.target || "—")),
      h("small", {class: look[1]}, decisionWord(item.decision)));
  }) : [h("small", {}, t(state.items.length ? "faqEmpty" : "auditNoRecords"))]));
  const page = Math.floor(state.offset / LIMIT) + 1, pages = Math.max(1, Math.ceil(state.total / LIMIT));
  $("page").textContent = t("pageOf", {p: page, n: pages});
  $("previous").disabled = state.offset === 0;
  $("next").disabled = state.offset + LIMIT >= state.total;
}

/* ---- detail ---- */
function renderDetail() {
  const panel = $("panel");
  const data = state.detail;
  if (!data) {
    panel.replaceChildren(h("div", {class: "empty"}, icon("shield"), h("h3", {}, t("auditPick")), h("p", {}, t("auditPickText"))));
    return;
  }
  const s = data.summary;
  const look = decisionLook(s.decision);
  const stat = (value, label) => h("div", {}, h("b", {}, value), h("small", {}, label));
  const intact = data.integrity.status === "verified" && !data.integrity.request_affected;
  const graph = data.graph || {status: "unavailable", nodes: [], edges: []};
  panel.replaceChildren(...[
    h("div", {class: "head"}, h("h2", {}, t("auditRequest")),
      h("div", {class: "head-actions"}, h("span", {class: "state " + look[1]}, decisionWord(s.decision)),
        h("button", {class: "ghost", type: "button", onclick: download}, icon("download"), t("auditDownload")))),
    h("p", {class: "goal"}, `${toolLabel(s.tool)} · ${s.target || "—"}`),
    h("p", {class: "muted"}, t("auditTaskLine", {g: taskName(s.task_id)})),
    h("div", {class: "box stats"}, stat(decisionWord(s.decision), t("auditDecision")),
      stat(s.result_status ? t("rs_" + s.result_status) : "—", t("auditResult")),
      stat(String(s.event_count), t("auditEvents")), stat(new Date(s.first_at).toLocaleTimeString(prefs.lang), t("auditStarted"))),
    s.reason_code && h("p", {}, h("b", {}, t("reasonLabel") + ": "), gloss(reason(s.reason_code))),
    h("p", {class: "result " + (intact ? "" : "red")}, icon(intact ? "check" : "x"), h("span", {}, t(intact ? "auditIntact" : "auditBroken"))),
    data.issues.length > 0 && h("div", {class: "note"}, icon("warn"), h("span", {}, data.issues.map((code) => t("is_" + code)).join(" "))),
    h("section", {class: "box audit-block"}, h("h3", {}, t("auditTimeline")), eventList(data.events)),
    h("section", {class: "box audit-block"}, h("h3", {}, gloss(t("auditGraph"))),
      graph.status === "available" || graph.nodes.length
        ? h("ul", {class: "graph"}, graph.edges.map((edge) => h("li", {},
            h("span", {class: "pill"}, t("edge_" + edge.edge_type)),
            h("span", {}, nodeName(graph, edge.source), " → ", nodeName(graph, edge.target)))))
        : h("p", {class: "muted"}, t("graph_" + graph.status))),
    h("details", {class: "box audit-block raw"}, h("summary", {}, t("auditIds")),
      h("p", {}, h("small", {}, `request_id: ${s.request_id}`), h("small", {}, `task_id: ${s.task_id || "—"}`))),
  ].filter(Boolean));
}
function download() {
  const data = state.detail;
  if (!data) return;
  const blob = new Blob([JSON.stringify(data, null, 2) + "\n"], {type: "application/json"});
  const url = URL.createObjectURL(blob);
  const link = h("a", {href: url, download: "audit-" + data.summary.request_id.replace(/[^\w-]/g, "_").slice(0, 80) + ".json"});
  document.body.append(link); link.click(); link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function nodeName(graph, id) {
  const node = graph.nodes.find((n) => n.node_id === id);
  const a = (node && node.attributes) || {};
  if (id.startsWith("agent:")) return t("node_agent");
  return a.path || (id.startsWith("result:") ? t("node_result") : id.split(":")[0]);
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
