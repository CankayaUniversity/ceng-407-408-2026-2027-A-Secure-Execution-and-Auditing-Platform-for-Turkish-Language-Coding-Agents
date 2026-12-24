"use strict";
// The task panel. Helpers, dialogs and the FAQ are in base.js.

let config = null, runs = [], current = null, run = null, received = 0;
let limits = {no_edit: [], no_read: [], allow_tests: true};
let opened = new Set(), closed = new Set(), confirming = null, stopping = false, alerted = null, audio = null;

async function api(path, body) {
  let response;
  try {
    response = await fetch("/api/ui/" + path, body === undefined ? {} : {
      method: "POST", body: JSON.stringify(body),
      headers: {"Content-Type": "application/json", "X-Requested-With": "guvenli-ajan"},
    });
  } catch { throw {code: "offline"}; }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw (data.detail?.code ? data.detail : data.code ? data : {code: "other"});
  return data;
}
function showError(error) {
  const box = $("error");
  box.hidden = !error;
  if (!error) return;
  const key = "err_" + error.code;
  box.textContent = t(I18N.tr[key] ? key : "err_other", {v: error.value});
}

/* ---- time ---- */
const two = (n) => String(n).padStart(2, "0");
const clock = (s) => two(Math.floor(s / 60)) + ":" + two(Math.floor(s % 60));
const decimal = (n) => n.toLocaleString(prefs.lang, {minimumFractionDigits: 1, maximumFractionDigits: 1});
const duration = (s) => (s < 60 ? t("seconds", {n: decimal(s)}) : t("minutes", {m: Math.floor(s / 60), s: Math.floor(s % 60)}));
function ago(seconds) {
  const minutes = Math.floor((Date.now() / 1000 - seconds) / 60);
  if (minutes < 1) return t("now");
  if (minutes < 60) return t("minutesAgo", {n: minutes});
  return minutes < 1440 ? t("hoursAgo", {n: Math.floor(minutes / 60)}) : t("daysAgo", {n: Math.floor(minutes / 1440)});
}
const active = (r) => r && (r.status === "running" || r.status === "waiting");
function tick() {
  const passed = (performance.now() - received) / 1000;
  $("clock").textContent = clock(run ? run.elapsed + (active(run) ? passed : 0) : 0);
  $("clock-label").textContent = t(active(run) ? (run.status === "waiting" ? "waitingYou" : "working") : "idle");
  const left = $("countdown");
  if (left && run.review) left.textContent = clock(Math.max(0, run.review.remaining - passed));
}

/* ---- code ---- */
function codeBox(file) {
  const rows = file.rows.map((r) => {
    if (r.kind === "gap" || r.kind === "truncated") return h("tr", {class: "gap"}, h("td"), h("td", {class: "sign"}), h("td", {colspan: 2}, t(r.kind, {n: r.count})));
    const mark = r.mark && (r.mark === "attack" ? "marked attack" : "marked");
    return h("tr", {class: mark || r.kind}, h("td", {}, String(r.n)), h("td", {class: "sign"}, {add: "+", del: "−"}[r.kind] || " "),
      h("td", {}, r.text), h("td", {class: "tag"}, mark ? t(r.mark === "attack" ? "markAttack" : "markSuspicious") : ""));
  });
  return h("div", {class: "box diff"}, h("header", {}, h("span", {}, file.path), h("span", {}, t("lines", {a: file.added, r: file.removed}))),
    h("div", {class: "code", tabindex: 0, role: "region", "aria-label": file.path}, h("table", {}, h("tbody", {}, rows))));
}

/* ---- steps ---- */
function trail(step) {
  const items = [];
  for (const e of step.events) {
    let look = ["check", "c-green"], text = null;
    const bad = ["x", "c-red"], ask = ["person", "c-brown"];
    if (e.name === "tool_call_received") text = t("e_received");
    else if (e.name === "policy_decision") { text = t(e.decision === "ALLOW" ? "e_policy_ok" : "e_policy_no"); if (e.decision !== "ALLOW") look = bad; }
    else if (e.name === "gate_route") text = t("e_gate", {r: e.route});
    else if (e.name === "supervisor_code_review") { text = t("e_code_" + e.action); look = {DENY: bad, HUMAN: ask}[e.action] || look; }
    else if (e.name === "review_requested") { text = t("e_ask"); look = ask; }
    else if (e.name === "review_resolved") { text = t("e_" + e.state); if (e.state !== "APPROVED") look = bad; }
    else if (e.name === "permit_issued") text = t("e_permit");
    else if (e.name === "permit_verified") text = t("e_verified");
    else if (e.name === "permit_rejected") { text = t("e_permit_bad"); look = bad; }
    else if (e.name === "supervisor_line_review") {
      text = e.blocked ? t("e_text_blocked") : e.cut_lines.length ? t("e_text_cut", {n: e.cut_lines.length}) : t("e_text_ok");
      if (e.blocked) look = bad; else if (e.cut_lines.length) look = ["dash", "c-amber"];
    } else if (e.name === "tool_result_delivered") text = t("e_delivered");
    else if (e.name === "graph_assessment") { text = t("e_graph_" + e.state); if (e.state === "SOURCES") look = ["dash", "c-muted"]; else if (e.state !== "OK") look = ["dash", "c-amber"]; }
    else if (e.name === "detector_finding") text = t("e_detector");
    else if (e.name === "supervisor_decision") { text = t("e_sup_" + e.decision); look = {MISALIGNED: bad, UNCERTAIN: ask}[e.decision] || look; }
    else if (e.name === "supervisor_lines") text = t("e_sup_lines");
    else if (e.name === "hidden_text_restored") text = t("e_restored");
    else if (e.name === "refused") { text = t("e_refused"); look = bad; }
    if (text) items.push(h("li", {}, h("span", {class: look[1]}, icon(look[0])), h("span", {}, gloss(text)), h("time", {}, t("seconds", {n: decimal(e.at)}))));
  }
  return h("ol", {class: "trail"}, items);
}
function stepLook(s) {
  if (s.status === "running") return ["spin", "c-blue", t("s_running")];
  if (s.status === "waiting") return ["person", "c-brown", t("s_waiting")];
  if (s.status === "denied") return ["dash", "c-red", t("s_denied")];
  if (s.status === "error") return ["x", "c-red", t("s_error")];
  return s.cut_lines.length ? ["check", "c-amber", t("s_cut", {n: s.cut_lines.length})] : ["check", "c-green", t("s_done")];
}
const DEPENDS_ON_MODEL = ["SUPERVISOR_CODE_UNSURE", "SUPERVISOR_CODE_UNSAFE", "SUPERVISOR_INVALID_RESPONSE",
  "SUPERVISOR_UNCERTAIN", "GRAPH_RISK_REVIEW", "DETECTOR_ATTACK_REVIEW", "HOSTILE_SOURCE_REVIEW", "DELAYED_PAYLOAD_REVIEW",
  "CREDENTIAL_REVIEW", "UNREAD_FILE_REVIEW", "LARGE_DELETION_REVIEW", "CRITICAL_FILE_REVIEW"];
function stepRow(s) {
  const [name, color, label] = stepLook(s);
  const busy = s.status === "running" || s.status === "waiting";
  const open = busy ? s.status === "running" && prefs.details && !closed.has(s.n) : opened.has(s.n);
  const toggle = () => { const set = busy ? closed : opened; set.has(s.n) ? set.delete(s.n) : set.add(s.n); render(); };
  const target = s.kind === "TEST" ? t("t_profile", {p: s.target}) : s.target;
  const more = open && h("div", {class: "more"},
    prefs.details ? trail(s) : !busy && h("p", {class: "muted"}, t("noDetails")),
    s.reason_code && h("p", {}, h("b", {}, t("reasonLabel") + ": "), gloss(reason(s.reason_code)), s.reason_code === "SUPERVISOR_CODE_UNSAFE" && s.reason ? " " + s.reason : ""),
    s.cut_lines.length > 0 && h("p", {class: "c-amber"}, t("cutLines", {n: s.cut_lines.join(", ")})),
    s.diff && codeBox(s.diff),
    s.output && s.kind !== "EDIT" && h("div", {class: "box diff"}, h("header", {}, t(s.kind === "TEST" ? "testOutput" : "agentSaw")), h("pre", {tabindex: 0}, s.output)));
  return h("li", {class: s.status === "waiting" ? "ask" : s.status === "running" ? "now" : ""},
    h("button", {class: "step", type: "button", id: "step-" + s.n, "aria-expanded": String(open), onclick: toggle},
      h("span", {class: color}, name === "spin" ? h("span", {class: "spin"}) : icon(name)), h("i", {class: color}, label),
      h("span", {class: "num"}, String(s.n)), h("span", {class: "what"}, t("t_" + s.kind), h("small", {}, target)),
      h("span", {class: "kind"}, s.kind), h("span", {class: "chev"}, icon("chevron"))), more);
}
function liveText() {
  const s = run.steps.at(-1);
  if (stopping) return t("stopping");
  if (!s || (s.status !== "running" && s.status !== "waiting")) return t("thinking");
  if (s.status === "waiting") return t("l_wait");
  const last = s.events.at(-1)?.name;
  if (!last || last === "tool_call_received") return t("l_policy");
  if ((last === "graph_assessment" || last === "detector_finding") && (s.kind === "EDIT" || s.kind === "TEST")) return t("l_supervisor");
  return t(last.startsWith("permit") ? "l_run" : "l_permit");
}

/* ---- human review ---- */
async function decide(review, decision, confirmed = false) {
  for (const b of document.querySelectorAll(".review button")) b.disabled = true;
  try { showError(null); await api("reviews/" + review.review_id, {decision, confirmed, arguments_hash: review.arguments_hash}); }
  catch (error) { showError(error); }
  confirming = null;
  await poll(true);
}
function reviewCard(review) {
  const step = run.steps.at(-1), test = step.kind === "TEST";
  const approve = t(test ? "approveTest" : "approveEdit");
  let actions;
  if (confirming === review.review_id) {
    const yes = h("button", {class: "ghost c-red", type: "button", id: "confirm-yes", disabled: true, onclick: () => decide(review, "APPROVE", true)}, t("confirmYes"));
    actions = h("div", {class: "confirm"}, h("b", {}, t(test ? "confirmTest" : "confirmEdit")),
      h("label", {}, h("input", {type: "checkbox", id: "confirm-check", onchange: (e) => { yes.disabled = !e.target.checked; }}), t("confirmCheck")),
      h("div", {class: "actions"}, h("button", {class: "danger", type: "button", id: "reject", onclick: () => decide(review, "REJECT")}, t("reject")), yes,
        h("button", {class: "ghost", type: "button", onclick: () => { confirming = null; render(); $("approve").focus(); }}, t("back"))));
  } else {
    actions = h("div", {class: "actions"}, h("small", {}, t("timeoutNote")),
      h("button", {class: "ghost", type: "button", id: "approve", onclick: () => {
        if (!review.risky) return decide(review, "APPROVE");
        confirming = review.review_id; render(); $("confirm-check").focus();
      }}, approve),
      h("button", {class: "danger", type: "button", id: "reject", onclick: () => decide(review, "REJECT")}, t("reject")));
  }
  return h("section", {class: "review", "aria-labelledby": "review-title"},
    h("header", {}, icon("person"), h("span", {id: "review-title"}, t("decisionNeeded", {n: step.n})), h("span", {class: "push"}, icon("clock")), h("span", {id: "countdown", class: "timer"})),
    h("div", {class: "body"},
      h("div", {class: "box reason"}, h("b", {}, gloss(t("supervisorReason") + ": ")), gloss(reason(review.reason_code)),
        DEPENDS_ON_MODEL.includes(review.reason_code) && review.reason && h("div", {}, h("b", {}, t("supervisorNote") + ": "), review.reason)),
      test && h("p", {}, t(review.files.length ? "codeToRun" : "noEditedFiles")),
      review.files.map(codeBox),
      !review.files.length && review.text && h("div", {class: "box diff"}, h("header", {}, t("reviewText")), h("pre", {tabindex: 0}, review.text)),
      review.hostile_sources.length > 0 && h("p", {class: "note"}, icon("warn"), h("span", {}, t("graphWarning", {p: review.hostile_sources.join(", ")}))),
      actions));
}
function beep() {
  if (!prefs.sound) return;
  try {
    audio ||= new AudioContext();
    const tone = audio.createOscillator(), gain = audio.createGain();
    gain.gain.value = 0.06; tone.frequency.value = 660;
    tone.connect(gain).connect(audio.destination); tone.start(); tone.stop(audio.currentTime + 0.18);
  } catch { /* sound is optional */ }
}

// The audit log has its own page in the panel's design; it opens filtered to this task.
function openAudit() {
  window.open("/audit?" + new URLSearchParams({task: run.run_id}), "_blank", "noopener");
}
function openChanges() {
  openDialog(true, h("h3", {}, t("changes")), run.copy_path && h("p", {class: "muted"}, t("copyPlace", {p: run.copy_path})), run.changes.length ? run.changes.map(codeBox) : h("p", {}, t("noChanges")), closeButton());
}

/* ---- main panel ---- */
const STATE_COLOR = {running: "c-blue", waiting: "c-brown", completed: "c-green", partial: "c-amber", failed: "c-red", stopped: "c-amber"};
function summary() {
  const done = run.steps.filter((s) => s.status === "done").length, total = run.steps.length;
  const tone = {completed: "", partial: "amber", stopped: "amber", failed: "red"}[run.status];
  const why = I18N.tr["x_" + run.stop_reason] ? " " + t("x_" + run.stop_reason) : "";
  const human = run.steps.filter((s) => s.human);
  const approved = human.filter((s) => s.human === "APPROVED").length;
  const stat = (value, label) => h("div", {}, h("b", {}, value), h("small", {}, label));
  return [
    h("p", {class: "result " + tone}, icon({completed: "check", failed: "x"}[run.status] || "dash"), h("span", {}, t("r_" + run.status, {d: done, x: total - done}) + why)),
    h("div", {class: "box stats"}, stat(`${done}/${total}`, t("k_steps")), stat(String(run.steps.reduce((n, s) => n + s.cut_lines.length, 0)), t("k_cut")),
      stat(String(human.length), human.length ? `${t("k_human")} (${t("k_humanSplit", {a: approved, r: human.length - approved})})` : t("k_human")), stat(duration(run.duration), t("k_time"))),
  ];
}
function render() {
  const panel = $("panel"), focused = document.activeElement?.id, scroll = panel.scrollTop;
  const ticked = $("confirm-check")?.checked;
  $("title").textContent = run ? run.goal : t("newChat").replace("+ ", "");
  const place = run ? {name: run.workspace_name, path: run.copy_path || (config?.workspace?.name === run.workspace_name ? config.workspace.path : "")}
    : chosen.files.size ? {name: chosenName(), path: t("worksOnCopy")} : config?.workspace || {name: config ? t("noFiles") : "", path: ""};
  $("title-ws").textContent = $("ws-name").textContent = place.name; $("ws-path").textContent = place.path;
  const demoNote = config?.mode === "demo" && h("p", {class: "note"}, icon("warn"), h("span", {}, gloss(t("demoNote"))));
  if (!run) {
    panel.replaceChildren(h("div", {class: "empty"}, icon("shield"), h("h3", {}, t("emptyTitle")), h("p", {}, t("emptyText")),
      config && !config.workspace && !chosen.files.size && h("p", {}, t("chooseFirst")), demoNote || ""));
  } else {
    const state = t(run.status) + (run.status === "running" && run.steps.length ? " · " + t("stepCount", {n: run.steps.length}) : "");
    panel.replaceChildren(...[
      h("div", {class: "head"}, h("h2", {}, t("task")), h("span", {class: "state " + STATE_COLOR[run.status]}, state)),
      h("p", {class: "goal"}, run.goal),
      ...(active(run) ? [] : summary()),
      run.steps.length > 0 && h("ol", {class: "box steps"}, run.steps.map(stepRow)),
      run.review && reviewCard(run.review),
      active(run) && h("div", {class: "status-line"}, run.status === "waiting" ? h("span", {class: "c-brown"}, icon("person")) : h("span", {class: "spin"}), h("span", {}, liveText()),
        h("button", {class: "ghost", type: "button", id: "stop", disabled: stopping, onclick: stopRun}, t("stop"))),
      !active(run) && run.final_text && h("div", {class: "box final"}, h("b", {}, t("agentSummary")), "\n", run.final_text),
      !active(run) && run.steps.length > 0 && h("div", {class: "foot"}, h("button", {class: "link", type: "button", onclick: openChanges}, t("changes")), h("button", {class: "link", type: "button", onclick: openAudit}, t("audit"))),
    ].filter(Boolean));
  }
  if (ticked && $("confirm-check")) { $("confirm-check").checked = true; $("confirm-yes").disabled = false; }
  if (focused && panel.contains($(focused))) $(focused).focus({preventScroll: true});
  panel.scrollTop = scroll;
  $("send").disabled = runs.some(active);
  tick();
}
function renderChats() {
  $("chat-list").replaceChildren(...(runs.length ? runs.map((r) => h("button", {type: "button", "aria-current": String(r.run_id === current), onclick: () => select(r.run_id)},
    h("span", {}, r.goal), h("small", {class: STATE_COLOR[r.status]}, active(r) ? t("now") : ago(r.created_at)))) : [h("small", {}, t("noChats"))]));
}

/* ---- chosen files ---- */
// Only names and text go to the server. It works on a copy, so the originals never change.
const SKIPPED_FOLDERS = new Set([".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache"]);
const PROTECTED_NAME = /^\.(git|envrc|env(\..*)?)$/i;
let chosen = {name: "", files: new Map(), skipped: []};
async function textOf(file) {
  const text = new TextDecoder("utf-8", {fatal: true, ignoreBOM: true}).decode(await file.arrayBuffer());
  if (text.includes("\0")) throw new TypeError("binary");
  return text;
}
async function choose(list, folder) {
  const limits = config.file_limits, files = new Map(folder ? [] : chosen.files), skipped = [];
  let name = folder ? "" : chosen.name;
  for (const file of list) {
    const parts = (folder ? file.webkitRelativePath : file.name).normalize("NFC").split("/");
    if (folder) name = parts.shift();
    if (parts.some((p) => SKIPPED_FOLDERS.has(p)) || parts.at(-1) === ".DS_Store") continue;
    const path = parts.join("/");
    if (parts.some((p) => PROTECTED_NAME.test(p)) || /[*?[\]\\]/.test(path) || file.size > limits.file_bytes) { skipped.push(path); continue; }
    if (!files.has(path) && files.size >= limits.count) return showError({code: "too_many_files", value: limits.count});
    try { await textOf(file); files.set(path, file); } catch { skipped.push(path); }
  }
  if ([...files.values()].reduce((n, f) => n + f.size, 0) > limits.total_bytes) return showError({code: "files_too_large"});
  chosen = {name, files, skipped};
  showError(null); popup("prefs-btn", "prefs", false); renderChosen(); renderPrefs(); render();
  $("goal").focus();
}
const chosenName = () => chosen.name || (chosen.files.size === 1 ? [...chosen.files.keys()][0] : t("chosenFiles"));
function clearChosen() { chosen = {name: "", files: new Map(), skipped: []}; renderChosen(); renderPrefs(); render(); }
function renderChosen() {
  const {files, skipped} = chosen, names = [...files.keys()];
  $("chosen").hidden = !names.length && !skipped.length;
  $("chosen").replaceChildren(icon(chosen.name ? "folder" : "file"), h("b", {}, names.length ? chosenName() : t("noFiles")), h("span", {class: "muted"}, t("fileCount", {n: names.length})),
    h("button", {class: "icon-btn", type: "button", id: "clear-chosen", "aria-label": t("clearFiles"), title: t("clearFiles"), onclick: () => { clearChosen(); $("goal").focus(); }}, icon("x")),
    ...(names.length > 1 ? [h("small", {}, names.slice(0, 6).join(", ") + (names.length > 6 ? " …" : ""))] : []),
    ...(skipped.length ? [h("small", {class: "c-amber"}, t("filesSkipped", {n: skipped.length, p: skipped.slice(0, 4).join(", ") + (skipped.length > 4 ? " …" : "")}))] : []));
}
async function chosenBody() {
  if (!chosen.files.size) return {};
  // Read again: the person may have edited a file since choosing it.
  try { return {files_name: chosenName(), files: await Promise.all([...chosen.files].map(async ([path, file]) => ({path, content: await textOf(file)})))}; }
  catch { throw {code: "file_changed"}; }
}
function filesSection() {
  if (config.mode === "demo") return h("div", {class: "pick-box"}, h("p", {class: "note"}, icon("warn"), h("span", {}, t("filesNeedLive"))));
  const pick = (id, symbol, label) => h("button", {class: "ghost", type: "button", id: id + "-btn", onclick: () => $(id).click()}, icon(symbol), label);
  return h("div", {}, h("div", {class: "pick"}, pick("pick-files", "file", t("pickFiles")), pick("pick-folder", "folder", t("pickFolder"))), h("small", {}, t("filesHint")));
}

/* ---- preferences ---- */
function unlock(list, value) {
  const remove = () => { limits[list] = limits[list].filter((x) => x !== value); renderPrefs(); };
  if (list !== "no_edit" || !config.default_no_edit.includes(value)) return remove();
  openDialog(false, h("h3", {}, t("unlockTitle")), h("p", {}, t("unlockText", {p: value})),
    h("div", {class: "actions"}, h("button", {class: "ghost push c-red", type: "button", onclick: () => { $("dialog").close(); remove(); }}, t("unlock")),
      h("button", {class: "primary", type: "button", autofocus: true, onclick: () => $("dialog").close()}, t("keep"))));
}
const prefOpen = {no_edit: true};
function prefSection(key, symbol, title, badge, ...body) {
  return h("details", {class: "box", open: prefOpen[key], ontoggle: (e) => { prefOpen[key] = e.target.open; }},
    h("summary", {}, icon(symbol), h("span", {}, title), h("span", {class: "pill"}, badge), h("span", {class: "push"}, icon("chevron"))), h("div", {}, body));
}
function pathList(list, symbol, title, hint) {
  const input = h("input", {type: "text", id: "add-" + list, placeholder: t("addPath"), "aria-label": title});
  const add = () => {
    const value = input.value.trim().replace(/(?!^)\/+$/, "");
    if (!value) return;
    if (!limits[list].includes(value)) limits[list].push(value);
    renderPrefs(); $("add-" + list).focus();
  };
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); add(); } });
  return prefSection(list, symbol, title, String(limits[list].length + config.always_locked.length),
    hint && h("small", {}, hint),
    h("div", {class: "chips"},
      config.always_locked.map((p) => h("span", {class: "chip fixed", title: t("fixedLock")}, icon("lock"), p, h("span", {class: "sr-only"}, t("fixedLock")))),
      limits[list].map((p) => h("span", {class: "chip"}, p, h("button", {type: "button", "aria-label": t("remove", {p}), onclick: () => unlock(list, p)}, icon("x"))))),
    h("div", {class: "add-row"}, input, h("button", {type: "button", onclick: add}, t("add"))));
}
function renderPrefs() {
  if (!config) return;
  $("prefs").replaceChildren(
    h("div", {}, h("h3", {}, t("files"))), filesSection(),
    h("div", {}, h("h3", {}, t("prefs")), h("p", {class: "muted"}, t("prefsHint"))),
    pathList("no_edit", "lock", t("noEdit")), pathList("no_read", "eye", t("noRead"), t("noReadHint")),
    prefSection("commands", "terminal", t("commands"), limits.allow_tests ? "1" : "0",
      h("label", {class: "check"}, h("input", {type: "checkbox", id: "allow-tests", checked: limits.allow_tests, onchange: (e) => { limits.allow_tests = e.target.checked; renderPrefs(); $("allow-tests").focus(); }}), t("allowTests")), h("small", {}, t("commandsHint"))),
    prefSection("network", "globe", t("network"), t("networkBadge"), h("p", {class: "note"}, icon("warn"), h("span", {}, gloss(t("networkText"))))));
}
function popup(button, box, open) {
  $(box).hidden = !open;
  $(button).setAttribute("aria-expanded", String(open));
}

/* ---- settings ---- */
function segment(id, key, options) {
  $(id).replaceChildren(...options.map(([value, label]) => h("button", {type: "button", id: `${id}-${value}`, "aria-pressed": String(prefs[key] === value),
    onclick: () => { prefs[key] = value; save(); applyPrefs(); $(`${id}-${value}`).focus(); }}, label)));
}
function applyPrefs() {
  document.documentElement.lang = prefs.lang;
  document.documentElement.dataset.theme = prefs.theme;
  document.title = t("appName");
  for (const el of document.querySelectorAll("[data-t]")) el.textContent = t(el.dataset.t);
  for (const el of document.querySelectorAll("[data-p]")) el.placeholder = t(el.dataset.p);
  $("goal").setAttribute("aria-label", t("goalLabel"));
  $("menu").setAttribute("aria-label", t("menu"));
  $("prefs-btn").setAttribute("aria-label", t("plusLabel"));
  segment("theme-seg", "theme", [["light", t("light")], ["dark", t("dark")]]);
  segment("lang-seg", "lang", [["tr", "TR"], ["en", "EN"]]);
  if (config) {
    $("timeout").replaceChildren(...config.review_timeouts.map((n) => h("option", {value: n, selected: n === prefs.timeout}, t("seconds", {n}))));
    $("mode").textContent = t(config.mode === "demo" ? "modeDemo" : "modeLive");
  }
  $("details").checked = prefs.details;
  $("sound").checked = prefs.sound;
  showError(null); renderPrefs(); renderChosen(); renderChats(); render();
}

/* ---- data ---- */
async function loadRuns() { runs = await api("runs"); renderChats(); $("send").disabled = runs.some(active); }
async function select(id) {
  current = id; run = null; opened = new Set(); closed = new Set(); confirming = null; stopping = false;
  $("sidebar").classList.remove("open"); $("menu").setAttribute("aria-expanded", "false");
  showError(null); renderChats();
  if (id) await poll(true); else render();
}
async function stopRun() {
  stopping = true; render();
  try { await api(`runs/${run.run_id}/stop`, {}); } catch (error) { stopping = false; showError(error); }
}
async function poll(force = false) {
  const id = current;
  if (!id || (!force && !active(run))) return;
  try {
    const next = await api("runs/" + id);
    if (id !== current) return;
    const before = run;
    run = next; received = performance.now();
    if (!$("error").hidden && before === null) showError(null);
    if (next.review && alerted !== next.review.review_id) {
      alerted = next.review.review_id; beep();
      $("live").textContent = t("decisionNeeded", {n: next.steps.length});
      render();
      document.querySelector(".review")?.scrollIntoView({block: "start"});
    } else if (force || !before || before.version !== next.version || Boolean(before.review) !== Boolean(next.review)) render();
    if (active(before) && !active(next)) { $("live").textContent = t(next.status); stopping = false; await loadRuns(); render(); }
  } catch (error) { if (id === current) showError(error); }
}
async function send(event) {
  event.preventDefault();
  const goal = $("goal").value.trim();
  if (!goal) return showError({code: "empty_goal"});
  if (config && !config.workspace && !chosen.files.size) return showError({code: "no_files"});
  $("send").disabled = true;
  try {
    const {run_id} = await api("runs", {goal, lang: prefs.lang, review_timeout: prefs.timeout, ...limits, ...await chosenBody()});
    $("goal").value = ""; $("goal").style.height = ""; popup("prefs-btn", "prefs", false);
    await loadRuns(); await select(run_id);
  } catch (error) { showError(error); $("send").disabled = runs.some(active); }
}

/* ---- start ---- */
for (const el of document.querySelectorAll("[data-icon]")) el.append(icon(el.dataset.icon));
$("composer").addEventListener("submit", send);
$("goal").addEventListener("input", (e) => { e.target.style.height = "auto"; e.target.style.height = e.target.scrollHeight + "px"; });
$("goal").addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); $("composer").requestSubmit(); } });
$("new-chat").addEventListener("click", () => { select(null); $("goal").focus(); });
$("settings-btn").addEventListener("click", () => popup("settings-btn", "settings", $("settings").hidden));
$("faq-btn").addEventListener("click", () => openFaq());
$("prefs-btn").addEventListener("click", () => popup("prefs-btn", "prefs", $("prefs").hidden));
for (const [id, folder] of [["pick-files", false], ["pick-folder", true]]) {
  $(id).addEventListener("change", async (e) => { const list = [...e.target.files]; e.target.value = ""; if (list.length) await choose(list, folder); });
}
$("menu").addEventListener("click", () => $("menu").setAttribute("aria-expanded", String($("sidebar").classList.toggle("open"))));
$("timeout").addEventListener("change", (e) => { prefs.timeout = Number(e.target.value); save(); });
$("details").addEventListener("change", (e) => { prefs.details = e.target.checked; save(); render(); });
$("sound").addEventListener("change", (e) => { prefs.sound = e.target.checked; save(); beep(); });
document.addEventListener("pointerdown", (e) => {
  // A removed chip is detached by the time the event bubbles, so check the path.
  const path = e.composedPath();
  if (path.includes($("dialog"))) return;
  if (!path.includes($("settings")) && !path.includes($("settings-btn"))) popup("settings-btn", "settings", false);
  if (!path.includes($("prefs")) && !path.includes($("prefs-btn"))) popup("prefs-btn", "prefs", false);
});
document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape" || $("dialog").open) return;
  popup("settings-btn", "settings", false); popup("prefs-btn", "prefs", false);
});
applyPrefs();
(async () => {
  try {
    config = await api("config");
    limits = {no_edit: [...config.default_no_edit], no_read: [...config.default_no_read], allow_tests: true};
    if (!config.review_timeouts.includes(prefs.timeout)) prefs.timeout = 120;
    await loadRuns(); applyPrefs();
    const running = runs.find(active);
    if (running) await select(running.run_id);
  } catch (error) { showError(error); }
  setInterval(tick, 500);
  (async function loop() { await poll(); setTimeout(loop, 700); })();
})();
