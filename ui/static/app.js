"use strict";
// All server and model text goes through textContent; this file never builds HTML from data.
const $ = (id) => document.getElementById(id);
const NS = "http://www.w3.org/2000/svg";
const ICONS = {
  folder: "M3 6h6l2 2h10v11H3z", gear: "M12 9a3 3 0 100 6 3 3 0 000-6zM12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M5 19l2-2M17 7l2-2",
  chevron: "M6 9l6 6 6-6", plus: "M12 5v14M5 12h14", menu: "M4 7h16M4 12h16M4 17h16", check: "M5 13l4 4L19 7", x: "M6 6l12 12M18 6L6 18",
  dash: "M6 12h12", person: "M12 4a4 4 0 100 8 4 4 0 000-8zM4 21c0-5 4-7 8-7s8 2 8 7z", clock: "M12 5a8 8 0 100 16 8 8 0 000-16zM12 9v4l2 2M10 2h4",
  warn: "M12 4L2 20h20zM12 10v4M12 17v.5", help: "M12 3a9 9 0 100 18 9 9 0 000-18zM9.5 9.5a2.5 2.5 0 015 0c0 2-2.5 2-2.5 4M12 17v.5", search: "M10.5 4a6.5 6.5 0 100 13 6.5 6.5 0 000-13zM15.5 15.5L20 20", shield: "M12 3l8 3v6c0 5-4 8-8 9-4-1-8-4-8-9V6zM8.5 12l2.5 2.5L16 9.5", lock: "M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 017 0v3",
  eye: "M3 3l18 18M10 6a10 10 0 0111 6 14 14 0 01-3 4M6 8a14 14 0 00-3 4c2 4 5 6 9 6l3-.5", terminal: "M5 7l4 4-4 4M12 17h7", globe: "M12 3a9 9 0 100 18 9 9 0 000-18zM3 12h18M12 3c5 5 5 13 0 18M12 3c-5 5-5 13 0 18",
};
function icon(name) {
  const svg = document.createElementNS(NS, "svg");
  for (const [k, v] of Object.entries({viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": 2, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true"})) svg.setAttribute(k, v);
  const path = document.createElementNS(NS, "path");
  path.setAttribute("d", ICONS[name]);
  svg.append(path);
  return svg;
}
function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...children.flat().filter((c) => c !== null && c !== undefined && c !== false));
  return el;
}

const saved = (() => { try { return JSON.parse(localStorage.getItem("guvenli-ajan") || "{}"); } catch { return {}; } })();
const prefs = {
  lang: saved.lang === "en" ? "en" : "tr",
  theme: saved.theme || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"),
  timeout: saved.timeout || 120, details: saved.details !== false, sound: saved.sound === true,
};
const save = () => { try { localStorage.setItem("guvenli-ajan", JSON.stringify(prefs)); } catch { /* private mode */ } };
const t = (key, values = {}) => (I18N[prefs.lang][key] ?? key).replace(/\{(\w+)\}/g, (_, k) => values[k]);
const reason = (code) => (I18N[prefs.lang]["c_" + code] ? t("c_" + code) : code);

/* ---- glossary: tooltips on known terms ---- */
const TERMS = FAQ.flatMap((entry) => entry.words.map((word) => [word, entry])).sort((a, b) => b[0].length - a[0].length);
const escape = (word) => word.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const TERM_RE = new RegExp(`(?<![\\p{L}_])(${TERMS.map(([w]) => escape(w)).join("|")})(?![\\p{L}_])`, "gu");
// Split a text into plain parts and term buttons; the button shows a short note and opens the FAQ.
function gloss(text) {
  if (typeof text !== "string" || !TERMS.length) return [text];
  const parts = [];
  let last = 0;
  for (const match of text.matchAll(TERM_RE)) {
    const entry = TERMS.find(([w]) => w === match[1])[1];
    parts.push(text.slice(last, match.index),
      // A span, not a button: a button is an inline block and lets the line break before a comma.
      h("span", {role: "button", tabindex: 0, class: "term", title: entry[prefs.lang].short, "aria-label": `${match[1]}: ${entry[prefs.lang].short}`,
        onclick: () => openFaq(entry.id), onkeydown: (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openFaq(entry.id); } }}, match[1]));
    last = match.index + match[1].length;
  }
  parts.push(text.slice(last));
  return parts.filter((part) => part !== "");
}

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
    else if (e.name === "graph_assessment") { text = t("e_graph_" + e.state); if (e.state !== "OK") look = ["dash", "c-amber"]; }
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

/* ---- dialogs ---- */
function openDialog(wide, ...children) {
  const dialog = $("dialog");
  dialog.className = wide ? "wide" : "";
  dialog.replaceChildren(h("div", {}, ...children));
  if (!dialog.open) dialog.showModal();
}
const closeButton = () => h("div", {class: "actions"}, h("button", {class: "ghost push", type: "button", onclick: () => $("dialog").close()}, t("close")));
async function openAudit() {
  try {
    const data = await api(`runs/${run.run_id}/audit`);
    const value = (m) => [m.decision || m.outcome || m.status, m.reason_code].filter(Boolean).join(" · ");
    openDialog(true, h("h3", {}, t("auditTitle")),
      h("p", {class: data.integrity === "verified" ? "c-green" : "c-red"}, t(data.integrity === "verified" ? "i_ok" : "i_bad")),
      h("div", {class: "audit"}, data.requests.map((r) => h("section", {}, h("b", {}, `${r.n}. ${r.kind} · ${r.target}`),
        h("table", {}, h("tbody", {}, r.events.map((e) => h("tr", {}, h("td", {}, new Date(e.timestamp).toLocaleTimeString(prefs.lang)), h("td", {}, e.event_type), h("td", {}, value(e.metadata))))))))),
      h("a", {class: "link", href: "/audit", target: "_blank", rel: "noopener"}, t("auditFull")), closeButton());
  } catch (error) { showError(error); }
}
function openChanges() {
  openDialog(true, h("h3", {}, t("changes")), run.changes.length ? run.changes.map(codeBox) : h("p", {}, t("noChanges")), closeButton());
}

/* ---- FAQ and glossary ---- */
// Compare without case and Turkish letters, so "izin" finds "İzin" and "sifre" finds "şifre".
const fold = (text) => text.toLocaleLowerCase(prefs.lang).replace(/ı/g, "i").normalize("NFD").replace(/\p{M}/gu, "");
function openFaq(focus = null) {
  const search = h("input", {type: "search", id: "faq-search", placeholder: t("faqSearch"), "aria-label": t("faqSearch"), autocomplete: "off"});
  const list = h("div", {class: "faq-list"});
  const show = () => {
    const words = fold(search.value).split(/\s+/).filter(Boolean);
    const hit = (entry) => { const text = fold([entry.id, ...entry.words, ...Object.values(entry[prefs.lang])].join(" ")); return words.every((w) => text.includes(w)); };
    const group = (cat, title) => {
      const entries = FAQ.filter((entry) => entry.cat === cat && hit(entry));
      return entries.length > 0 && h("section", {}, h("h4", {}, title), entries.map((entry) => {
        const text = entry[prefs.lang];
        return h("details", {class: "box", id: "faq-" + entry.id, open: entry.id === focus || words.length > 0},
          h("summary", {}, h("span", {}, text.title), h("span", {class: "push"}, icon("chevron"))),
          h("div", {}, text.short && h("p", {class: "lead"}, text.short), h("p", {}, text.body)));
      }));
    };
    const groups = [group("term", t("faqTerms")), group("faq", t("faqQuestions"))].filter(Boolean);
    list.replaceChildren(...(groups.length ? groups : [h("p", {class: "muted"}, t("faqEmpty"))]));
  };
  search.addEventListener("input", () => { focus = null; show(); });
  show();
  openDialog(true, h("h3", {}, t("faq")), h("p", {class: "muted"}, t("faqHint")),
    h("div", {class: "faq-search"}, icon("search"), search), list, closeButton());
  if (focus) $("faq-" + focus)?.scrollIntoView({block: "start"}); else search.focus();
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
  $("title-ws").textContent = config?.workspace.name || "";
  const demoNote = config?.mode === "demo" && h("p", {class: "note"}, icon("warn"), h("span", {}, gloss(t("demoNote"))));
  if (!run) {
    panel.replaceChildren(h("div", {class: "empty"}, icon("shield"), h("h3", {}, t("emptyTitle")), h("p", {}, t("emptyText")), demoNote));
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
  $("prefs-btn").setAttribute("aria-label", t("prefs"));
  segment("theme-seg", "theme", [["light", t("light")], ["dark", t("dark")]]);
  segment("lang-seg", "lang", [["tr", "TR"], ["en", "EN"]]);
  if (config) {
    $("timeout").replaceChildren(...config.review_timeouts.map((n) => h("option", {value: n, selected: n === prefs.timeout}, t("seconds", {n}))));
    $("mode").textContent = t(config.mode === "demo" ? "modeDemo" : "modeLive");
  }
  $("details").checked = prefs.details;
  $("sound").checked = prefs.sound;
  showError(null); renderPrefs(); renderChats(); render();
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
  $("send").disabled = true;
  try {
    const {run_id} = await api("runs", {goal, lang: prefs.lang, review_timeout: prefs.timeout, ...limits});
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
    $("ws-name").textContent = config.workspace.name; $("ws-path").textContent = config.workspace.path;
    await loadRuns(); applyPrefs();
    const running = runs.find(active);
    if (running) await select(running.run_id);
  } catch (error) { showError(error); }
  setInterval(tick, 500);
  (async function loop() { await poll(); setTimeout(loop, 700); })();
})();
