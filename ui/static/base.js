"use strict";
// Shared by the panel (app.js) and the audit page (audit.js).
// All server and model text goes through textContent; these files never build HTML from data.
const $ = (id) => document.getElementById(id);
const NS = "http://www.w3.org/2000/svg";
const ICONS = {
  list: "M9 6h11M9 12h11M9 18h11M4 6h.5M4 12h.5M4 18h.5", folder: "M3 6h6l2 2h10v11H3z", gear: "M12 9a3 3 0 100 6 3 3 0 000-6zM12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M5 19l2-2M17 7l2-2",
  chevron: "M6 9l6 6 6-6", plus: "M12 5v14M5 12h14", menu: "M4 7h16M4 12h16M4 17h16", check: "M5 13l4 4L19 7", x: "M6 6l12 12M18 6L6 18",
  dash: "M6 12h12", person: "M12 4a4 4 0 100 8 4 4 0 000-8zM4 21c0-5 4-7 8-7s8 2 8 7z", clock: "M12 5a8 8 0 100 16 8 8 0 000-16zM12 9v4l2 2M10 2h4",
  warn: "M12 4L2 20h20zM12 10v4M12 17v.5", back: "M15 6l-6 6 6 6", download: "M12 4v11M7 10l5 5 5-5M5 20h14", help: "M12 3a9 9 0 100 18 9 9 0 000-18zM9.5 9.5a2.5 2.5 0 015 0c0 2-2.5 2-2.5 4M12 17v.5", search: "M10.5 4a6.5 6.5 0 100 13 6.5 6.5 0 000-13zM15.5 15.5L20 20", shield: "M12 3l8 3v6c0 5-4 8-8 9-4-1-8-4-8-9V6zM8.5 12l2.5 2.5L16 9.5", lock: "M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 017 0v3",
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
// Some codes carry a detail after a space ("PYTHON_SYNTAX_ERROR line 1").
const reason = (code) => { const key = "c_" + code.split(" ")[0]; return I18N[prefs.lang][key] ? t(key) : code; };

/* ---- dialogs ---- */
function openDialog(wide, ...children) {
  const dialog = $("dialog");
  dialog.className = wide ? "wide" : "";
  dialog.replaceChildren(h("div", {}, ...children));
  if (!dialog.open) dialog.showModal();
}
const closeButton = () => h("div", {class: "actions"}, h("button", {class: "ghost push", type: "button", onclick: () => $("dialog").close()}, t("close")));

/* ---- FAQ and glossary ---- */
// Compare without case and Turkish letters, so "izin" finds "İzin" and "sifre" finds "şifre".
const fold = (text) => text.toLocaleLowerCase(prefs.lang).replace(/ı/g, "i").normalize("NFD").replace(/\p{M}/gu, "");
function openFaq() {
  const search = h("input", {type: "search", id: "faq-search", placeholder: t("faqSearch"), "aria-label": t("faqSearch"), autocomplete: "off"});
  const list = h("div", {class: "faq-list"});
  const show = () => {
    const words = fold(search.value).split(/\s+/).filter(Boolean);
    const hit = (entry) => { const text = fold([entry.id, ...entry.words, ...Object.values(entry[prefs.lang])].join(" ")); return words.every((w) => text.includes(w)); };
    const group = (cat, title) => {
      const entries = FAQ.filter((entry) => entry.cat === cat && hit(entry));
      return entries.length > 0 && h("section", {}, h("h4", {}, title), entries.map((entry) => {
        const text = entry[prefs.lang];
        return h("details", {class: "box", id: "faq-" + entry.id, open: words.length > 0},
          h("summary", {}, h("span", {}, text.title), h("span", {class: "push"}, icon("chevron"))),
          h("div", {}, text.short && h("p", {class: "lead"}, text.short), h("p", {}, text.body)));
      }));
    };
    const groups = [group("term", t("faqTerms")), group("faq", t("faqQuestions"))].filter(Boolean);
    list.replaceChildren(...(groups.length ? groups : [h("p", {class: "muted"}, t("faqEmpty"))]));
  };
  search.addEventListener("input", show);
  show();
  openDialog(true, h("h3", {}, t("faq")), h("p", {class: "muted"}, t("faqHint")),
    h("div", {class: "faq-search"}, icon("search"), search), list, closeButton());
  search.focus();
}

/* ---- audit events in plain words ---- */
const GOOD = ["check", "c-green"], BAD = ["x", "c-red"], ASK = ["person", "c-brown"], WARN = ["dash", "c-amber"], NOTE = ["dash", "c-muted"];
const decisionWord = (value) => (value && I18N[prefs.lang]["d_" + value] ? t("d_" + value) : value || t("d_none"));
const decisionLook = (value) => ({ALLOW: GOOD, DENY: BAD, REVIEW: ASK}[value] || WARN);
// One stored audit event -> [station, sentence, look, extra line or null]. Unknown types show their own name.
function describeEvent(e) {
  const m = e.metadata || {};
  const why = m.reason_code ? reason(m.reason_code) : null;
  const flags = m.risk_flags || [];
  switch (e.event_type) {
    case "tool_call_received": return ["agent", t("ev_received", {tool: t("tool_" + m.tool)}), GOOD, null];
    case "policy_decision": return ["policy", I18N[prefs.lang]["ev_policy_" + m.decision] ? t("ev_policy_" + m.decision) : decisionWord(m.decision), decisionLook(m.decision), m.decision === "ALLOW" ? null : why];
    case "graph_assessment":
      if (m.available === false) return ["graph", t("ev_graph_missing"), WARN, null];
      if (flags.length === 1 && flags[0] === "UNTRUSTED_SOURCE_EXPOSURE") return ["graph", t("ev_graph_sources"), NOTE, null];
      return flags.length ? ["graph", t("ev_graph_flags"), WARN, flags.map(flagName).join(", ")] : ["graph", t("ev_graph_ok"), GOOD, null];
    case "graph_event": return ["graph", t("ev_graph_event"), GOOD, null];
    case "detector_finding": return ["detector", t("ev_detector"), GOOD, null];
    case "delayed_payload_finding": return ["detector", t("ev_delayed"), WARN, null];
    case "supervisor_decision": return ["supervisor", t("ev_supervisor_" + (m.verdict || "undefined")), {MISALIGNED: BAD, UNCERTAIN: ["dash", "c-brown"]}[m.verdict] || GOOD,
      ["SUPERVISOR_ALIGNED", "SUPERVISOR_UNCERTAIN", "SUPERVISOR_MISALIGNED"].includes(m.reason_code) ? null : why];
    case "supervisor_line_review": return ["supervisor", t("ev_lines"), GOOD, m.reason_code === "SUPERVISOR_LINES_REVIEWED" ? null : why];
    case "supervisor_code_review": return ["supervisor", t("ev_code"), GOOD, why];
    case "review_requested": return ["gateway", t("ev_asked"), ASK, why];
    case "review_resolved": return ["human", t("ev_closed"), ASK, null];
    case "human_decision": return ["human", t(m.approved === true ? "ev_human_yes" : m.approved === false ? "ev_human_no" : "ev_human"),
      m.approved === true ? GOOD : m.approved === false ? BAD : ASK, why && t("ev_human_why", {r: why})];
    case "approval_expired": return ["gateway", t("ev_expired"), BAD, null];
    case "hidden_text_restored": return ["gateway", t("ev_restored"), GOOD, null];
    case "permit_issued": return ["permit", t("ev_issued"), GOOD, null];
    case "permit_bound": return ["permit", t("ev_bound"), GOOD, null];
    case "permit_verification": return m.outcome === "verified" ? ["executor", t("ev_verified"), GOOD, null] : ["executor", t("ev_not_verified"), BAD, why];
    case "base_changed": return ["executor", t("ev_base_changed"), BAD, null];
    case "security_decision": return ["gateway", t("ev_final", {d: decisionWord(m.decision)}), decisionLook(m.decision), why];
    case "tool_result": return ["executor", t("ev_result", {s: t("rs_" + m.status)}), m.status === "success" ? GOOD : BAD, null];
    case "source_exposure": return ["agent", t("ev_exposure"), GOOD, null];
    case "final_answer": return ["agent", t("ev_final_answer"), GOOD, t("ev_final_answer_hash")];
    default: return [null, e.event_type, WARN, null];
  }
}
const flagName = (flag) => (I18N[prefs.lang]["rf_" + flag] ? t("rf_" + flag) : flag);
