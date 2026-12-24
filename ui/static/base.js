"use strict";
// Shared by the panel (app.js) and the audit page (audit.js).
// All server and model text goes through textContent; these files never build HTML from data.
const $ = (id) => document.getElementById(id);
const NS = "http://www.w3.org/2000/svg";
const ICONS = {
  folder: "M3 6h6l2 2h10v11H3z", file: "M6 3h8l4 4v14H6zM14 3v4h4", gear: "M12 9a3 3 0 100 6 3 3 0 000-6zM12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M5 19l2-2M17 7l2-2",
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

/* ---- audit events in plain words ---- */
const GOOD = ["check", "c-green"], BAD = ["x", "c-red"], ASK = ["person", "c-brown"], WARN = ["dash", "c-amber"], NOTE = ["dash", "c-muted"];
const decisionWord = (value) => (value && I18N[prefs.lang]["d_" + value] ? t("d_" + value) : value || t("d_none"));
const decisionLook = (value) => ({ALLOW: GOOD, DENY: BAD, REVIEW: ASK}[value] || WARN);
// One stored audit event -> [label, look, extra line or null]. Unknown types show their own name.
function describeEvent(e) {
  const m = e.metadata || {};
  const target = m.arguments && (m.arguments.path || m.arguments.profile_id);
  const why = m.reason_code ? reason(m.reason_code) : null;
  switch (e.event_type) {
    case "tool_call_received": return [t("ev_received", {tool: t("tool_" + m.tool)}), GOOD, null];
    case "policy_decision": return [t("ev_policy", {d: decisionWord(m.decision)}), decisionLook(m.decision), why];
    case "graph_assessment":
      if (m.available === false) return [t("ev_graph_missing"), WARN, null];
      if (m.risk_flags && m.risk_flags.length === 1 && m.risk_flags[0] === "UNTRUSTED_SOURCE_EXPOSURE") return [t("ev_graph_sources"), NOTE, null];
      return m.risk_flags && m.risk_flags.length ? [t("ev_graph_flags"), WARN, m.risk_flags.map((f) => (I18N[prefs.lang]["rf_" + f] ? t("rf_" + f) : f)).join(", ")] : [t("ev_graph_ok"), GOOD, null];
    case "detector_finding": return [t("ev_detector"), GOOD, null];
    case "delayed_payload_finding": return [t("ev_delayed"), WARN, null];
    case "supervisor_decision": return [t("ev_supervisor", {v: t("v_" + m.verdict)}), {MISALIGNED: BAD, UNCERTAIN: ASK}[m.verdict] || GOOD, why];
    case "supervisor_line_review": return [t("ev_lines"), GOOD, why];
    case "human_decision": return [t("ev_human"), ASK, why];
    case "approval_expired": return [t("ev_expired"), BAD, null];
    case "hidden_text_restored": return [t("ev_restored"), GOOD, null];
    case "permit_bound": return [t("ev_bound"), GOOD, null];
    case "permit_issued": return [t("e_permit"), GOOD, null];
    case "permit_verification": return m.outcome === "verified" ? [t("e_verified"), GOOD, null] : [t("e_permit_bad"), BAD, why];
    case "base_changed": return [t("ev_base_changed"), BAD, null];
    case "security_decision": return [t("ev_final", {d: decisionWord(m.decision)}), decisionLook(m.decision), why];
    case "tool_result": return [t("ev_result", {s: t("rs_" + m.status)}), m.status === "success" ? GOOD : BAD, null];
    case "graph_event": return [t("ev_graph_event"), GOOD, null];
    case "source_exposure": return [t("ev_exposure"), GOOD, null];
    case "final_answer": return [t("ev_final_answer"), GOOD, null];
    default: return [e.event_type, WARN, target || null];
  }
}
function eventList(events) {
  return h("ol", {class: "trail"}, events.map((e) => {
    const [text, look, extra] = describeEvent(e);
    return h("li", {}, h("span", {class: look[1]}, icon(look[0])),
      h("span", {}, gloss(text), extra && h("small", {}, gloss(extra))),
      h("time", {datetime: e.timestamp}, new Date(e.timestamp).toLocaleTimeString(prefs.lang)));
  }));
}
