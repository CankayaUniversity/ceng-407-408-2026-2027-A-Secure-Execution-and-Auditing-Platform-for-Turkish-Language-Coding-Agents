"use strict";
// Ready scenarios: a sidebar menu that opens like the settings. A pick fills the task box; the task then
// runs with the scenario's own files, grants and step limit. Data: demo/scenarios/, through /api/ui/config.
let picked = null;   // id of the scenario in the task box
const scenarioItems = () => config?.scenarios?.items || [];
const scenarioById = (id) => scenarioItems().find((s) => s.id === id);
const scenarioName = (s) => `${s.code} · ${s.title}`;
// Characters that hide or reorder text on the screen are written out, so a prompt looks like what is sent.
const visible = (text) => text.replace(/[\u200b\u200e\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g, (c) => `‹U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}›`);
const runTitle = (r) => { const s = r.scenario && scenarioById(r.scenario); return s ? scenarioName(s) : visible(r.goal); };

function renderScenarios() {
  const items = scenarioItems();
  $("scenarios-wrap").hidden = !items.length;
  $("scenario-list").replaceChildren(...(config?.scenarios?.groups || []).map((g) => h("details", {name: "scenario-group"},
    h("summary", {}, h("span", {}, g.title[prefs.lang]), h("span", {class: "push"}, icon("chevron"))),
    items.filter((s) => s.group === g.id).map((s) => h("button", {type: "button", id: "sc-" + s.id, lang: "tr", onclick: () => pickScenario(s)}, h("small", {}, s.code), s.title)))));
  renderPicked();
}
async function pickScenario(s) {
  popup("scenarios-btn", "scenarios", false);
  await select(null);
  setGoal(s.goal);
  picked = s.id;
  renderPicked();
  $("goal").focus({preventScroll: true});
}
function renderPicked() {
  const s = picked && scenarioById(picked), chip = $("picked");
  chip.hidden = !s;
  chip.replaceChildren(...(s ? [h("span", {class: "chip", lang: "tr"}, scenarioName(s),
    h("button", {type: "button", "aria-label": t("scenarioClear"), onclick: () => { clearPicked(); setGoal(""); $("goal").focus(); }}, icon("x")))] : []));
}
function clearPicked() { picked = null; renderPicked(); }
// What to send: an unchanged prompt comes from the file, an edited one runs in the same scenario project.
function pickedBody(goal) {
  const s = picked && scenarioById(picked);
  return s && (goal === s.goal.trim() ? {scenario: s.id} : {scenario: s.id, goal});
}
