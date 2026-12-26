"use strict";
// The live line: one step of the task as a request that travels through its real checks.
// Stations and their order follow the version_8 lanes (src/secure_agent/gateway/versions.py). What a station
// shows comes only from the step's own events; a station without an event is never shown as passed.
const LANES = {
  READ: ["agent", "policy", "graph", "permit", "executor", "detector", "supervisor", "end"],
  LIST: ["agent", "policy", "graph", "permit", "executor", "supervisor", "end"],
  EDIT: ["agent", "policy", "graph", "detector", "supervisor", "human", "permit", "executor", "file"],
  TEST: ["agent", "policy", "graph", "detector", "supervisor", "human", "permit", "executor", "detector2", "end"],
};
const NAMES = {end: "agent", detector2: "detector"};
const REFUSED_BY = [[/^HUMAN_/, "human"], [/^(POLICY_|REVIEW_NOT)/, "policy"], [/^PERMIT_/, "executor"], [/^SUPERVISOR_/, "supervisor"]];

// One step -> {ids, look: {id: [state, word]}, at, stop, moving}.
// States: ok, warn, ask, stop, skip, now, wait. "at" is the station the request has reached.
function readLane(step) {
  const ids = [...LANES[step.kind]], look = {};
  const older = step.events.some((e) => e.name === "gate_route");   // saved by a lane before version_8
  let pos = 0, stop = null, executed = false, delivered = false;
  const set = (id, state, word) => {
    if (!ids.includes(id)) ids.splice(pos + 1, 0, id);
    const i = ids.indexOf(id);
    for (let k = pos + 1; k < i; k++) look[ids[k]] ||= ["skip", t(older ? "w_no_record" : "w_skip")];
    look[id] = [state, word];
    pos = Math.max(pos, i);
    if (state === "stop") stop = id;
  };
  const scanner = () => (executed && step.kind === "TEST" ? "detector2" : "detector");
  for (const e of step.events) {
    if (executed && look.executor[0] === "now") look.executor = ["ok", t("w_ran_" + step.kind)];
    if (e.name === "tool_call_received") set("agent", "ok", t("w_asked"));
    else if (e.name === "policy_decision") set("policy", {ALLOW: "ok", REVIEW: "ask"}[e.decision] || "stop", t({ALLOW: "w_allowed", REVIEW: "w_askPerson"}[e.decision] || "w_refused"));
    else if (e.name === "graph_assessment") set("graph", e.state === "OK" || e.state === "SOURCES" ? "ok" : "warn", t("w_graph_" + e.state));
    else if (e.name === "detector_finding") { if (!look[scanner()]) set(scanner(), "ok", t("w_scanned")); }
    else if (e.name === "supervisor_line_review") {
      // The Detector always reports first; a second report on the same text is the Supervisor's.
      const n = (e.cut_lines || []).length;
      set(look[scanner()] ? "supervisor" : scanner(), n || e.blocked ? "warn" : "ok", n ? t("w_cut", {n}) : t(e.blocked ? "w_error" : "w_scanned"));
    } else if (e.name === "supervisor_lines") set("supervisor", "ok", t("w_kept"));
    else if (e.name === "supervisor_code_review") set("supervisor", {DENY: "stop", HUMAN: "ask"}[e.action] || "ok", t({DENY: "w_MISALIGNED", HUMAN: "w_UNCERTAIN"}[e.action] || "w_ALIGNED"));
    else if (e.name === "supervisor_decision") set("supervisor", {ALIGNED: "ok", MISALIGNED: "stop"}[e.decision] || "ask", t("w_" + e.decision));
    else if (e.name === "review_requested") set("human", "wait", t("w_waiting"));
    else if (e.name === "review_resolved") set("human", e.state === "APPROVED" ? "ok" : "stop", t("w_" + e.state));
    else if (e.name === "permit_issued") set("permit", "ok", t("w_signed"));
    else if (e.name === "permit_verified") { set("executor", "now", t("w_running")); executed = true; }
    else if (e.name === "permit_rejected") set("executor", "stop", t("w_refused"));
    else if (e.name === "refused" && !stop) {
      const code = e.reason_code || "";
      const by = code.startsWith("DETECTOR_") ? scanner() : REFUSED_BY.find(([re]) => re.test(code))?.[1];
      set(by && (look[by] || by === scanner()) ? by : "gateway", "stop", t("w_refused"));
    } else if (e.name === "tool_result_delivered") {
      delivered = true;
      const failed = step.status === "error" || step.status === "denied";
      if (failed) look.executor = [step.kind === "EDIT" ? "stop" : "warn", t("w_error")];
      if (failed && step.kind === "EDIT") stop = "executor";
      else set(ids.at(-1), "ok", t("w_got_" + step.kind));
    }
  }
  const moving = !stop && !delivered && (step.status === "running" || step.status === "waiting");
  if (moving && !["now", "wait"].includes(look[ids[pos]]?.[0])) {
    // A person is only asked when an event says so, so that station is not "next".
    const next = ids.findIndex((id, i) => i > pos && id !== "human" && !look[id]);
    if (next > 0) { pos = next; look[ids[next]] = ["now", t("w_looking")]; }
  } else if (!moving && !stop && !delivered) {
    // The run ended inside this step.
    set(ids[Math.min(pos + (look[ids[pos]]?.[0] === "ok" ? 1 : 0), ids.length - 1)], "stop", t("w_error"));
  }
  return {ids, look, at: pos, stop, moving, executed};
}

const cutBy = (view) => Object.entries(view.look).filter(([, [state]]) => state === "warn").map(([id]) => id).find((id) => id.startsWith("detector") || id === "supervisor");
function laneSentence(step, view) {
  const id = view.ids[view.at];
  if (view.moving) {
    if (id === "human") return t("l_wait");
    if (id === "policy" || id === "graph") return t("l_policy");
    if (id === "permit") return t("l_permit");
    if (id === "supervisor" && view.executed) return t("l_read_supervisor");
    return t(id === "detector" && !view.executed || id === "supervisor" ? "l_supervisor" : "l_run");
  }
  if (view.stop) {
    const after = view.executed ? (step.kind === "EDIT" ? "" : " " + t("n_kept_back")) : " " + t("n_never_ran_" + step.kind);
    if (view.stop === "human") return t("n_human_" + (step.human === "TIMEOUT" ? "TIMEOUT" : "REJECTED")) + after;
    return (step.reason_code ? reason(step.reason_code) : t("n_failed")) + after;
  }
  if (step.status === "error") return t(step.kind === "TEST" && step.output !== "Execution failed." ? "n_tests_failed" : "n_failed");
  if (step.cut_lines.length) return t("n_cut", {who: t("st_" + (cutBy(view) === "supervisor" ? "supervisor" : "detector")), n: step.cut_lines.length});
  return t((step.human === "APPROVED" ? "n_approved_" : "n_done_") + step.kind);
}

const lane = (() => {
  const SPEED = 5.2;               // stations per second
  const calm = matchMedia("(prefers-reduced-motion: reduce)");
  const head = h("p", {class: "lane-head"}), rail = h("span", {class: "rail"}), fill = h("span", {class: "rail fill"});
  const slip = h("span", {class: "slip"}), stem = h("span", {class: "stem"});
  const list = h("ol", {class: "stations"});
  const track = h("div", {class: "track"}, rail, fill, list, stem, slip);
  const scroller = h("div", {class: "track-wrap"}, track);
  const say = h("p", {class: "say"}), aside = h("div", {class: "lane-aside"}), proof = h("div", {class: "proof"});
  const el = h("section", {class: "lane"}, head, scroller, h("div", {class: "lane-foot"}, say, aside), proof);
  let run = null, step = null, view = null, picked = false, nodes = new Map();
  let x = 0, v = 0, last = 0, hold = 0, rest = 0, frame = 0, said = "", proved = "";

  const place = (i) => ((i + 0.5) / view.ids.length) * 100;
  const arrived = () => Math.abs(view.at - x) < 0.02;
  const newest = () => run.steps.at(-1);

  function layout() {
    const n = view.ids.length;
    track.style.setProperty("--n", n);
    for (const [id, node] of nodes) if (!view.ids.includes(id)) {
      nodes.delete(id);
      node.animate([{opacity: 1}, {opacity: 0}], 200).onfinish = () => node.remove();
    }
    view.ids.forEach((id, i) => {
      let node = nodes.get(id);
      const fresh = !node;
      if (fresh) {
        node = h("li", {}, h("span", {class: "dot"}), h("b", {}), h("i", {}));
        nodes.set(id, node);
        if (!calm.matches) node.animate([{opacity: 0}, {opacity: 1}], 350);
      }
      node.style.translate = `calc(${place(i)}cqw - 50%)`;
      if (list.children[i] !== node) list.insertBefore(node, list.children[i] || null);
    });
  }
  function draw() {
    const n = view.ids.length, p = place(x);
    fill.style.scale = `${Math.min(1, x / (n - 1))} 1`;
    stem.style.translate = `${p}cqw`;
    slip.style.translate = `calc(${p}cqw - ${p}%)`;
    slip.style.rotate = `${Math.max(-4, Math.min(4, v * 0.7))}deg`;
    slip.style.transformOrigin = `${p}% 100%`;
    const reached = Math.floor(x + 0.08);
    view.ids.forEach((id, i) => {
      const node = nodes.get(id), [state, word] = i <= reached && view.look[id] || ["idle", ""];
      if (node.dataset.state === state && node.lastChild.textContent === word) return;
      node.dataset.state = state;
      node.lastChild.textContent = word;
      node.firstChild.replaceChildren(...(state === "stop" ? [icon("x")] : []));
    });
    track.classList.toggle("broken", Boolean(view.stop) && arrived());
    const out = view.executed && reached >= view.ids.indexOf("executor") && step.kind !== "EDIT";
    const kind = t("p_" + step.kind + (out ? "_out" : ""));
    if (slip.dataset.text !== kind + step.target) {
      slip.dataset.text = kind + step.target;
      slip.replaceChildren(h("small", {}, kind), step.kind === "TEST" ? "pytest" : step.target);
    }
    if (scroller.scrollWidth > scroller.clientWidth) scroller.scrollLeft = (p / 100) * scroller.scrollWidth - scroller.clientWidth / 2;
  }
  function speak() {
    const there = arrived(), text = there ? laneSentence(step, view) : "";
    if (said !== step.n + text) {
      said = step.n + text;
      say.replaceChildren(text);
      say.className = "say" + (view.stop ? " c-red" : view.look[view.ids[view.at]][0] === "wait" ? " c-brown" : "");
      if (text && !calm.matches) say.animate([{opacity: 0, translate: "0 4px"}, {opacity: 1, translate: "0 0"}], {duration: 320, easing: "ease-out"});
    }
    // The cut line itself, already masked by the server. The agent never saw it.
    const by = cutBy(view), shown = by && x >= view.ids.indexOf(by) - 0.02 ? step.cut_text || [] : [];
    const key = step.n + ":" + shown.length;
    if (proved === key) return;
    proved = key;
    proof.replaceChildren(...shown.map((line) => h("div", {}, h("span", {}, String(line.n)), h("p", {}, h("s", {}, visible(line.text))))));
    proof.classList.toggle("open", shown.length > 0);
  }
  function mark() {
    for (const row of document.querySelectorAll(".step")) row.classList.toggle("on-line", Boolean(step) && row.id === "step-" + step.n);
  }
  function show(next) {
    const again = step !== null;
    step = next; view = readLane(step);
    if (again && !calm.matches) {
      const ghost = fill.cloneNode();
      fill.after(ghost);
      ghost.animate([{opacity: 1}, {opacity: 0}], 300).onfinish = () => ghost.remove();
      for (const part of [slip, stem]) part.animate([{opacity: 0}, {opacity: 0, offset: 0.4}, {opacity: 1}], 450);
    }
    x = calm.matches ? view.at : 0; v = 0; rest = 0;
    hold = performance.now() + (again ? 420 : 200);
    paint(); mark(); wake();
  }
  function paint() {
    head.replaceChildren(h("b", {}, t("laneStep", {n: step.n})), " ", t("t_" + step.kind));
    layout();
    for (const id of view.ids) nodes.get(id).children[1].replaceChildren(t("st_" + (NAMES[id] || id)));
    draw(); speak();
  }
  function wake() { if (!frame) { last = performance.now(); frame = requestAnimationFrame(tickLane); } }
  function tickLane(now) {
    frame = 0;
    if (!step || !el.isConnected) return;
    const dt = Math.min(0.05, (now - last) / 1000);
    last = now;
    const behind = !picked && newest().n > step.n;
    if (now >= hold) {
      const top = SPEED * (behind ? 1.8 : 1), gap = view.at - x;
      v += (Math.max(-top, Math.min(top, gap * 7)) - v) * Math.min(1, dt * 10);
      x += v * dt;
      if (calm.matches || Math.abs(view.at - x) < 0.004 && Math.abs(v) < 0.1) { x = view.at; v = 0; }
      draw(); speak();
    }
    if (x === view.at && !view.moving) {
      rest ||= now;
      if (behind && now - rest > 500) return show(run.steps.find((s) => s.n === step.n + 1) || newest());
      if (!behind) return;
    } else if (x === view.at && now >= hold) return;
    frame = requestAnimationFrame(tickLane);
  }
  // The most telling step of a finished task: a refusal, then a cut line, then the last step.
  const telling = (steps) => steps.findLast((s) => s.status === "denied") || steps.findLast((s) => s.cut_lines.length) || steps.at(-1);
  return {
    el, aside, mark,
    update(next) {
      const same = run?.run_id === next.run_id && step;
      const grew = same && next.steps.length > run.steps.length;
      run = next;
      if (!same) { picked = !active(run); step = null; said = proved = ""; return show(active(run) ? newest() : telling(run.steps)); }
      if (grew) picked = false;
      step = run.steps.find((s) => s.n === step.n);
      view = readLane(step);
      if (calm.matches) x = view.at;
      paint(); wake();
    },
    pick(n) {
      picked = !active(run) || n !== newest().n;
      show(run.steps.find((s) => s.n === n));
    },
  };
})();
