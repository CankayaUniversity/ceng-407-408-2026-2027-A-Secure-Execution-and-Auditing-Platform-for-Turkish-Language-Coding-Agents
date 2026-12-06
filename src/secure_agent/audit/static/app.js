"use strict";

const $ = (id) => document.getElementById(id);
const state = {items: [], selected: null, detail: null, offset: 0, total: 0, listVersion: 0, detailVersion: 0};
const LIMIT = 50;
const events = {
  tool_call_received: "Araç isteği alındı", policy_decision: "Politika kontrolü",
  graph_assessment: "Graph değerlendirmesi", supervisor_decision: "Görev uyumu kontrolü",
  security_decision: "Nihai güvenlik kararı", permit_issued: "Permit üretildi",
  permit_verification: "Permit doğrulaması", tool_result: "Araç sonucu kaydedildi",
  graph_event: "Kaynak ilişkisi kaydedildi", source_exposure: "Teslim bildirimi kaydedildi"
};
const tools = {secure_read_file: "Dosya okuma", secure_edit_file: "Dosya düzenleme",
  secure_run_tests: "Test çalıştırma", secure_list_files: "Dosya listeleme"};
const reasons = {
  POLICY_SUPERVISOR_GRAPH_ALLOWED: "Politika, görev uyumu ve graph değerlendirmesi işleme izin verdi.",
  POLICY_DENIED: "İşlem, görev için tanımlanan izinlerin dışında.",
  POLICY_PROTECTED_PATH: "İstenen hedef korunan bir dosya veya dizin.",
  GRAPH_REQUIRED: "Graph değerlendirmesi alınamadığı için işlem bekletildi.",
  GRAPH_RISK_REVIEW: "Graph üzerinde inceleme gerektiren bir risk veya eksik ilişki var.",
  SUPERVISOR_REQUIRED: "Görev uyumu değerlendirmesi bulunmadığı için işlem bekletildi.",
  SUPERVISOR_MISALIGNED: "Önerilen işlem kayıtlı görevin amacıyla uyuşmuyor."
};
const riskLabels = {UNTRUSTED_SOURCE_EXPOSURE: "Güvenilmeyen kaynak maruziyeti",
  SENSITIVE_TARGET_AFTER_UNTRUSTED_INPUT: "Maruziyet sonrası hassas hedef", GRAPH_INCOMPLETE: "Graph verisi eksik"};
const issueLabels = {CONFLICTING_TASK_IDS: "Aynı istek farklı görevlerle ilişkilendirilmiş.",
  TASK_ID_MISSING: "İsteğin görev kimliği belirlenemiyor.",
  MISSING_TOOL_CALL_RECEIVED: "İstek alındı kaydı eksik.", MISSING_SECURITY_DECISION: "Nihai karar kaydı eksik.",
  RESULT_NOT_RECORDED: "ALLOW kararı var; araç sonucu henüz kaydedilmemiş."};

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}
function badge(value) {
  const color = {ALLOW: "allow", DENY: "deny", REVIEW: "review", error: "error"}[value] || "";
  return el("span", "badge " + color, value || "KARAR YOK");
}
function date(value, full = false) {
  if (!value) return "—";
  const parsed = new Date(value);
  if (Number.isNaN(parsed.valueOf())) return "Zaman okunamadı";
  return new Intl.DateTimeFormat("tr-TR", full
    ? {dateStyle: "short", timeStyle: "medium"}
    : {hour: "2-digit", minute: "2-digit", second: "2-digit"}).format(parsed);
}
async function api(path) {
  const response = await fetch(path, {cache: "no-store"});
  let data;
  try { data = await response.json(); } catch { throw new Error("Sunucu yanıtı okunamadı."); }
  if (!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : "Kayıtlar alınamadı.");
  return data;
}
function notice(message) {
  $("notice").textContent = message || "";
  $("notice").hidden = !message;
}
function clearDetail(message = "Kararları, olay akışını ve kaynak ilişkilerini birlikte incele.") {
  state.detail = null;
  const box = el("div", "empty-state");
  box.append(el("span", "empty-icon", "⌕"), el("h2", "", "Bir işlem seç"), el("p", "", message));
  $("detail").replaceChildren(box);
}
async function loadTasks() {
  const selected = $("task").value;
  const data = await api("/api/audit/tasks");
  $("task").replaceChildren(new Option("Tüm görevler", ""));
  data.items.forEach(item => $("task").add(new Option(item.task_id + " · " + item.request_count + " istek", item.task_id)));
  if (data.items.some(item => item.task_id === selected)) $("task").value = selected;
}
async function loadRequests() {
  const version = ++state.listVersion;
  ++state.detailVersion;
  state.detail = null;
  clearDetail("İşlem listesi yükleniyor…");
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
    else clearDetail("Henüz audit kaydı bulunmuyor. Bir işlem çalıştırdıktan sonra kayıtları yenile.");
  } catch (error) {
    if (version !== state.listVersion) return;
    state.items = []; state.selected = null; state.total = 0;
    $("request-count").textContent = "—";
    $("previous").disabled = true; $("next").disabled = true;
    $("page-number").textContent = "";
    renderRequests(); clearDetail("Kayıtlar okunamadı. Üstteki hata açıklamasını kontrol et.");
    notice(error.message);
  }
}
function renderRequests() {
  const query = $("filter").value.toLocaleLowerCase("tr");
  const matches = state.items.filter(item =>
    [item.request_id, item.target, item.tool, tools[item.tool]].some(value => String(value || "").toLocaleLowerCase("tr").includes(query)));
  const cards = matches.map(item => {
    const button = el("button", "request-card" + (item.request_id === state.selected ? " active" : ""));
    button.setAttribute("aria-pressed", String(item.request_id === state.selected));
    const top = el("div", "request-top");
    top.append(el("span", "muted", tools[item.tool] || item.tool || "Araç bilinmiyor"), badge(item.decision));
    button.append(top, el("strong", "", item.target || "Hedef kaydedilmemiş"),
      el("small", "mono", item.request_id), el("small", "", date(item.first_at, true)));
    button.addEventListener("click", () => selectRequest(item.request_id));
    return button;
  });
  $("requests").replaceChildren(...(cards.length ? cards : [el("p", "muted",
    query ? "Bu sayfada eşleşen istek yok." : "Bu görev için istek bulunmuyor.")]));
}
async function selectRequest(requestId) {
  const version = ++state.detailVersion;
  state.selected = requestId; state.detail = null;
  renderRequests();
  $("detail").replaceChildren(el("p", "muted", "İşlem ayrıntıları yükleniyor…"));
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
  title.append(el("p", "eyebrow", "İŞLEM AYRINTISI"), el("h2", "", s.target || tools[s.tool] || "Araç isteği"),
    el("p", "id-line mono", s.request_id), el("p", "id-line", "Görev: " + (s.task_id || "Belirlenemedi")));
  const exportButton = el("button", "export", "JSON raporu indir ↓");
  exportButton.addEventListener("click", exportReport);
  heading.append(title, exportButton); fragment.append(heading);
  const facts = el("div", "facts"), decision = fact("NİHAİ KARAR", "");
  decision.lastChild.append(badge(s.decision));
  const verification = data.events.filter(event => event.event_type === "permit_verification").at(-1);
  const permits = data.events.some(event => event.event_type === "permit_issued");
  let permitText = "Kayıt yok";
  if (verification) permitText = verification.metadata.outcome === "verified" ? "Doğrulandı" : "Reddedildi";
  else if (permits) permitText = "Üretildi · doğrulama yok";
  else if (["DENY", "REVIEW"].includes(s.decision)) permitText = "Permit kaydı yok";
  const resultText = {success: "Başarılı", error: "Hata", denied: "Reddedildi", review: "İnceleme"}[s.result_status] || "Sonuç kaydı yok";
  facts.append(decision, fact("PERMIT", permitText), fact("ARAÇ SONUCU", resultText)); fragment.append(facts);
  const reason = el("div", "reason");
  reason.append(el("p", "", s.reason_code ? reasons[s.reason_code] || "Kararın kayıtlı gerekçe kodu aşağıda." : "Bu istek için nihai karar kaydı bulunmuyor."),
    el("code", "", s.reason_code || "GEREKÇE KAYDI YOK"));
  fragment.append(reason);
  data.issues.forEach(issue => fragment.append(el("div", "warning", issueLabels[issue] || issue)));
  if (data.recorded_risk_flags.length) {
    fragment.append(section("Karar anında kaydedilen risk işaretleri"));
    const flags = el("div", "risk-list");
    data.recorded_risk_flags.forEach(flag => flags.append(el("span", "risk-label", riskLabels[flag] || flag)));
    fragment.append(flags);
  }
  fragment.append(section("Olay akışı", data.events.length + " kayıt · eklenme sırası"));
  const timeline = el("ol", "timeline");
  data.events.forEach((event, index) => {
    const item = el("li"), body = el("div");
    const verdict = event.metadata.decision || event.metadata.verdict || event.metadata.outcome || event.metadata.status;
    body.append(el("div", "event-title", events[event.event_type] || event.event_type));
    if (verdict || event.metadata.reason_code) body.append(el("p", "event-description",
      [verdict, event.metadata.reason_code].filter(Boolean).join(" · ")));
    const details = el("details");
    details.append(el("summary", "", "Kayıt ayrıntısı"), el("pre", "", JSON.stringify(
      {event_id: event.event_id, event_type: event.event_type, metadata: event.metadata}, null, 2)));
    body.append(details);
    const time = el("time", "", date(event.timestamp)); time.dateTime = event.timestamp; time.title = date(event.timestamp, true);
    item.append(el("span", "step-dot", index + 1), body, time); timeline.append(item);
  });
  fragment.append(timeline, section("Kaynak ilişkileri", "Kaydedilmiş graph görünümü"));
  const graphMessages = {unavailable: "Graph veritabanı bulunamıyor veya okunamıyor. Temiz sonuç çıkarılamaz.",
    incomplete: "Graph verisi eksik veya görev bilgisiyle tutarsız. Görünen ilişkiler tam bir zincir olarak değerlendirilmemeli.",
    empty: "Bu istek için kaydedilmiş bir okuma ilişkisi yok."};
  if (data.graph.status !== "available") fragment.append(el("div",
    data.graph.status === "empty" ? "muted" : "warning", graphMessages[data.graph.status] || "Graph durumu bilinmiyor."));
  if (data.graph.nodes.length) fragment.append(renderGraph(data.graph));
  fragment.append(el("p", "graph-note", "DERIVED_FROM: sonuç bu kaynaktan türedi. EXPOSED_TO_AGENT: teslim bildirimi kaydedildi. Bildirim, modelin içeriği kullandığının kanıtı değildir."));
  fragment.append(el("div", "integrity", "Bütünlük doğrulaması: henüz uygulanmadı. Bu görünüm, kayıtların sonradan değiştirilmediğini doğrulamaz."));
  $("detail").replaceChildren(fragment);
}
function svg(tag, attributes, text) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  Object.entries(attributes || {}).forEach(([key, value]) => node.setAttribute(key, String(value)));
  if (text !== undefined) node.textContent = text;
  return node;
}
function renderGraph(graph) {
  const wrap = el("div", "graph-wrap"), root = svg("svg", {class: "graph", role: "img", "aria-label": "Sonuçtan kaynağa ve Agent'a yönlü ilişkiler"});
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
    const kind = {SOURCE: "KAYNAK", TOOL_RESULT: "ARAÇ SONUCU", AGENT: "AGENT BAĞLAMI"}[node.node_type] || node.node_type;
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
  try {await loadTasks(); await loadRequests();} catch (error) {notice(error.message); clearDetail("Kayıtlar okunamadı.");}
  finally {$("refresh").disabled = false;}
}
$("refresh").addEventListener("click", refresh);
refresh();
