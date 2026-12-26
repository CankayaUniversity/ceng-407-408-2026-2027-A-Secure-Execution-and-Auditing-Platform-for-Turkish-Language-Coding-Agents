"use strict";
// The audit record as a PDF file, made in the page and downloaded like any other file.
// It does not use the browser's print dialog, because Safari can save an empty page from there.
// Each page is drawn on a canvas and stored as a picture, so every letter looks the same in every reader.

const PDF = {width: 595, height: 842, margin: 48, scale: 200 / 72};   // A4 in points, 200 dpi
const INK = {ink: "#1f1f1d", muted: "#6b6a64", line: "#d3d1c8", green: "#2f6b47", amber: "#7a5710", brown: "#85481a", red: "#9c2b2b"};
const SERIF = '"Iowan Old Style","Palatino Linotype",Palatino,Georgia,"Times New Roman",serif', MONO = "Menlo,Consolas,monospace";

function recordPages(data) {
  const s = data.summary, pages = [], left = PDF.margin, right = PDF.width - PDF.margin, bottom = PDF.height - PDF.margin;
  const rail = left + 64, station = rail + 22, text = station + 74;
  let ctx, y, marks, onRail = false;
  const color = (look) => INK[look[1].slice(2)] || INK.muted;
  function page() {
    const canvas = document.createElement("canvas");
    canvas.width = Math.round(PDF.width * PDF.scale); canvas.height = Math.round(PDF.height * PDF.scale);
    ctx = canvas.getContext("2d");
    ctx.scale(PDF.scale, PDF.scale);
    ctx.fillStyle = "#fff"; ctx.fillRect(0, 0, PDF.width, PDF.height);
    ctx.textBaseline = "alphabetic";
    marks = []; y = PDF.margin;
    pages.push({canvas, marks});
  }
  const room = (height) => { if (y + height > bottom) page(); };
  function down(height) {
    if (onRail) { ctx.fillStyle = INK.line; ctx.fillRect(rail - .6, y, 1.2, height); }
    y += height;
  }
  const font = (size, {bold, italic, mono} = {}) => { ctx.font = `${italic ? "italic " : ""}${bold ? "700 " : ""}${size}px ${mono ? MONO : SERIF}`; };
  function put(value, x, at, size, style = {}) {
    font(size, style);
    ctx.fillStyle = style.color || INK.ink; ctx.textAlign = style.align || "left";
    ctx.fillText(value, x, at);
    return ctx.measureText(value).width;
  }
  function wrap(value, width, size, style) {
    font(size, style);
    const lines = [];
    let line = "";
    for (let word of String(value).split(/\s+/)) {
      if (line && ctx.measureText(line + " " + word).width <= width) { line += " " + word; continue; }
      if (line) lines.push(line);
      while (ctx.measureText(word).width > width) {          // a long id or path has no spaces
        let n = word.length;
        while (n > 1 && ctx.measureText(word.slice(0, n)).width > width) n--;
        lines.push(word.slice(0, n)); word = word.slice(n);
      }
      line = word;
    }
    return line || !lines.length ? [...lines, line] : lines;
  }
  function paragraph(value, x, size, style = {}, lead = size * 1.4) {
    for (const line of wrap(value, right - x, size, style)) { room(lead); put(line, x, y + size, size, style); down(lead); }
  }
  function mark(look) {
    const at = y + 8, target = ctx;
    marks.push(() => {
      target.beginPath(); target.arc(rail, at, 7.5, 0, 7); target.fillStyle = "#fff"; target.fill();
      target.strokeStyle = color(look); target.lineWidth = 1; target.stroke();
      target.save(); target.translate(rail - 4.5, at - 4.5); target.scale(9 / 24, 9 / 24);
      target.lineWidth = 3; target.lineCap = target.lineJoin = "round"; target.stroke(new Path2D(ICONS[look[0]])); target.restore();
    });
  }
  const rule = () => { room(24); down(8); ctx.fillStyle = INK.line; ctx.fillRect(left, y, right - left, .7); down(12); };

  page();
  put(t("appName") + " · " + t("auditPage"), left, y + 9, 9, {color: INK.muted}); down(22);
  paragraph([title(s), targetName(s)].filter(Boolean).join("  ·  "), left, 18, {bold: true});
  down(2); paragraph(t("auditTaskLine", {g: taskName(s.task_id)}), left, 10.5, {color: INK.muted});
  if (!isAnswer(s)) { down(6); paragraph(decisionWord(s.decision) + "." + (s.reason_code ? " " + reason(s.reason_code) : ""), left, 12.5, {bold: true, color: color(decisionLook(s.decision))}); }
  if (!intact(data)) paragraph(t("auditBroken"), left, 11, {bold: true, color: INK.red});
  for (const code of issuesOf(data)) paragraph(t("is_" + code), left, 10.5, {color: INK.amber});
  down(8); paragraph(longDate(s.first_at), left, 10, {color: INK.muted}); down(6);

  data.events.forEach((e, i) => {
    const [who, what, look, extra] = describeEvent(e);
    const gap = i ? (Date.parse(e.timestamp) - Date.parse(data.events[i - 1].timestamp)) / 1000 : 0;
    const rows = fieldRows(e);
    room(Math.min(bottom - PDF.margin, 84 + rows.length * 12.5));
    if (gap >= PAUSE) { put(pauseText(gap), station, y + 9, 9.5, {italic: true, color: INK.muted}); down(20); }
    onRail = i < data.events.length - 1;
    mark(look);
    put(time(e.timestamp), rail - 15, y + 12, 9.5, {color: INK.muted, align: "right"});
    put(who ? t("st_" + who) : "—", station, y + 12, 11.5, {bold: true});
    paragraph(what, text, 11.5);
    if (extra) paragraph(extra, text, 9.5, {color: INK.muted});
    down(4);
    for (const [label, values] of rows) {
      let first = true;
      for (const [words, code] of values) {
        // The words and the stored code share a line when both fit.
        const parts = [[words, 9.5, {}], [code, 8.5, {mono: true, color: INK.muted}]].filter(([value]) => value);
        let x = text;
        for (const [value, size, style] of parts) {
          const lines = wrap(value, right - text, size, style);
          font(size, style);
          const beside = x > text && lines.length === 1 && x + ctx.measureText(value).width <= right;
          if (!beside) x = text;
          for (const line of lines) {
            if (!beside) { room(12.5); if (first) put(label, station, y + 9, 9.5, {color: INK.muted}); first = false; down(12.5); }
            x += put(line, x, y - 3.5, size, style) + 6;
            if (lines.length > 1 && line !== lines.at(-1)) x = text;
          }
        }
      }
    }
    down(12);
    onRail = false;
  });

  const source = sourceOf(data.graph);
  if (source) {
    rule(); paragraph(t("auditGraph"), left, 10.5, {bold: true, color: INK.muted});
    for (const line of source) paragraph(line.filter(Boolean).join("  ·  "), left, 10.5);
  }
  rule();
  if (intact(data)) paragraph(t("auditIntact"), left, 10.5, {color: INK.green});
  paragraph("request_id: " + s.request_id, left, 8.5, {mono: true, color: INK.muted});
  paragraph("task_id: " + (s.task_id || "—"), left, 8.5, {mono: true, color: INK.muted});

  return pages.map(({canvas, marks: paint}, i) => {
    for (const draw of paint) draw();
    ctx = canvas.getContext("2d");
    put(`${i + 1} / ${pages.length}`, right, PDF.height - 26, 9, {color: INK.muted, align: "right"});
    return canvas;
  });
}

// One JPEG per page, wrapped in the smallest valid PDF.
function pdfBlob(canvases, name) {
  const encoder = new TextEncoder(), parts = [], offsets = [];
  let size = 0;
  const add = (part) => { const bytes = typeof part === "string" ? encoder.encode(part) : part; parts.push(bytes); size += bytes.length; };
  const object = (n, dict, stream) => {
    offsets[n] = size;
    add(`${n} 0 obj\n${dict}\n`);
    if (stream) { add("stream\n"); add(stream); add("\nendstream\n"); }
    add("endobj\n");
  };
  const hex = [...name].map((c) => c.codePointAt(0)).filter((c) => c < 65536).map((c) => c.toString(16).padStart(4, "0")).join("");
  add("%PDF-1.4\n");
  object(1, "<< /Type /Catalog /Pages 2 0 R >>");
  object(2, `<< /Type /Pages /Count ${canvases.length} /Kids [${canvases.map((_, i) => `${4 + i * 3} 0 R`).join(" ")}] >>`);
  object(3, `<< /Title <feff${hex}> >>`);
  canvases.forEach((canvas, i) => {
    const n = 4 + i * 3, jpeg = Uint8Array.from(atob(canvas.toDataURL("image/jpeg", .92).split(",")[1]), (c) => c.charCodeAt(0));
    const draw = encoder.encode(`q ${PDF.width} 0 0 ${PDF.height} 0 0 cm /Page Do Q`);
    object(n, `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${PDF.width} ${PDF.height}] /Resources << /XObject << /Page ${n + 2} 0 R >> >> /Contents ${n + 1} 0 R >>`);
    object(n + 1, `<< /Length ${draw.length} >>`, draw);
    object(n + 2, `<< /Type /XObject /Subtype /Image /Width ${canvas.width} /Height ${canvas.height} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${jpeg.length} >>`, jpeg);
  });
  const start = size;
  add(`xref\n0 ${offsets.length}\n0000000000 65535 f \n` + offsets.slice(1).map((o) => String(o).padStart(10, "0") + " 00000 n \n").join(""));
  add(`trailer\n<< /Size ${offsets.length} /Root 1 0 R /Info 3 0 R >>\nstartxref\n${start}\n%%EOF\n`);
  return new Blob(parts, {type: "application/pdf"});
}
