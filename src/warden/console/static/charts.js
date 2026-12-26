"use strict";
// Small chart kit. Every text goes in through textContent, so log text can never become markup.

function build(node, attributes, children) {
  for (const [name, value] of Object.entries(attributes || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
    else if (name === "css") Object.assign(node.style, value);
    else node.setAttribute(name, value === true ? "" : value);
  }
  for (const child of children.flat(3)) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}
const h = (tag, attributes, ...children) => build(document.createElement(tag), attributes, children);
const s = (tag, attributes, ...children) =>
  build(document.createElementNS("http://www.w3.org/2000/svg", tag), attributes, children);

const count = (value) => value.toLocaleString("en-GB");
const share = (part, whole) => (whole ? Math.round((100 * part) / whole) : 0);

const ICONS = {
  home: "M3 11l9-8 9 8v9a1 1 0 01-1 1h-5v-6H9v6H4a1 1 0 01-1-1z",
  threat: "M12 3l10 18H2zM12 10v5M12 18v.5",
  incident: "M12 3a7 7 0 017 7v5l2 3H3l2-3v-5a7 7 0 017-7zM10 21h4",
  risk: "M4 18a9 9 0 1116 0M12 14l4-5",
  target: "M12 3a9 9 0 100 18 9 9 0 000-18zM12 8a4 4 0 100 8 4 4 0 000-8z",
  live: "M3 12h4l3-8 4 16 3-8h4",
  logs: "M6 3h9l4 4v14H6zM9 11h7M9 15h7",
  shield: "M12 2l8 3v6c0 5-3.4 9-8 11-4.6-2-8-6-8-11V5zM8.5 12l2.5 2.5 4.5-5",
  broken: "M12 2l8 3v6c0 5-3.4 9-8 11-4.6-2-8-6-8-11V5zM12 7v6M12 16v.5",
};
const icon = (name, size = 18, color = "currentColor") =>
  s("svg", { width: size, height: size, viewBox: "0 0 24 24", fill: "none", stroke: color,
    "stroke-width": 1.8, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" },
    s("path", { d: ICONS[name] }));

const tip = {
  show(event, text) {
    const box = document.getElementById("tip");
    box.textContent = text;
    box.hidden = false;
    const width = box.offsetWidth, height = box.offsetHeight;
    box.style.left = Math.max(6, Math.min(event.clientX + 14, innerWidth - width - 6)) + "px";
    box.style.top = Math.max(6, event.clientY - height - 12) + "px";
  },
  hide() { document.getElementById("tip").hidden = true; },
  on(text) { return { onpointermove: (event) => tip.show(event, text), onpointerleave: tip.hide }; },
};

function niceTop(value) {
  const step = [1, 2, 4, 5, 10, 20, 40, 50, 100, 200, 400, 500].find((x) => x * 4 >= value);
  return (step || Math.ceil(value / 4000) * 1000) * 4;
}

// lines: [{name, color, values}] over the same labels. A null value leaves a gap.
function lineChart({ labels, lines, top, unit = "", every, name, height = 220, width = 640 }) {
  const W = width, H = height, left = 38, right = 12, head = 10, foot = 26;
  const highest = top || niceTop(Math.max(1, ...lines.flatMap((l) => l.values.map((v) => v || 0))));
  const x = (i) => left + (labels.length < 2 ? 0.5 : i / (labels.length - 1)) * (W - left - right);
  const y = (v) => head + (1 - v / highest) * (H - head - foot);
  const parts = [];
  for (let i = 0; i <= 4; i++) {
    const v = (highest * i) / 4;
    parts.push(s("line", { x1: left, x2: W - right, y1: y(v), y2: y(v), stroke: "#1e2d47" }),
      s("text", { x: left - 7, y: y(v) + 4, "text-anchor": "end" }, count(v)));
  }
  const step = every || Math.ceil(labels.length / 8);
  labels.forEach((label, i) => {
    if (i % step === 0) parts.push(s("text", { x: x(i), y: H - 7, "text-anchor": i ? "middle" : "start" }, label));
  });
  for (const line of lines) {
    const runs = [];
    let run = [];
    line.values.forEach((v, i) => {
      if (v === null) { if (run.length) runs.push(run); run = []; } else run.push([x(i), y(v)]);
    });
    if (run.length) runs.push(run);
    for (const points of runs) {
      const path = points.map((p) => p.map((n) => n.toFixed(1)).join(",")).join(" L");
      if (lines.length === 1) parts.push(s("path", { fill: line.color, opacity: 0.12,
        d: `M${path} L${points.at(-1)[0]},${y(0)} L${points[0][0]},${y(0)}Z` }));
      parts.push(points.length === 1 ? s("circle", { cx: points[0][0], cy: points[0][1], r: 4, fill: line.color })
        : s("path", { d: "M" + path, fill: "none", stroke: line.color, "stroke-width": 2, "stroke-linejoin": "round" }));
    }
  }
  const cross = s("line", { y1: head, y2: H - foot, stroke: "#9aabc4", visibility: "hidden" });
  const dots = lines.map((l) => s("circle", { r: 4.5, fill: l.color, stroke: "#0f1a2c", "stroke-width": 2, visibility: "hidden" }));
  const chart = s("svg", { class: "chart", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": name }, parts, cross, dots);
  chart.addEventListener("pointermove", (event) => {
    if (!labels.length) return;
    const box = chart.getBoundingClientRect();
    const at = ((event.clientX - box.left) / box.width) * W;
    const i = Math.max(0, Math.min(labels.length - 1, Math.round(((at - left) / (W - left - right)) * (labels.length - 1))));
    cross.setAttribute("x1", x(i)); cross.setAttribute("x2", x(i)); cross.setAttribute("visibility", "visible");
    lines.forEach((l, n) => {
      const v = l.values[i];
      dots[n].setAttribute("visibility", v === null ? "hidden" : "visible");
      if (v !== null) { dots[n].setAttribute("cx", x(i)); dots[n].setAttribute("cy", y(v)); }
    });
    tip.show(event, [labels[i], ...lines.map((l) => `${l.name}: ${l.values[i] === null ? "no value" : count(l.values[i]) + unit}`)].join("\n"));
  });
  chart.addEventListener("pointerleave", () => {
    tip.hide();
    [cross, ...dots].forEach((mark) => mark.setAttribute("visibility", "hidden"));
  });
  return chart;
}

// parts: [{name, value, color}]. Parts at zero stay in the legend only.
function donut(parts, { middle, under, name }) {
  const total = parts.reduce((sum, part) => sum + part.value, 0);
  if (!total) return h("p", { class: "empty" }, "Nothing to show here.");
  const R = 62, round = 2 * Math.PI * R;
  let from = 0;
  const shown = parts.filter((part) => part.value);
  const arcs = shown.map((part) => {
    const size = (part.value / total) * round, gap = shown.length > 1 ? Math.min(2.5, size / 2) : 0;
    const arc = s("circle", { cx: 80, cy: 80, r: R, fill: "none", stroke: part.color, "stroke-width": 24,
      "stroke-dasharray": `${size - gap} ${round - size + gap}`, "stroke-dashoffset": -from,
      transform: "rotate(-90 80 80)", ...tip.on(`${part.name}\n${count(part.value)} (${share(part.value, total)}%)`) });
    from += size;
    return arc;
  });
  return h("div", { class: "ring" },
    s("svg", { class: "chart", viewBox: "0 0 160 160", css: { width: "165px", flex: "none" }, role: "img", "aria-label": name }, arcs,
      s("text", { x: 80, y: 82, "text-anchor": "middle", class: "strong", css: { fontSize: "23px" } }, middle ?? count(total)),
      s("text", { x: 80, y: 99, "text-anchor": "middle" }, under || "")),
    h("ul", { class: "legend" }, parts.map((part) => h("li", null, h("i", { css: { background: part.color } }), part.name,
      h("b", null, count(part.value))))));
}

function gauge(value, { color, unit, word, name }) {
  const R = 70, round = 2 * Math.PI * R, sweep = round * 0.75;
  const ring = (stroke, size) => s("circle", { cx: 90, cy: 90, r: R, fill: "none", stroke, "stroke-width": 14, "stroke-linecap": "round",
    "stroke-dasharray": `${size} ${round}`, transform: "rotate(135 90 90)" });
  return h("div", { class: "gauge" }, s("svg", { class: "chart", viewBox: "0 0 180 165", role: "img", "aria-label": `${name}: ${value}${unit}, ${word}` },
    ring("#1b2a43", sweep), value > 0 && ring(color, (sweep * Math.min(100, value)) / 100),
    s("text", { x: 90, y: 97, "text-anchor": "middle", class: "strong", css: { fontSize: "34px" } }, value,
      s("tspan", { css: { fontSize: "15px", fontWeight: 400 } }, unit)),
    s("text", { x: 90, y: 119, "text-anchor": "middle", css: { fontSize: "13px" } }, word)));
}

// rows: [{name, value, label, color, tip}] with value from 0 to 100
const bars = (rows) => h("div", { class: "bars" }, rows.map((row) =>
  h("div", { class: "bar", ...tip.on(row.tip || `${row.name}: ${row.label}`) },
    h("div", null, h("span", null, row.name), h("b", null, row.label)),
    h("div", { class: "track" }, h("i", { css: { width: Math.max(row.value ? 1 : 0, row.value) + "%", background: row.color } })))));

function heat(rows, columns, value, name) {
  const RAMP = ["#0e3d7e", "#0f4a96", "#1757ac", "#1b64be", "#2370cd", "#338ced", "#6aabf1"];
  const most = Math.max(1, ...rows.flatMap((row) => columns.map((column) => value(row.key, column.key))));
  const cell = (row, column) => {
    const v = value(row.key, column.key);
    const step = v ? Math.round((Math.log(v) / Math.log(Math.max(2, most))) * (RAMP.length - 1)) : -1;
    return h("div", { class: "cell", css: { background: v ? RAMP[step] : "#132036", color: step === 6 ? "#0a111e" : v ? "#fff" : "#5c6f8d" },
      ...tip.on(`${row.name}, ${column.name}\n${count(v)} attacks`) }, v || "–");
  };
  return h("div", { class: "heat", role: "group", "aria-label": name }, h("span"), columns.map((c) => h("span", { class: "soft", css: { textAlign: "center" } }, c.name)),
    rows.map((row) => [h("span", null, row.name), columns.map((column) => cell(row, column))]));
}
