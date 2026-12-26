"use strict";

const KINDS = [{ key: "web", name: "Web" }, { key: "windows", name: "Windows" }, { key: "servers", name: "Servers" }];
const kindName = (key) => ({ web: "Web request", windows: "Windows log", servers: "Server log" })[key];
// A group keeps its colour on every page and under every filter.
const GROUPS = [
  { key: "web_injection", name: "Code or SQL injection", color: "#338ced" },
  { key: "file_access", name: "Hidden file access", color: "#e76624" },
  { key: "program", name: "Suspicious program", color: "#00a888" },
  { key: "sign_in", name: "Sign-in attack", color: "#d28e05" },
  { key: "scan", name: "Scan or probe", color: "#e24d8b" },
  { key: "persistence", name: "Password theft or hiding", color: "#0aac23" },
  { key: "other", name: "Other", color: "#6b7f9e" },
];
const PRIORITIES = [
  { key: "critical", name: "Critical", color: "#dc3c3d" }, { key: "high", name: "High", color: "#f18a59" },
  { key: "medium", name: "Medium", color: "#fbb315" }, { key: "low", name: "Low", color: "#5c6f8d" },
];
const TACTICS = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation", "stealth",
  "defense-evasion", "defense-impairment", "credential-access", "discovery", "lateral-movement", "collection", "command-and-control", "exfiltration", "impact"];
const STATUSES = [
  { key: "open", name: "Open", color: "#e76624" }, { key: "in_progress", name: "In progress", color: "#338ced" },
  { key: "resolved", name: "Resolved", color: "#0aac23" },
];
const LAYERS = [
  { key: "rules", name: "Rules and counting", color: "#338ced" }, { key: "ml", name: "Machine learning", color: "#e76624" },
  { key: "agents", name: "AI agents", color: "#00a888" },
];
const VERDICTS = { attack: "Attack", benign: "Harmless", person: "Needs a person" };
// From the sealed tests; the reasons are in reports/final/general and reports/final/hosts.
const EXPECT = { web: "80–95%", windows: "above 80%", servers: "65–80%" };

const state = { runs: [], run: null, kind: "all", health: null, load: [], results: null, incident: null,
  threats: { show: "threats", group: "all", priority: "all", text: "", page: 0 }, incidentPage: 0 };
const $ = (id) => document.getElementById(id);

async function get(path) {
  const answer = await fetch(path);
  const body = await answer.json();
  if (!answer.ok) throw new Error(body.error || "no answer");
  return body;
}

// ---------------------------------------------------------------- numbers

const chosen = (rows) => rows.filter((row) => state.kind === "all" || row.kind === state.kind);
const items = () => chosen(state.run.items);
const attacks = () => items().filter((item) => item.verdict === "attack");
const incidents = () => chosen(state.run.incidents);
const priorityOf = (key) => PRIORITIES.find((p) => p.key === key);
const cap = (text) => text.charAt(0).toUpperCase() + text.slice(1).replaceAll("-", " ").replaceAll("_", " ");
const mean = (rows) => (rows.length ? Math.round(rows.reduce((sum, item) => sum + item.score, 0) / rows.length) : 0);
const level = (points) => (points >= 75 ? { name: "Very high", color: "#dc3c3d" } : points >= 50 ? { name: "High", color: "#f18a59" }
  : points >= 25 ? { name: "Medium", color: "#fbb315" } : { name: "Low", color: "#0aac23" });
const byScore = (rows) => [...rows].sort((a, b) => b.score - a.score || String(b.when || "").localeCompare(String(a.when || "")));
const time = (value) => (value ? new Date(value).toLocaleString("en-GB", { day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" }) : "no time in log");

function tally(rows, key) {
  const found = new Map();
  for (const row of rows) { const name = key(row); if (name) found.set(name, (found.get(name) || 0) + 1); }
  return [...found].sort((a, b) => b[1] - a[1]);
}

function overTime(rows) {
  const times = rows.filter((row) => row.when).map((row) => new Date(row.when)).sort((a, b) => a - b);
  if (!times.length) return null;
  const DAY = 86400e3, span = times.at(-1) - times[0];
  if (span > 60 * DAY) {
    const values = Array(24).fill(0);
    times.forEach((t) => values[t.getHours()]++);
    return { title: "Attacks by hour of the day", labels: values.map((_, i) => String(i).padStart(2, "0") + ":00"), values, every: 3,
      note: `All days put together. ${count(times.length)} of ${count(rows.length)} attacks carry a time` };
  }
  const size = span > 3 * DAY ? DAY : 3600e3;
  const start = new Date(times[0]);
  start.setMinutes(0, 0, 0);
  if (size === DAY) start.setHours(0);
  const values = Array(Math.floor((times.at(-1) - start) / size) + 1).fill(0);
  times.forEach((t) => values[Math.floor((t - start) / size)]++);
  const labels = values.map((_, i) => new Date(+start + i * size).toLocaleString("en-GB",
    size === DAY ? { day: "numeric", month: "short" } : { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }));
  return { title: "Attacks over time", labels, values, every: Math.ceil(labels.length / (size === DAY ? 8 : 5)), note: size === DAY ? "Per day" : "Per hour" };
}

// ---------------------------------------------------------------- pieces

const tile = (tint, name, value, under, extra) => h("div", { class: "tile " + tint }, h("span", null, name), h("b", null, value, extra && h("em", null, " " + extra)), h("small", null, under));
const panel = (width, title, note, ...content) => h("section", { class: "panel " + width }, h("header", null, h("h2", null, title), typeof note === "string" ? h("p", null, note) : note), content);
const empty = (text) => h("p", { class: "empty" }, text);
const badge = (key, name) => h("span", { class: "mark" }, h("i", { class: "dot " + key }), name);
const priorityBadge = (item) => (item.priority ? badge(item.priority, priorityOf(item.priority).name) : badge("harmless", "None"));

function table(columns, rows, pick) {
  if (!rows.length) return empty("Nothing matches.");
  return h("div", { class: "scroll" }, h("table", null, h("thead", null, h("tr", null, columns.map((c) => h("th", { class: c.type, scope: "col" }, c.name)))),
    h("tbody", null, rows.map((row) => h("tr", pick ? { class: "open", onclick: () => pick(row), "aria-selected": pick.is && pick.is(row) ? "true" : null } : null,
      columns.map((c, i) => h("td", { class: c.type }, pick && i === 0
        ? h("button", { class: "link", onclick: (event) => { event.stopPropagation(); pick(row); } }, c.value(row)) : c.value(row))))))));
}

function pager(page, size, total, turn) {
  if (total <= size) return null;
  return h("div", { class: "pager" }, `${count(page * size + 1)}–${count(Math.min(total, (page + 1) * size))} of ${count(total)}`,
    h("button", { class: "button", disabled: page === 0, onclick: () => turn(page - 1) }, "Back"),
    h("button", { class: "button", disabled: (page + 1) * size >= total, onclick: () => turn(page + 1) }, "Next"));
}

const THREAT_COLUMNS = [
  { name: "Attack", value: (i) => i.attack_type },
  { name: "Priority", value: priorityBadge },
  { name: "Where", type: "cut", value: (i) => i.system },
  { name: "What was seen", type: "cut", value: (i) => i.evidence || i.title },
  { name: "From", type: "fixed", value: (i) => i.source_ip || i.user || "–" },
  { name: "When", type: "fixed", value: (i) => time(i.when) },
];

function healthGauge() {
  if (!state.health) return empty("Checking…");
  const good = state.health.filter((check) => check.ok).length, all = state.health.length;
  const value = share(good, all);
  return [gauge(value, { unit: "%", word: good === all ? "All parts ready" : `${all - good} of ${all} need attention`,
    color: good === all ? "#0aac23" : value >= 50 ? "#fbb315" : "#dc3c3d", name: "System health" }),
  h("div", { class: "bars", css: { gap: "7px" } }, state.health.map((c) => h("div", { ...tip.on(c.detail) }, badge(c.ok ? "good" : "critical", c.name + (c.ok ? "" : ": " + c.detail)))))];
}

const typeDonut = (rows) => donut(GROUPS.map((g) => ({ ...g, value: rows.filter((i) => i.group === g.key).length })), { under: "attacks", name: "Attacks by type" });

function rightAnswers(rows) {
  const known = rows.filter((item) => item.truth);
  return { known: known.length, right: known.filter((item) => item.truth === item.verdict).length };
}

function lastTile(rows) {
  const { known, right } = rightAnswers(rows);
  if (known) return tile("green", "Right answers", share(right, known) + "%", `${count(right)} of ${count(known)}, on this test only`);
  const open = rows.filter((item) => item.verdict === "person").length;
  return tile("yellow", "Needs a person", count(open), "WARDEN had no safe answer");
}

// ---------------------------------------------------------------- pages

function dashboard() {
  const rows = items(), bad = attacks(), risk = mean(rows), when = overTime(bad);
  const seen = new Set(); // one of each type, so that one noisy machine cannot fill the list
  const first = byScore(bad).filter((i) => !seen.has(i.attack_type) && seen.add(i.attack_type)).slice(0, 8);
  return h("div", { class: "grid" },
    h("div", { class: "w3" }, tile("blue", "Alerts checked", count(rows.length), state.kind === "all" ? `from ${count(state.run.events)} log events` : "by all three layers")),
    h("div", { class: "w3" }, tile("red", "Attacks found", count(bad.length), `${share(bad.length, rows.length)}% of what was checked`)),
    h("div", { class: "w3" }, tile("orange", "Risk score", risk, level(risk).name, "/100")),
    h("div", { class: "w3" }, lastTile(rows)),
    panel("w7", when ? when.title : "Attacks over time", when ? when.note : "", when
      ? lineChart({ labels: when.labels, every: when.every, name: when.title, lines: [{ name: "Attacks", color: "#338ced", values: when.values }] })
      : empty(bad.length ? "These logs carry no time." : "No attacks found.")),
    panel("w5", "Attacks by type", "", typeDonut(bad)),
    panel("w8", "Look at these first", h("a", { href: "#threats", css: { color: "#6aabf1", fontSize: "13px" } }, "See all threats"), table(THREAT_COLUMNS.filter((c) => c.name !== "From"), first, openItem)),
    panel("w4", "System health", "", healthGauge()));
}

function threatRows() {
  const f = state.threats, words = f.text.trim().toLowerCase();
  return byScore(items().filter((i) => {
    if (f.show === "threats" ? i.verdict === "benign" : f.show === "harmless" ? i.verdict !== "benign" : f.show === "wrong" && (!i.truth || i.truth === i.verdict)) return false;
    if (f.group !== "all" && i.group !== f.group) return false;
    if (f.priority !== "all" && i.priority !== f.priority) return false;
    return !words || [i.attack_type, i.title, i.system, i.evidence, i.source_ip, i.user, i.source].some((t) => t.toLowerCase().includes(words));
  }));
}

// A cell that starts like a formula would run in Excel.
function csvCell(value) {
  const text = String(value ?? "");
  return `"${(/^\s*[=+\-@]/.test(text) ? "'" + text : text).replaceAll('"', '""')}"`;
}

function exportCsv(rows) {
  const columns = ["attack_type", "verdict", "priority", "score", "kind", "source", "system", "title", "evidence", "source_ip", "user", "when", "rules", "ml", "agents", "why"];
  const text = [columns, ...rows.map((row) => columns.map((c) => row[c]))].map((line) => line.map(csvCell).join(",")).join("\r\n");
  const link = h("a", { href: URL.createObjectURL(new Blob(["\ufeff" + text], { type: "text/csv" })), download: "warden-threats.csv" });
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

function threats() {
  const bad = items().filter((i) => i.verdict !== "benign"), f = state.threats, SIZE = 15;
  const list = h("div");
  const fill = () => {
    const rows = threatRows();
    f.page = Math.min(f.page, Math.max(0, Math.ceil(rows.length / SIZE) - 1));
    list.replaceChildren(...[table([...THREAT_COLUMNS, { name: "Answer", type: "fixed", value: (i) => VERDICTS[i.verdict] }], rows.slice(f.page * SIZE, (f.page + 1) * SIZE), openItem),
      pager(f.page, SIZE, rows.length, (page) => { f.page = page; fill(); })].filter(Boolean));
  };
  const choose = (key, name, options) => h("select", { name: key, "aria-label": name, onchange: (e) => { f[key] = e.target.value; f.page = 0; fill(); } },
    options.map(([value, text]) => h("option", { value, selected: f[key] === value }, text)));
  fill();
  const caused = attacks(), used = TACTICS.filter((t) => caused.some((i) => i.tactics.includes(t)));
  const addresses = tally(caused, (i) => i.source_ip).slice(0, 8), systems = tally(caused, (i) => i.system).slice(0, 8);
  const top = addresses.length ? addresses : systems;
  const number = (key) => bad.filter((i) => i.verdict === "attack" && i.priority === key).length;
  return h("div", { class: "grid" },
    h("div", { class: "fifths" }, tile("blue", "Total threats", count(bad.length), ""), tile("red", "Critical", count(number("critical")), "All three layers agree"),
      tile("orange", "High", count(number("high")), "Two layers agree"), tile("yellow", "Medium", count(number("medium")), "One layer is sure"),
      tile("grey", "Needs a person", count(bad.filter((i) => i.verdict === "person").length), "No safe answer")),
    panel("w8", "Attack map", "What the attackers tried, by MITRE ATT&CK step", used.length
      ? heat(used.map((key) => ({ key, name: cap(key) })), KINDS, (t, k) => caused.filter((i) => i.kind === k && i.tactics.includes(t)).length, "Attacks by step and kind of log") : empty("No attacks found.")),
    panel("w4", addresses.length ? "Top attack addresses" : "Most attacked", addresses.length ? "Where the log names one" : "", top.length
      ? table([{ name: addresses.length ? "IP address" : "System", type: "cut", value: (r) => r[0] }, { name: "Attacks", type: "number", value: (r) => count(r[1]) }], top) : empty("No attacks found.")),
    panel("w12", "Threat list", h("div", { class: "tools" },
      h("input", { type: "search", name: "text", placeholder: "Search", "aria-label": "Search threats", value: f.text, oninput: (e) => { f.text = e.target.value; f.page = 0; fill(); } }),
      choose("show", "Which answers", [["threats", "Threats"], ["harmless", "Harmless"], ["all", "Everything"], ...(state.run.kind === "test" ? [["wrong", "WARDEN was wrong"]] : [])]),
      choose("group", "Type", [["all", "All types"], ...GROUPS.map((g) => [g.key, g.name])]),
      choose("priority", "Priority", [["all", "All priorities"], ...PRIORITIES.map((p) => [p.key, p.name])]),
      h("button", { class: "button", onclick: () => exportCsv(threatRows()) }, "Export")), list));
}

async function setStatus(incident, status) {
  try {
    const answer = await fetch("/api/incident", { method: "POST", headers: { "X-Warden": "1", "Content-Type": "application/json" },
      body: JSON.stringify({ run_id: state.run.run_id, incident_id: incident.incident_id, status }) });
    if (!answer.ok) throw new Error((await answer.json()).error);
    incident.status = status;
    about();
  } catch (error) { banner("The status was not saved: " + error.message); }
  draw();
}

function incidentPanel(incident) {
  if (!incident) return empty("Pick an incident in the list.");
  const members = new Set(incident.items), rows = state.run.items.filter((i) => members.has(i.item_id));
  return [h("dl", null, h("dt", null, "Where"), h("dd", null, incident.system), h("dt", null, "Priority"), h("dd", null, priorityBadge(incident)),
    h("dt", null, "Alerts"), h("dd", null, count(rows.length)), h("dt", null, "Started"), h("dd", null, time(incident.first)),
    h("dt", null, "Last seen"), h("dd", null, time(incident.last)), h("dt", null, "Recording"), h("dd", null, incident.source)),
  h("div", { class: "tools", role: "group", "aria-label": "Status", css: { margin: "14px 0" } }, STATUSES.map((st) =>
    h("button", { class: "button", "aria-pressed": String(incident.status === st.key), onclick: () => setStatus(incident, st.key) }, st.name))),
  table([{ name: "Alert", type: "cut", value: (i) => i.title }, { name: "Priority", value: priorityBadge }], rows.slice(0, 8), openItem),
  rows.length > 8 && h("p", { class: "note" }, `and ${count(rows.length - 8)} more alerts in this incident`)];
}

function incidentsPage() {
  const rows = incidents(), SIZE = 16;
  const number = (key) => rows.filter((i) => i.status === key).length;
  const picked = rows.find((i) => i.incident_id === state.incident) || rows[0];
  state.incidentPage = Math.min(state.incidentPage, Math.max(0, Math.ceil(rows.length / SIZE) - 1));
  const pick = (row) => { state.incident = row.incident_id; draw(); };
  pick.is = (row) => row === picked;
  return h("div", { class: "grid" },
    h("div", { class: "w3" }, tile("blue", "Total incidents", count(rows.length), "Alerts that belong together")),
    h("div", { class: "w3" }, tile("orange", "Open", count(number("open")), "")), h("div", { class: "w3" }, tile("blue", "In progress", count(number("in_progress")), "")),
    h("div", { class: "w3" }, tile("green", "Resolved", count(number("resolved")), "")),
    panel("w8", "Incident list", "Click one to see it and to set its status", table([
      { name: "Incident", type: "cut", value: (i) => i.title }, { name: "Priority", value: priorityBadge }, { name: "Where", type: "cut", value: (i) => i.system },
      { name: "Alerts", type: "number", value: (i) => count(i.items.length) }, { name: "Status", type: "fixed", value: (i) => STATUSES.find((st) => st.key === i.status).name },
      { name: "Started", type: "fixed", value: (i) => time(i.first) }], rows.slice(state.incidentPage * SIZE, (state.incidentPage + 1) * SIZE), pick),
      pager(state.incidentPage, SIZE, rows.length, (page) => { state.incidentPage = page; draw(); })),
    h("div", { class: "w4", css: { display: "grid", gap: "14px", alignContent: "start" } },
      panel("", picked ? picked.title : "Incident", "", incidentPanel(picked)),
      panel("", "Incident status", "", donut(STATUSES.map((st) => ({ ...st, value: number(st.key) })), { under: "incidents", name: "Incidents by status" }))));
}

function riskPage() {
  const rows = items(), bad = attacks(), risk = mean(rows), systems = new Map();
  for (const item of rows) (systems.get(item.system) || systems.set(item.system, []).get(item.system)).push(item);
  const top = [...systems].map(([name, own]) => ({ name, risk: mean(own), found: own.filter((i) => i.verdict === "attack").length, all: own.length }))
    .filter((r) => r.risk).sort((a, b) => b.risk - a.risk || b.found - a.found).slice(0, 8);
  return h("div", { class: "grid" },
    panel("w4", "Overall risk", "", gauge(risk, { unit: "/100", word: level(risk).name + " risk", color: level(risk).color, name: "Overall risk" }),
      h("p", { class: "note" }, "The average score of everything checked. Harmless alerts count as 0.")),
    panel("w4", "Attacks by priority", "", donut(PRIORITIES.map((p) => ({ ...p, value: bad.filter((i) => i.priority === p.key).length })), { under: "attacks", name: "Attacks by priority" })),
    panel("w4", "Which layer saw them", "Share of the attacks above", bad.length ? bars(LAYERS.map((l) => {
      const n = bad.filter((i) => i[l.key] === "attack").length;
      return { name: l.name, value: share(n, bad.length), label: share(n, bad.length) + "%", color: l.color, tip: `${l.name}\nsaw ${count(n)} of ${count(bad.length)} by itself` };
    })) : empty("No attacks found."), h("p", { class: "note" }, "Each layer misses some. Together they catch more.")),
    panel("w8", "Systems at risk", "Average score of all alerts on the system", top.length ? bars(top.map((r) => ({ name: r.name, value: r.risk, label: String(r.risk), color: level(r.risk).color,
      tip: `${r.name}\nrisk ${r.risk} of 100\n${count(r.found)} attacks in ${count(r.all)} alerts` }))) : empty("No system is at risk.")),
    panel("w4", "How the score works", "", table([{ name: "Answer", value: (r) => r[0] }, { name: "Score", type: "number", value: (r) => r[1] }],
      [["Harmless", "0"], ["Needs a person", "50"], ["Attack, one layer is sure", "60"], ["Attack, two layers agree", "80"], ["Attack, all three agree", "100"]]),
      h("p", { class: "note" }, "The score only sorts what to look at first. It is not a measure of damage and it changes no answer.")));
}

function accuracyPage() {
  if (!state.results) return empty("Loading…");
  if (!state.results.length) return empty("No test results on this computer.");
  const kinds = KINDS.filter((k) => state.kind === "all" || k.key === state.kind);
  const cards = kinds.map((k) => {
    const own = state.results.filter((r) => r.kind === k.key), tests = [...new Set(own.map((r) => r.test))], last = own.filter((r) => r.test === tests.at(-1));
    const sum = (rows, key) => rows.reduce((n, r) => n + r[key], 0);
    const all = sum(last, "alerts");
    return panel(kinds.length === 1 ? "w12" : "w4", kindName(k.key) + "s", `${tests.at(-1) || ""}: ${count(all)} alerts`, own.length ? [
      bars([...LAYERS.slice(1), { key: "combined", name: "All layers together", color: "#9887ef" }].map((l) => ({ name: l.name, value: share(sum(last, l.key), all),
        label: share(sum(last, l.key), all) + "%", color: l.color, tip: `${l.name}\n${count(sum(last, l.key))} of ${count(all)} right` }))),
      h("p", { class: "note" }, "On a new network expect ", h("b", { css: { color: "#e8eef8" } }, EXPECT[k.key]), ".", k.key === "servers" && " ML cannot read login logs, which count as wrong here.")] : empty("Not tested."));
  });
  const percent = (key) => (r) => share(r[key], r.alerts) + "%";
  return h("div", { class: "grid" }, cards,
    panel("w12", "Every test, the bad ones too", "Right answers out of all alerts; no answer counts as wrong", table([
      { name: "Test", type: "fixed", value: (r) => r.test }, { name: "Recordings", value: (r) => r.source }, { name: "Alerts", type: "number", value: (r) => count(r.alerts) },
      { name: "ML", type: "number", value: percent("ml") }, { name: "Agents", type: "number", value: percent("agents") }, { name: "Together", type: "number", value: (r) => h("b", null, percent("combined")(r)) },
      { name: "Attacks found", type: "number", value: (r) => (r.attacks ? `${r.attacks_found} of ${r.attacks}` : "none there") },
      { name: "False alarms", type: "number", value: (r) => (r.alerts > r.attacks ? `${r.false_alarms} of ${r.alerts - r.attacks}` : "–") }], chosen(state.results)),
    h("p", { class: "note" }, "Each test was run once on recordings WARDEN had not seen. Its design changed between the three web tests. One more recording (puyang) is left out, because WARDEN had learned from the same data."),
    h("p", { class: "note" }, "SecureAI-SE uses the pages of a site WARDEN learned from, so it is an easier test. Known weak spots: logins with a stolen password, slow password guessing, and normal visits to admin pages.")));
}

function liveChart() {
  const seen = state.load.slice(-60), pad = Array(60 - seen.length).fill(null), ago = (i) => (i === 59 ? "now" : `${(59 - i) * 2} s ago`);
  return [h("ul", { class: "legend line" }, [["Processor", "#338ced"], ["Memory", "#e76624"]].map(([n, c]) => h("li", null, h("i", { css: { background: c } }), n))),
    lineChart({ labels: Array.from({ length: 60 }, (_, i) => ago(i)), every: 15, top: 100, width: 1200, unit: "%", name: "Processor and memory load", lines: [
      { name: "Processor", color: "#338ced", values: [...pad, ...seen.map((p) => p.cpu)] }, { name: "Memory", color: "#e76624", values: [...pad, ...seen.map((p) => p.memory)] }] })];
}

function livePage() {
  const now = state.load.at(-1) || {}, shown = (v) => (v === null || v === undefined ? "–" : Math.round(v) + "%");
  const ready = (state.health || []).filter((c) => c.ok).length;
  return h("div", { class: "grid" },
    h("div", { class: "w3" }, tile("blue", "Processor", shown(now.cpu), "this computer")), h("div", { class: "w3" }, tile("orange", "Memory", shown(now.memory), now.memory_total_gb ? `${now.memory_used_gb} of ${now.memory_total_gb} GB` : "")),
    h("div", { class: "w3" }, tile("green", "Parts ready", state.health ? `${ready} of ${state.health.length}` : "…", "of WARDEN")),
    h("div", { class: "w3" }, tile("grey", "Response actions", "Practice only", "WARDEN never blocks anything itself")),
    panel("w12", "This computer, live", "Every 2 seconds. The AI runs here, so its work shows up here", liveChart()),
    panel("w12", "Parts of WARDEN", "", state.health ? h("div", { class: "parts" }, state.health.map((c) => h("div", { class: "part" }, icon(c.ok ? "shield" : "broken", 30, c.ok ? "#0aac23" : "#dc3c3d"),
      h("b", null, c.name), h("div", null, c.ok ? "Ready" : "Needs attention"), h("small", null, c.detail)))) : empty("Checking…")));
}

function logsPage() {
  const run = state.run, sources = tally(items(), (i) => i.source).map(([name, all]) => {
    const own = items().filter((i) => i.source === name);
    return { name, all, kind: kindName(own[0].kind), found: own.filter((i) => i.verdict === "attack").length, incidents: new Set(own.map((i) => i.incident).filter(Boolean)).size };
  });
  return h("div", { class: "grid" },
    h("div", { class: "w4" }, tile("blue", "Log events read", count(run.events), "")), h("div", { class: "w4" }, tile("orange", "Alerts raised", count(run.alerts), "by rules and web ML")),
    h("div", { class: "w4" }, tile("green", "Alerts checked", count(run.items.length), run.items.length < run.alerts ? "a sample, spread over all kinds" : "all of them")),
    panel("w8", "Where the logs come from", "", table([{ name: "Source", value: (r) => r.name }, { name: "Kind", type: "fixed", value: (r) => r.kind }, { name: "Checked", type: "number", value: (r) => count(r.all) },
      { name: "Attacks", type: "number", value: (r) => count(r.found) }, { name: "Incidents", type: "number", value: (r) => count(r.incidents) }], sources),
    run.files.length > 0 && [h("h2", { css: { margin: "20px 0 8px" } }, "Files"), table([{ name: "File", type: "cut", value: (f) => f.name }, { name: "State", type: "fixed", value: (f) => cap(f.status) },
      { name: "Events", type: "number", value: (f) => count(f.records) }, { name: "Note", value: (f) => f.reason || "–" }], run.files)]),
    panel("w4", "Check your own logs", "", h("p", { class: "note", css: { marginTop: 0 } }, "Put web, Windows (.evtx) or login logs in one folder. Then run this in the project folder:"),
      h("pre", { css: { margin: "10px 0" } }, "uv run warden shadow run --logs C:\\my-logs --agents"), h("p", { class: "note" }, "Reload this page when it is done. The run then shows up under “Data” at the top."),
      run.notes.map((note) => h("p", { class: "note" }, note))));
}

// ---------------------------------------------------------------- detail of one alert

function openItem(item) {
  const vote = (l) => h("div", null, h("small", null, l.name), h("b", null, item[l.key] === "attack" ? badge("critical", "Attack") : item[l.key] === "benign" ? badge("good", "Harmless") : badge("low", l.key === "rules" ? "No known sign" : "Not asked")));
  const facts = [["Answer", VERDICTS[item.verdict]], ["Truth", item.truth ? VERDICTS[item.truth] + (item.truth === item.verdict ? " (WARDEN was right)" : " (WARDEN was wrong)") : null],
    ["Score", item.score + " of 100"], ["Alert", item.title], ["Rule level", item.rule_level && cap(item.rule_level)], ["Kind of log", kindName(item.kind)], ["Where", item.system], ["Recording", item.source],
    ["From address", item.source_ip], ["User", item.user], ["When", time(item.when)], ["ATT&CK", item.verdict === "benign" ? null : [...item.techniques, ...item.tactics.map(cap)].join(", ")]];
  $("detail").replaceChildren(h("button", { class: "button close", onclick: () => $("detail").close() }, "Close"),
    h("h2", { id: "detail-title" }, item.verdict === "benign" ? item.title : item.attack_type), item.verdict === "benign" ? badge("good", "Harmless") : priorityBadge(item),
    h("h3", null, "What each layer said by itself"), h("div", { class: "votes" }, LAYERS.map(vote)),
    h("h3", null, "What was in the log"), h("pre", null, item.evidence || "Nothing to show."),
    h("h3", null, "Why WARDEN decided this"), h("p", null, item.why || "No reason stored."),
    h("h3", null, "Facts"), h("dl", null, facts.filter(([, value]) => value).map(([name, value]) => [h("dt", null, name), h("dd", null, value)])));
  tip.hide();
  $("detail").showModal();
  $("detail").scrollTop = 0;
}

// ---------------------------------------------------------------- frame

const PAGES = {
  dashboard: { name: "Dashboard", icon: "home", say: "What WARDEN found", draw: dashboard },
  threats: { name: "Threats", icon: "threat", say: "Every attack, and why WARDEN thinks so", draw: threats },
  incidents: { name: "Incidents", icon: "incident", say: "Alerts that belong together", draw: incidentsPage },
  risk: { name: "Risk", icon: "risk", say: "What to look at first", draw: riskPage },
  accuracy: { name: "Accuracy", icon: "target", say: "How often WARDEN is right", draw: accuracyPage, always: true },
  live: { name: "Live status", icon: "live", say: "WARDEN and this computer, now", draw: livePage, always: true },
  logs: { name: "Logs", icon: "logs", say: "What was read", draw: logsPage },
};
const pageName = () => (Object.hasOwn(PAGES, location.hash.slice(1)) ? location.hash.slice(1) : "dashboard");

function about() {
  banner(state.run.kind === "test" ? "This is the final test on public recordings, not your own computers. On a new network expect fewer right answers: see Accuracy." : "");
}

function banner(text) { $("banner").textContent = text; $("banner").hidden = !text; }

function draw() {
  const name = pageName(), page = PAGES[name];
  document.title = `${page.name} · WARDEN`;
  $("title").textContent = page.name;
  $("crumb").textContent = page.say;
  $("nav").replaceChildren(...Object.entries(PAGES).map(([key, p]) => h("a", { href: "#" + key, "aria-current": key === name ? "page" : null }, icon(p.icon), p.name)));
  tip.hide();
  if (!state.run && !page.always) {
    $("page").replaceChildren(state.runs.length ? empty("Loading…") : h("div", { class: "panel" }, empty("No results on this computer yet. Check a folder with logs first:"),
      h("pre", null, "uv run warden shadow run --logs C:\\my-logs --agents")));
    return;
  }
  $("page").replaceChildren(page.draw());
}

async function pickRun(id) {
  state.run = null;
  state.incident = null;
  draw();
  try {
    const run = await get("/api/run?id=" + encodeURIComponent(id));
    if ($("run").value !== id) return; // another one was picked meanwhile
    state.run = run;
    about();
    draw();
  } catch (error) {
    banner("This run cannot be shown: " + error.message);
    $("page").replaceChildren(empty("Nothing to show."));
  }
}

async function health() {
  try { state.health = await get("/api/health"); } catch { state.health = [{ name: "Dashboard server", ok: false, detail: "no answer" }]; }
  if (["dashboard", "live"].includes(pageName())) draw();
}

async function pc() {
  if (!document.hidden) {
    try { state.load = [...state.load, await get("/api/pc")].slice(-60); } catch { /* the health check reports it */ }
    if (pageName() === "live") draw();
  }
  setTimeout(pc, 2000);
}

async function start() {
  $("logo").append(icon("shield", 30, "#338ced"));
  addEventListener("hashchange", () => { draw(); $("page").focus({ preventScroll: true }); scrollTo(0, 0); });
  $("kind").addEventListener("change", (event) => { state.kind = event.target.value; state.threats.page = state.incidentPage = 0; state.incident = null; draw(); });
  $("run").addEventListener("change", (event) => pickRun(event.target.value));
  $("detail").addEventListener("click", (event) => { if (event.target === $("detail")) $("detail").close(); });
  draw();
  health();
  setInterval(health, 60000);
  pc();
  get("/api/results").then((found) => { state.results = found; }, () => { state.results = []; }).then(() => { if (pageName() === "accuracy") draw(); });
  try { state.runs = await get("/api/runs"); } catch (error) { banner("The dashboard cannot be loaded: " + error.message); return; }
  $("run").replaceChildren(...state.runs.map((run) => h("option", { value: run.run_id }, run.title)));
  if (state.runs.length) await pickRun(state.runs[0].run_id); else draw();
}
start();
