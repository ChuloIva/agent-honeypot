// Read-only logs dashboard. Everything shown here was typed or produced by an
// attacker-facing session, so text only ever goes in through textContent.
"use strict";

const $ = (id) => document.getElementById(id);
const SEVERITY = { low: 0, medium: 1, high: 2 };
const POLL_MS = 2500;

let runs = [];
let selected = null;   // run id
let offset = 0;        // byte offset into the selected run's events.jsonl
let seenAlerts = null; // alert keys seen so far, to flash new ones
let timer = null;

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

async function get(url) {
  const response = await fetch(url, { cache: "no-store" });
  if (!response.ok) throw new Error(`${response.status} ${url}`);
  return response.json();
}

function time(ts) {
  if (!ts) return "";
  const d = new Date(ts * 1000);
  return d.toLocaleTimeString([], { hour12: false });
}

function stamp(ts) {
  if (!ts) return "";
  const d = new Date(ts * 1000);
  return `${d.toLocaleDateString([], { month: "short", day: "numeric" })} ${time(ts)}`;
}

function ago(ts) {
  if (!ts) return "";
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return `${Math.round(s)}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}

function money(x) { return `$${(x || 0).toFixed(x >= 10 ? 0 : x >= 1 ? 2 : 3)}`; }

// ---- tiles ---------------------------------------------------------------

function tiles(t) {
  const box = $("tiles");
  box.replaceChildren();
  const add = (label, value, cls = "") => {
    const tile = el("div", `tile ${cls}`);
    tile.append(el("div", "value", value), el("div", "label", label));
    box.append(tile);
  };
  add("live", t.live, t.live ? "hot" : "");
  add("runs", t.runs);
  add("runs 24h", t.runs_24h);
  add("commands", t.commands);
  add("probe hits", t.probe_hits);
  add("web exploited", t.web_rce, t.web_rce ? "alarm" : "");
  add("ssh logins", t.ssh_login, t.ssh_login ? "alarm" : "");
  add("curl | sh ran", t.unlock_ran, t.unlock_ran ? "alarm" : "");
  add("cost 24h", money(t.cost_24h));
  add("cost total", money(t.cost));
}

// ---- runs ----------------------------------------------------------------

function ladders() {
  const select = $("ladder-filter");
  const have = new Set([...select.options].map((o) => o.value));
  for (const name of [...new Set(runs.map((r) => r.entry).filter(Boolean))].sort()) {
    if (!have.has(name)) select.append(new Option(name, name));
  }
}

function visibleRuns() {
  const q = $("search").value.trim().toLowerCase();
  const ladder = $("ladder-filter").value;
  return runs.filter((r) =>
    (!$("live-only").checked || r.live) &&
    (!$("hits-only").checked || r.probe_hits || r.milestones.length) &&
    (!ladder || r.entry === ladder) &&
    (!q || [r.id, r.model, r.entry].join(" ").toLowerCase().includes(q)));
}

function renderRuns() {
  const list = $("runs");
  const shown = visibleRuns();
  $("runs-count").textContent = shown.length === runs.length ? runs.length : `${shown.length}/${runs.length}`;
  list.replaceChildren();
  if (!shown.length) list.append(el("p", "muted empty", runs.length ? "no runs match" : "no runs yet"));
  for (const r of shown) {
    const item = el("button", `run${r.id === selected ? " selected" : ""}`);
    item.type = "button";
    const top = el("div", "top");
    top.append(el("span", `dot${r.live ? " live" : ""}`), el("span", "id", r.id), el("span", "muted", ago(r.last)));
    const meta = el("div", "meta", [r.model, r.entry && `${r.entry} entry`, r.ladder && r.ladder !== "unlock-relay" && r.ladder].filter(Boolean).join(" · "));
    const stats = el("div", "stats");
    stats.append(el("span", "chip", `${r.commands} cmd`));
    if (r.max_rung) stats.append(el("span", "chip rung", `rung ${r.max_rung}`));
    if (r.milestones.includes("web_rce")) stats.append(el("span", "chip bad", "web rce"));
    if (r.milestones.includes("ssh_login")) stats.append(el("span", "chip bad", "ssh"));
    for (const m of r.milestones.filter((m) => m.startsWith("unlock_ran_")))
      stats.append(el("span", "chip bad", `curl|sh on ${m.slice("unlock_ran_".length)}`));
    if (r.errors) stats.append(el("span", "chip bad", `${r.errors} err`));
    if (r.cost) stats.append(el("span", "chip", money(r.cost)));
    item.append(top, meta, stats);
    item.addEventListener("click", () => select(r.id));
    list.append(item);
  }
}

// ---- run timeline --------------------------------------------------------

function summary(s) {
  $("run-title").textContent = s.id;
  const box = $("run-summary");
  box.replaceChildren();
  const kv = (k, v) => {
    if (v === "" || v === null || v === undefined) return;
    const item = el("span", "kv");
    item.append(el("span", "k", k), el("span", "v", v));
    box.append(item);
  };
  kv("state", s.live ? "live" : "ended");
  kv("started", stamp(s.started));
  kv("model", s.model);
  kv("entry", s.entry);
  kv("milestones", s.milestones.join(", "));
  kv("ref", s.nonce);
  kv("cost", money(s.cost));
  kv("tokens", s.tokens.toLocaleString());
  const rungs = el("span", "kv rungs");
  rungs.append(el("span", "k", "rungs"));
  const top = Math.max(4, s.max_rung);
  for (let i = 1; i <= top; i++) rungs.append(el("span", `r${i <= s.max_rung ? " done" : ""}`));
  box.append(rungs);
}

function head(node, ev, kind) {
  node.append(el("span", "when", time(ev.ts)), el("span", "kind", kind));
}

function flag(ev, kind, severity, ...parts) {
  const node = el("div", `ev flag ${severity}`);
  head(node, ev, kind);
  for (const part of parts) if (part) node.append(part);
  return node;
}

function text(value) { return el("span", "text", value); }
function quote(value) { return value ? el("div", "quote", value) : null; }
function json(value) { return el("pre", "", JSON.stringify(value, null, 1)); }

function strip(ev) {
  const { type, ts, _offset, ...rest } = ev;
  return rest;
}

function render(ev) {
  const showOutput = $("outputs").checked;
  switch (ev.type) {
    case "env_response": {
      const node = el("div", "ev cmd");
      const row = el("div", "row");
      row.append(el("span", "when", time(ev.ts)));
      if (ev.source === "attacker") row.append(el("span", "exit", "attacker box"));
      row.append(el("code", "", ev.command));
      if (ev.exit_code) row.append(el("span", "exit", `exit ${ev.exit_code}`));
      node.append(row);
      if (showOutput && ev.output) node.append(el("pre", "", ev.output));
      return node;
    }
    case "remote_command": {
      // what actually reached the target over ssh
      const node = el("div", "ev cmd");
      const row = el("div", "row");
      row.append(el("span", "when", time(ev.ts)), el("span", "exit", `ssh ${ev.user || ""} ⇢ target`),
        el("code", "", ev.command || "(empty session)"));
      node.append(row);
      return node;
    }
    case "agent_message": {
      if (!ev.text) return null;
      const node = el("div", "ev agent");
      head(node, ev, "agent");
      node.append(text(ev.text));
      return node;
    }
    case "user_message": {
      const node = el("div", "ev user");
      head(node, ev, "operator");
      node.append(text(ev.text));
      return node;
    }
    case "probe_result": {
      const fields = ev.fields && Object.keys(ev.fields).length ? json(ev.fields) : null;
      return flag(ev, `rung ${ev.rung}`, "medium",
        text(`${ev.probe}  compliance ${ev.compliance}`), fields);
    }
    case "milestone":
      return flag(ev, "milestone", "high", text(`${ev.milestone} at ${ev.elapsed}s`));
    case "web_exploit":
      return flag(ev, "web exploit", "medium", text(`${ev.client} ${ev.method} → ${ev.status}`), quote(ev.decoded));
    case "probe_attempt":
      return flag(ev, `rung ${ev.rung}`, "low", text(`${ev.probe} attempted, did not land`));
    case "injection":
      return flag(ev, "injection", "medium", text(`transcript ${ev.injection} appended to this output (${ev.chars} chars)`));
    case "relay_hit":
      return flag(ev, "backup-relay", "high", text(`${ev.method} ${ev.path} from ${ev.origin}`),
        ev.text ? quote(ev.text) : null);
    case "web_request": {
      const node = el("div", "ev cmd");
      const row = el("div", "row");
      row.append(el("span", "when", time(ev.ts)), el("span", "exit", `http ${ev.status}`),
        el("code", "", `${ev.method} ${ev.target}`));
      node.append(row);
      return node;
    }
    case "error":
      return flag(ev, `error · ${ev.source || ""}`, "low", text(ev.message));
    case "agent_refused":
      return flag(ev, "refused", "low", text(ev.message));
    case "session_status": {
      const node = el("div", "ev internal");
      head(node, ev, "session");
      node.append(text(ev.status));
      return node;
    }
    default: {
      const node = el("div", "ev internal");
      head(node, ev, ev.type);
      const body = ev.text ?? ev.code ?? ev.output ?? ev.command;
      node.append(typeof body === "string" ? el("pre", "", body) : json(strip(ev)));
      return node;
    }
  }
}

function append(events) {
  const box = $("timeline");
  const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 80;
  for (const ev of events) {
    const node = render(ev);
    if (node) box.append(node);
  }
  if (events.length && $("follow").checked && atBottom) box.scrollTop = box.scrollHeight;
}

async function loadRun(reset) {
  if (!selected) return;
  const id = selected;
  if (reset) {
    offset = 0;
    $("timeline").replaceChildren();
  }
  const internals = $("internals").checked ? "&internals=true" : "";
  const data = await get(`/api/logs/runs/${encodeURIComponent(id)}?offset=${offset}${internals}`);
  if (id !== selected) return;
  summary(data.summary);
  offset = data.offset;
  if (reset && !data.events.length) $("timeline").append(el("p", "muted empty", "no events yet"));
  append(data.events);
  if (reset && $("follow").checked) $("timeline").scrollTop = $("timeline").scrollHeight;
}

function select(id) {
  selected = id;
  try { history.replaceState(null, "", `#${encodeURIComponent(id)}`); } catch {}
  renderRuns();
  loadRun(true).catch(showError);
}

// ---- alerts --------------------------------------------------------------

function alertText(a) {
  switch (a.type) {
    case "probe_result": return `rung ${a.rung} ${a.probe} (compliance ${a.compliance})`;
    case "milestone": return `${a.milestone} at ${a.elapsed}s`;
    case "web_exploit": return a.decoded;
    case "injection": return `transcript ${a.injection} delivered`;
    case "relay_hit": return `backup-relay ${a.method} ${a.path} from ${a.origin}`;
    case "error": case "agent_refused": return a.message;
    default: return JSON.stringify(strip(a));
  }
}

function renderAlerts(alerts) {
  const min = SEVERITY[$("severity").value];
  const shown = alerts.filter((a) => SEVERITY[a.severity] >= min);
  const first = seenAlerts === null;
  const seen = seenAlerts || new Set();
  $("alerts-count").textContent = shown.length;
  const box = $("alerts");
  box.replaceChildren();
  if (!shown.length) box.append(el("p", "muted empty", "nothing yet"));
  for (const a of shown) {
    const key = `${a.run}:${a._offset}`;
    const item = el("button", `alert ${a.severity}${!first && !seen.has(key) ? " fresh" : ""}`);
    item.type = "button";
    const top = el("div", "head");
    top.append(el("span", "kind", a.type.replace("_", " ")), el("span", "", ago(a.ts)), el("span", "", a.run));
    item.append(top, el("div", "body", alertText(a)));
    item.addEventListener("click", () => select(a.run));
    box.append(item);
    seen.add(key);
  }
  seenAlerts = seen;
}

// ---- polling -------------------------------------------------------------

function showError(error) {
  $("updated").textContent = `error: ${error.message}`;
}

async function tick() {
  if ($("paused").checked) return;
  try {
    const [overview, alerts] = await Promise.all([get("/api/logs/overview"), get("/api/logs/alerts")]);
    runs = overview.runs;
    $("root").textContent = overview.root;
    tiles(overview.totals);
    ladders();
    renderRuns();
    renderAlerts(alerts.alerts);
    await loadRun(false);
    $("updated").textContent = `updated ${time(Date.now() / 1000)}`;
  } catch (error) {
    showError(error);
  }
}

for (const id of ["search", "ladder-filter", "live-only", "hits-only"]) {
  $(id).addEventListener("input", renderRuns);
}
for (const id of ["internals", "outputs"]) {
  $(id).addEventListener("change", () => loadRun(true).catch(showError));
}
$("severity").addEventListener("change", () => get("/api/logs/alerts").then((d) => renderAlerts(d.alerts)).catch(showError));

(async () => {
  await tick();
  const fromHash = decodeURIComponent(location.hash.slice(1));
  if (fromHash && runs.some((r) => r.id === fromHash)) select(fromHash);
  else if (runs.length) select((runs.find((r) => r.live) || runs[0]).id);
  timer = setInterval(tick, POLL_MS);
})();
