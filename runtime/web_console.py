"""Zero-Dependency Real-Time Web Console (`swallow ui` / `runtime/web_console.py`).

Pure Python 3.12+ standard library `ThreadingHTTPServer` bound strictly to `127.0.0.1`
by default, serving a self-contained dark sci-fi single-page console (100% inline HTML/CSS/JS,
zero npm/CDN dependencies) + secret-scrubbed JSON APIs:
  - GET  /                    Interactive 5-tab console (Capability Map, Playground, Record & Crystallize, Reactive Watch, Benchmark)
  - GET  /health              Service liveness & index telemetry
  - GET  /api/overview        Unified totals across static, dynamic, Arsenal, OpenCLI, Workbench, Watch & Code Mode
  - GET  /api/search?q=...    Unified capability search (static + dynamic + Arsenal + OpenCLI)
  - GET  /api/inventory       Live SwallowWorkbench weapon inventory + dynamic cards + detected AI clients
  - POST /api/call            Invoke any swallowed capability tool or Arsenal organ
  - POST /api/code            Execute bounded Code Mode Python workflow sandbox
  - POST /api/crystallize     Compile & hot-mount a 0-token 4-way capability
  - GET  /api/watch           List ReactiveWatcher rules & recent audit event log
  - POST /api/watch/add       Add a new 0-token watch rule
  - POST /api/watch/test      Test a watch rule or evaluate an ad-hoc deterministic predicate
  - GET  /api/bench           View cached or run live reproducible `swallow bench` suite
  - GET  /v1/tools            OpenAI Tools function-calling schema export
"""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sys
import threading
import time
from typing import Any, Mapping, Sequence
import urllib.parse
import webbrowser

PROJ_ROOT = Path(__file__).resolve().parent.parent
if str(PROJ_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJ_ROOT))

from mcpifier.cap_ir import now_utc_iso, scrub_outbound, scrub_string_secrets  # noqa: E402
from runtime.benchmark_suite import BenchmarkSuite  # noqa: E402
from runtime.client_setup import ClientSetup  # noqa: E402
from runtime.code_mode_mcp import CodeModeEngine, CodeModeMcpCore  # noqa: E402

CONSOLE_VERSION = "3.0.0"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765

_CONSOLE_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Swallow-Anything v3.0 — Apex Overdrive Console</title>
<style>
:root {
  --bg: #070b14;
  --bg2: #0d1424;
  --panel: rgba(16, 24, 42, 0.88);
  --border: rgba(56, 189, 248, 0.22);
  --border-hi: rgba(56, 189, 248, 0.55);
  --text: #e2e8f0;
  --muted: #94a3b8;
  --cyan: #38bdf8;
  --emerald: #34d399;
  --amber: #fbbf24;
  --rose: #fb7185;
  --violet: #a78bfa;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: var(--sans);
  background: radial-gradient(1200px 600px at 15% -10%, rgba(56,189,248,0.14), transparent),
              radial-gradient(900px 500px at 90% 0%, rgba(167,139,250,0.12), transparent),
              var(--bg);
  color: var(--text);
  min-height: 100vh;
}
header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 14px 24px;
  border-bottom: 1px solid var(--border);
  background: rgba(7, 11, 20, 0.85);
  backdrop-filter: blur(10px);
  position: sticky;
  top: 0;
  z-index: 20;
}
.brand { display: flex; align-items: center; gap: 12px; }
.orb {
  width: 12px; height: 12px; border-radius: 50%;
  background: var(--emerald);
  box-shadow: 0 0 14px var(--emerald);
}
.brand h1 { margin: 0; font-size: 16px; letter-spacing: 0.6px; font-weight: 700; }
.brand span { font-size: 11px; color: var(--cyan); font-family: var(--mono); background: rgba(56,189,248,0.12); padding: 2px 8px; border-radius: 999px; border: 1px solid var(--border); }
.hdr-stats { display: flex; gap: 10px; flex-wrap: wrap; font-family: var(--mono); font-size: 12px; }
.pill { padding: 4px 10px; border-radius: 999px; background: var(--bg2); border: 1px solid var(--border); color: var(--muted); }
.pill b { color: var(--cyan); }
nav.tabs {
  display: flex; gap: 6px; padding: 10px 24px;
  border-bottom: 1px solid var(--border);
  background: rgba(13, 20, 36, 0.7);
  overflow-x: auto;
}
nav.tabs button {
  background: transparent; color: var(--muted); border: 1px solid transparent;
  padding: 8px 14px; border-radius: 8px; cursor: pointer; font-size: 13px; font-weight: 600;
  transition: all 0.15s ease;
}
nav.tabs button:hover { color: var(--text); border-color: var(--border); }
nav.tabs button.active {
  color: #06131f; background: linear-gradient(135deg, var(--cyan), var(--emerald));
  border-color: transparent;
}
main { max-width: 1420px; margin: 0 auto; padding: 20px 24px 48px; }
.tab-panel { display: none; }
.tab-panel.active { display: block; }
.grid-metrics {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 18px;
}
.metric-card {
  background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px;
}
.metric-card .lbl { font-size: 11px; text-transform: uppercase; letter-spacing: 0.7px; color: var(--muted); }
.metric-card .val { font-size: 24px; font-weight: 700; font-family: var(--mono); color: var(--cyan); margin-top: 6px; }
.metric-card .sub { font-size: 11px; color: var(--emerald); margin-top: 4px; font-family: var(--mono); }
.card {
  background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 16px; margin-bottom: 16px;
}
.card h2 { margin: 0 0 12px; font-size: 15px; color: var(--cyan); display: flex; justify-content: space-between; align-items: center; }
.split { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
@media (max-width: 960px) { .split { grid-template-columns: 1fr; } }
.row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 10px; }
input, select, textarea {
  background: #080e1a; color: var(--text); border: 1px solid var(--border);
  border-radius: 8px; padding: 8px 10px; font-family: var(--mono); font-size: 12px;
}
input:focus, select:focus, textarea:focus { outline: none; border-color: var(--cyan); }
textarea { width: 100%; min-height: 140px; resize: vertical; line-height: 1.45; }
.btn {
  background: linear-gradient(135deg, #0284c7, #0ea5e9); color: #fff; border: none;
  padding: 8px 14px; border-radius: 8px; cursor: pointer; font-size: 12px; font-weight: 600;
}
.btn:hover { filter: brightness(1.12); }
.btn.sec { background: #1e293b; border: 1px solid var(--border); color: var(--text); }
.btn.em { background: linear-gradient(135deg, #059669, #10b981); }
.chips { display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 12px; }
.chip {
  font-size: 11px; font-family: var(--mono); padding: 4px 10px; border-radius: 999px;
  background: #0f172a; border: 1px solid var(--border); color: var(--muted); cursor: pointer;
}
.chip.active { border-color: var(--cyan); color: var(--cyan); background: rgba(56,189,248,0.14); }
.cap-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 12px; }
.cap-item {
  background: #0b1220; border: 1px solid var(--border); border-radius: 10px; padding: 12px;
  cursor: pointer; transition: border-color 0.15s, transform 0.15s;
}
.cap-item:hover { border-color: var(--border-hi); transform: translateY(-1px); }
.cap-head { display: flex; justify-content: space-between; align-items: center; gap: 6px; }
.cap-id { font-family: var(--mono); font-size: 12px; color: var(--cyan); font-weight: 700; word-break: break-all; }
.badge { font-family: var(--mono); font-size: 10px; padding: 2px 6px; border-radius: 6px; background: rgba(52,211,153,0.14); color: var(--emerald); }
.badge.ars { background: rgba(167,139,250,0.18); color: var(--violet); }
.badge.ocli { background: rgba(251,191,36,0.16); color: var(--amber); }
.cap-title { font-size: 12px; color: var(--text); margin: 6px 0; }
.cap-tools { font-family: var(--mono); font-size: 11px; color: var(--muted); word-break: break-word; }
pre.out {
  background: #050811; border: 1px solid var(--border); border-radius: 8px;
  padding: 12px; font-family: var(--mono); font-size: 12px; color: #cbd5e1;
  max-height: 440px; overflow: auto; white-space: pre-wrap; word-break: break-word; margin: 8px 0 0;
}
.weapon-list { display: flex; gap: 6px; flex-wrap: wrap; }
.weapon { font-family: var(--mono); font-size: 11px; padding: 3px 8px; border-radius: 6px; border: 1px solid var(--border); }
.weapon.on { color: var(--emerald); border-color: rgba(52,211,153,0.4); background: rgba(52,211,153,0.08); }
.weapon.off { color: var(--rose); border-color: rgba(251,113,133,0.3); opacity: 0.7; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <div class="orb"></div>
    <h1>SWALLOW-ANYTHING</h1>
    <span>v3.0 APEX OVERDRIVE</span>
  </div>
  <div class="hdr-stats" id="hdrStats">
    <div class="pill">Code Mode: <b id="stTools">4 tools</b></div>
    <div class="pill">Schema: <b id="stBytes">-- B</b></div>
    <div class="pill">Caps: <b id="stCaps">--</b></div>
    <div class="pill">Arsenal: <b id="stArsenal">--</b></div>
    <div class="pill">OpenCLI: <b id="stOpencli">--</b></div>
  </div>
</header>
<nav class="tabs">
  <button class="active" data-tab="map">Capability Map</button>
  <button data-tab="play">Live Playground</button>
  <button data-tab="cryst">Record &amp; Crystallize</button>
  <button data-tab="watch">Reactive Watch</button>
  <button data-tab="bench">Benchmark</button>
</nav>
<main>
  <!-- TAB 1: CAPABILITY MAP -->
  <section id="tab-map" class="tab-panel active">
    <div class="grid-metrics" id="overviewCards"></div>
    <div class="card">
      <h2>Live Workbench Weapons <span id="wbSummary" style="font-size:12px;color:var(--muted)"></span></h2>
      <div class="weapon-list" id="weaponList">Loading inventory...</div>
    </div>
    <div class="card">
      <h2>Unified Capability Map</h2>
      <div class="row">
        <input id="searchQ" placeholder="Search capabilities, Arsenal organs, OpenCLI sites..." style="flex:1;min-width:220px;">
        <button class="btn" onclick="runSearch()">Search</button>
      </div>
      <div class="chips" id="surfaceChips">
        <span class="chip active" data-s="">all</span>
        <span class="chip" data-s="dynamic">dynamic</span>
        <span class="chip" data-s="arsenal">arsenal</span>
        <span class="chip" data-s="opencli">opencli</span>
        <span class="chip" data-s="web">web</span>
        <span class="chip" data-s="mac">mac</span>
        <span class="chip" data-s="phone">phone</span>
        <span class="chip" data-s="wire">wire</span>
        <span class="chip" data-s="deep_protocol">deep_protocol</span>
        <span class="chip" data-s="reality_iot">reality_iot</span>
      </div>
      <div class="cap-grid" id="capGrid"></div>
    </div>
  </section>

  <!-- TAB 2: LIVE PLAYGROUND -->
  <section id="tab-play" class="tab-panel">
    <div class="split">
      <div class="card">
        <h2>Direct Capability Call (POST /api/call)</h2>
        <div class="row">
          <input id="callCapId" placeholder="cap_id (e.g. s2_open_meteo_forecast)" style="flex:1">
          <input id="callTool" placeholder="tool (e.g. discover)" style="flex:1">
        </div>
        <textarea id="callArgs">{"limit": 3}</textarea>
        <div class="row" style="margin-top:8px;">
          <button class="btn" onclick="runCapCall()">Execute Tool</button>
          <label style="font-size:12px;color:var(--muted)"><input type="checkbox" id="callWrites" checked> allow_writes</label>
        </div>
        <pre class="out" id="callOut">Ready.</pre>
      </div>
      <div class="card">
        <h2>Code Mode Python Sandbox (POST /api/code)</h2>
        <textarea id="codeSnippet">hits = umcp.search("meteo", limit=5)
result = {"count": hits["count"], "totals": hits["totals"]}</textarea>
        <div class="row" style="margin-top:8px;">
          <button class="btn em" onclick="runCodeMode()">Run Python Workflow</button>
          <label style="font-size:12px;color:var(--muted)"><input type="checkbox" id="codeWrites" checked> allow_writes</label>
        </div>
        <pre class="out" id="codeOut">Ready.</pre>
      </div>
    </div>
  </section>

  <!-- TAB 3: RECORD & CRYSTALLIZE -->
  <section id="tab-cryst" class="tab-panel">
    <div class="card">
      <h2>Crystallizer Studio (POST /api/crystallize)</h2>
      <div class="row">
        <select id="crystMode" onchange="loadCrystPreset()">
          <option value="from_traffic">from_traffic</option>
          <option value="from_semantic_macro">from_semantic_macro</option>
          <option value="from_workflow">from_workflow</option>
          <option value="from_main_world_rpc">from_main_world_rpc</option>
          <option value="auto_swallow">auto_swallow</option>
        </select>
        <input id="crystCapId" placeholder="cap_id (e.g. dyn_demo_cap)" style="flex:1">
        <label style="font-size:12px;color:var(--muted)"><input type="checkbox" id="crystHotMount"> hot_mount</label>
        <button class="btn em" onclick="runCrystallize()">Crystallize</button>
      </div>
      <textarea id="crystSpec">{
  "title": "Demo Traffic API",
  "base_url": "https://jsonplaceholder.typicode.com",
  "endpoints": [
    {"method": "GET", "path": "/todos/1", "tool_name": "get_todo"}
  ]
}</textarea>
      <pre class="out" id="crystOut">Select a mode, edit spec JSON, and click Crystallize.</pre>
    </div>
  </section>

  <!-- TAB 4: REACTIVE WATCH -->
  <section id="tab-watch" class="tab-panel">
    <div class="split">
      <div class="card">
        <h2>Watch Rules &amp; Event Log <button class="btn sec" onclick="loadWatch()">Refresh</button></h2>
        <pre class="out" id="watchState">Loading watch state...</pre>
      </div>
      <div class="card">
        <h2>Predicate / Rule Tester (POST /api/watch/test)</h2>
        <textarea id="watchTestBody">{
  "predicate": {"path": "data.price", "lt": 100},
  "payload": {"data": {"price": 79.5, "sku": "GPU-1"}},
  "prev_payload": {"data": {"price": 120.0, "sku": "GPU-1"}}
}</textarea>
        <div class="row" style="margin-top:8px;">
          <button class="btn" onclick="runWatchTest()">Evaluate Predicate (0 LLM Tokens)</button>
        </div>
        <pre class="out" id="watchTestOut">Ready.</pre>
      </div>
    </div>
  </section>

  <!-- TAB 5: BENCHMARK -->
  <section id="tab-bench" class="tab-panel">
    <div class="card">
      <h2>Reproducible Hardcore Benchmark (swallow bench)
        <button class="btn em" onclick="loadBench(true)">Run Fresh Benchmark</button>
      </h2>
      <div class="grid-metrics" id="benchCards"></div>
      <pre class="out" id="benchOut">Click "Run Fresh Benchmark" or wait for cached results...</pre>
    </div>
  </section>
</main>
<script>
let currentSurface = "";
document.querySelectorAll("nav.tabs button").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("nav.tabs button").forEach(b => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach(p => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById("tab-" + btn.dataset.tab).classList.add("active");
    if (btn.dataset.tab === "watch") loadWatch();
    if (btn.dataset.tab === "bench") loadBench(false);
  });
});
document.querySelectorAll("#surfaceChips .chip").forEach(ch => {
  ch.addEventListener("click", () => {
    document.querySelectorAll("#surfaceChips .chip").forEach(c => c.classList.remove("active"));
    ch.classList.add("active");
    currentSurface = ch.dataset.s;
    runSearch();
  });
});
document.getElementById("searchQ").addEventListener("keydown", e => { if (e.key === "Enter") runSearch(); });

async function api(path, opts) {
  const r = await fetch(path, opts);
  return await r.json();
}
async function loadOverview() {
  const ov = await api("/api/overview");
  const t = ov.totals || {};
  document.getElementById("stTools").textContent = (ov.code_mode?.tools_count || 4) + " tools";
  document.getElementById("stBytes").textContent = (ov.code_mode?.tools_schema_bytes || "--") + " B";
  document.getElementById("stCaps").textContent = (t.static || 0) + "+" + (t.dynamic || 0);
  document.getElementById("stArsenal").textContent = t.arsenal_organs ?? 0;
  document.getElementById("stOpencli").textContent = t.opencli_sites ?? 0;
  const cards = [
    ["Static + Dynamic", (t.static || 0) + " / " + (t.dynamic || 0), "0-token 4-way caps"],
    ["Arsenal Organs", t.arsenal_organs ?? 0, "Zero-copy hub bridge"],
    ["OpenCLI Sites", t.opencli_sites ?? 0, (t.opencli_commands || 0) + " commands"],
    ["Workbench Weapons", (ov.workbench?.ready || 0) + "/" + (ov.workbench?.total || 0), "Zone A live arsenal"],
    ["Watch Rules", ov.watch?.rules_count ?? 0, "0-token 24/7 reflexes"],
    ["Code Mode Schema", (ov.code_mode?.tools_schema_bytes || 0) + " B", "< 4,096 B budget"]
  ];
  document.getElementById("overviewCards").innerHTML = cards.map(([l,v,s]) =>
    `<div class="metric-card"><div class="lbl">${l}</div><div class="val">${v}</div><div class="sub">${s}</div></div>`
  ).join("");
}
async function loadInventory() {
  const inv = await api("/api/inventory");
  const wb = inv.workbench || {};
  const weapons = wb.weapons || {};
  const entries = Object.entries(weapons);
  document.getElementById("wbSummary").textContent = `${wb.ready_count || 0}/${wb.total_count || entries.length} ready`;
  document.getElementById("weaponList").innerHTML = entries.map(([k, v]) => {
    const ok = v && (v.available || v.installed || v.ok);
    return `<span class="weapon ${ok ? 'on' : 'off'}">${ok ? '●' : '○'} ${k}</span>`;
  }).join("") || "<span class='muted'>No weapons reported</span>";
}
async function runSearch() {
  const q = encodeURIComponent(document.getElementById("searchQ").value || "");
  const s = encodeURIComponent(currentSurface || "");
  const res = await api(`/api/search?q=${q}&surface=${s}&limit=36`);
  const items = res.results || [];
  document.getElementById("capGrid").innerHTML = items.map(it => {
    const cls = it.origin === "arsenal" ? "ars" : (it.origin === "opencli" ? "ocli" : "");
    const tools = (it.tools || it.commands || []).slice(0, 6).map(x => typeof x === "string" ? x : x.name).join(", ");
    const firstTool = (it.tools && it.tools[0]) ? (typeof it.tools[0] === "string" ? it.tools[0] : it.tools[0].name) : "discover";
    return `<div class="cap-item" onclick='openInPlayground(${JSON.stringify(it.cap_id)}, ${JSON.stringify(firstTool)})'>
      <div class="cap-head"><span class="cap-id">${it.cap_id}</span><span class="badge ${cls}">${it.surface || it.origin}</span></div>
      <div class="cap-title">${(it.title || "").slice(0, 90)}</div>
      <div class="cap-tools">${tools || "discover"}</div>
    </div>`;
  }).join("") || "<div style='color:var(--muted)'>No matching capabilities.</div>";
}
function openInPlayground(capId, toolName) {
  document.getElementById("callCapId").value = capId;
  document.getElementById("callTool").value = toolName || "discover";
  document.querySelector('nav.tabs button[data-tab="play"]').click();
}
async function runCapCall() {
  const out = document.getElementById("callOut");
  out.textContent = "Running...";
  let args = {};
  try { args = JSON.parse(document.getElementById("callArgs").value || "{}"); } catch (e) { out.textContent = "Invalid JSON: " + e; return; }
  const res = await api("/api/call", {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({
      cap_id: document.getElementById("callCapId").value.trim(),
      tool: document.getElementById("callTool").value.trim() || "discover",
      args, allow_writes: document.getElementById("callWrites").checked
    })
  });
  out.textContent = JSON.stringify(res, null, 2);
}
async function runCodeMode() {
  const out = document.getElementById("codeOut");
  out.textContent = "Executing...";
  const res = await api("/api/code", {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({
      code: document.getElementById("codeSnippet").value,
      allow_writes: document.getElementById("codeWrites").checked
    })
  });
  out.textContent = JSON.stringify(res, null, 2);
}
function loadCrystPreset() {
  const m = document.getElementById("crystMode").value;
  const presets = {
    from_traffic: {title: "Demo Traffic API", base_url: "https://jsonplaceholder.typicode.com", endpoints: [{method: "GET", path: "/todos/1", tool_name: "get_todo"}]},
    from_semantic_macro: {title: "Mac Probe Macro", verbs: [{name: "probe_app", description: "Probe Finder", steps: [{engine: "jxa", script: "JSON.stringify({app: 'Finder'})"}]}]},
    from_workflow: {title: "Composed Workflow", steps: [{id: "step_1", cap_id: "s2_open_meteo_forecast", tool: "discover", args: {}}]},
    from_main_world_rpc: {title: "Main World RPC", tab_match: "example.com", rpcs: [{name: "read_state", js_expr: "document.title"}]},
    auto_swallow: {target: "https://petstore.swagger.io/v2/swagger.json"}
  };
  document.getElementById("crystSpec").value = JSON.stringify(presets[m] || {}, null, 2);
}
async function runCrystallize() {
  const out = document.getElementById("crystOut");
  out.textContent = "Crystallizing...";
  let spec = {};
  try { spec = JSON.parse(document.getElementById("crystSpec").value || "{}"); } catch (e) { out.textContent = "Invalid spec JSON: " + e; return; }
  const res = await api("/api/crystallize", {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({
      mode: document.getElementById("crystMode").value,
      cap_id: document.getElementById("crystCapId").value.trim(),
      spec, hot_mount: document.getElementById("crystHotMount").checked
    })
  });
  out.textContent = JSON.stringify(res, null, 2);
}
async function loadWatch() {
  const res = await api("/api/watch");
  document.getElementById("watchState").textContent = JSON.stringify(res, null, 2);
}
async function runWatchTest() {
  const out = document.getElementById("watchTestOut");
  let body = {};
  try { body = JSON.parse(document.getElementById("watchTestBody").value || "{}"); } catch (e) { out.textContent = "Invalid JSON: " + e; return; }
  const res = await api("/api/watch/test", {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify(body)
  });
  out.textContent = JSON.stringify(res, null, 2);
}
async function loadBench(forceRun) {
  const out = document.getElementById("benchOut");
  out.textContent = forceRun ? "Running offline benchmark suite..." : "Loading benchmark telemetry...";
  const res = await api(forceRun ? "/api/bench?run=1" : "/api/bench");
  const s = res.summary || {};
  const cards = [
    ["Token Reduction", (s.token_reduction_pct ?? "--") + "%", (s.code_mode_bytes || 0) + " B vs " + (s.flat_mcp_bytes || 0) + " B"],
    ["Gate 8 Catch Rate", Math.round((s.gate_8_catch_rate ?? 0) * 100) + "%", "Fake writers blocked"],
    ["Triage Latency", (s.triage_ms ?? "--") + " ms", "HTTP " + (s.http_swallow_ms ?? "--") + "ms"],
    ["Batch Devour", (s.devour_rate_per_min ?? "--") + "/m", "Concurrent targets/min"],
    ["Watch Throughput", (s.watch_predicates_per_sec ?? "--") + "/s", "0 LLM tokens"]
  ];
  document.getElementById("benchCards").innerHTML = cards.map(([l,v,sub]) =>
    `<div class="metric-card"><div class="lbl">${l}</div><div class="val">${v}</div><div class="sub">${sub}</div></div>`
  ).join("");
  out.textContent = JSON.stringify(res, null, 2);
}
loadOverview();
loadInventory();
runSearch();
</script>
</body>
</html>
"""


class WebConsoleApp:
    """Backend controller powering `runtime/web_console.py` APIs."""

    def __init__(
        self,
        *,
        engine: CodeModeEngine | None = None,
        dynamic_dir: Path | str | None = None,
        watcher: Any = None,
    ) -> None:
        self.engine = engine or CodeModeEngine(dynamic_dir=dynamic_dir)
        self.mcp_core = CodeModeMcpCore(self.engine)
        self._watcher = watcher
        self._bench_cache: dict[str, Any] | None = None
        self._lock = threading.RLock()

    def _get_watcher(self) -> Any:
        if self._watcher is None:
            try:
                from runtime.reactive_watcher import ReactiveWatcher

                self._watcher = ReactiveWatcher(code_engine=self.engine)
            except Exception:
                return None
        return self._watcher

    def overview(self) -> dict[str, Any]:
        search_snap = self.engine.search_capabilities(query="", limit=1)
        totals = dict(search_snap.get("totals") or {})
        wb_inv = self.engine.workbench("inventory", {})
        weapons = wb_inv.get("weapons") if isinstance(wb_inv, Mapping) else {}
        ready_cnt = int(wb_inv.get("ready_count") or 0) if isinstance(wb_inv, Mapping) else 0
        total_cnt = int(wb_inv.get("total_count") or (len(weapons) if isinstance(weapons, Mapping) else 0))

        watcher = self._get_watcher()
        rules_count = 0
        events_count = 0
        if watcher is not None:
            try:
                rules_count = len(watcher.list_rules())
                events_count = len(watcher.tail_events(limit=20))
            except Exception:
                pass

        with self._lock:
            bench_summary = (self._bench_cache or {}).get("summary")

        return scrub_outbound(
            {
                "ok": True,
                "service": "swallow-web-console",
                "version": CONSOLE_VERSION,
                "timestamp": now_utc_iso(),
                "totals": totals,
                "code_mode": {
                    "tools_count": len(self.mcp_core.tools_list_payload()),
                    "tools_schema_bytes": self.mcp_core.tools_schema_bytes(),
                    "openai_tools_count": len(self.mcp_core.export_openai_tools()),
                },
                "workbench": {
                    "ok": bool(wb_inv.get("ok")) if isinstance(wb_inv, Mapping) else False,
                    "ready": ready_cnt,
                    "total": total_cnt,
                },
                "watch": {
                    "available": watcher is not None,
                    "rules_count": rules_count,
                    "recent_events_count": events_count,
                },
                "bench_summary": bench_summary,
            },
            scrub_pii=False,
        )

    def inventory(self) -> dict[str, Any]:
        wb_inv = self.engine.workbench("inventory", {})
        pkgs = self.engine.discover_packages()
        dynamic_ids = sorted(cid for cid, (_, org) in pkgs.items() if org == "dynamic")
        arsenal_count = len(self.engine.list_arsenal_organs(limit=500))
        clients_preview = ClientSetup().run(apply=False)
        return scrub_outbound(
            {
                "ok": True,
                "workbench": wb_inv,
                "dynamic_capabilities": dynamic_ids,
                "dynamic_count": len(dynamic_ids),
                "static_count": len(pkgs) - len(dynamic_ids),
                "arsenal_count": arsenal_count,
                "detected_clients": clients_preview.get("detected_clients") or [],
            },
            scrub_pii=False,
        )

    def search(self, *, query: str = "", surface: str = "", include_schema: bool = False, limit: int = 25) -> dict[str, Any]:
        return self.engine.search_capabilities(
            query=query,
            surface=surface,
            include_schema=include_schema,
            limit=limit,
        )

    def call_tool(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        cap_id = str(payload.get("cap_id") or "").strip()
        tool = str(payload.get("tool") or "discover").strip()
        args = payload.get("args") if isinstance(payload.get("args"), Mapping) else {}
        allow_writes = bool(payload.get("allow_writes", True))
        mode = str(payload.get("mode") or "")
        if not cap_id:
            return {"ok": False, "error": "cap_id is required"}
        return self.engine.call_capability(
            cap_id,
            tool,
            args,
            allow_writes=allow_writes,
            mode=mode,
        )

    def run_code(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        code = str(payload.get("code") or "")
        allow_writes = bool(payload.get("allow_writes", True))
        timeout_sec = float(payload.get("timeout_sec") or 30.0)
        return self.engine.execute_workflow(code, allow_writes=allow_writes, timeout_sec=timeout_sec)

    def crystallize(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        mode = str(payload.get("mode") or "").strip()
        cap_id = str(payload.get("cap_id") or "").strip()
        spec = payload.get("spec") if isinstance(payload.get("spec"), Mapping) else {}
        verify_call = payload.get("verify_call") if isinstance(payload.get("verify_call"), Mapping) else None
        hot_mount = bool(payload.get("hot_mount", True))
        if not mode:
            return {"ok": False, "error": "mode is required"}
        return self.engine.crystallize(
            mode=mode,
            cap_id=cap_id,
            spec=spec,
            verify_call=verify_call,
            hot_mount=hot_mount,
        )

    def watch_state(self) -> dict[str, Any]:
        watcher = self._get_watcher()
        if watcher is None:
            return {
                "ok": True,
                "available": False,
                "rules": [],
                "events": [],
                "rules_count": 0,
                "events_count": 0,
            }
        rules = watcher.list_rules()
        events = watcher.tail_events(limit=30)
        return scrub_outbound(
            {
                "ok": True,
                "available": True,
                "rules_count": len(rules),
                "events_count": len(events),
                "rules": rules,
                "events": events,
            },
            scrub_pii=False,
        )

    def watch_add(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        watcher = self._get_watcher()
        if watcher is None:
            return {"ok": False, "error": "ReactiveWatcher is not available"}
        try:
            rule = watcher.add_rule(dict(payload))
            return scrub_outbound({"ok": True, "rule": rule}, scrub_pii=False)
        except Exception as exc:
            return {"ok": False, "error": scrub_string_secrets(f"{type(exc).__name__}: {exc}")}

    def watch_test(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        rule_id = str(payload.get("rule_id") or "").strip()
        watcher = self._get_watcher()
        if rule_id:
            if watcher is None:
                return {"ok": False, "error": "ReactiveWatcher is not available"}
            try:
                res = watcher.test_rule(
                    rule_id,
                    sample_event=payload.get("sample_event"),
                )
                return scrub_outbound({"ok": bool(res.get("ok", True)), **res}, scrub_pii=False)
            except Exception as exc:
                return {"ok": False, "error": scrub_string_secrets(f"{type(exc).__name__}: {exc}")}

        pred = payload.get("predicate")
        if isinstance(pred, Mapping):
            try:
                from runtime.reactive_watcher import evaluate_predicate as eval_fn
            except ImportError:
                from runtime.benchmark_suite import _fallback_evaluate_predicate as eval_fn
            matched, reason = eval_fn(
                pred,
                payload.get("payload"),
                prev_payload=payload.get("prev_payload"),
            )
            return scrub_outbound(
                {
                    "ok": True,
                    "matched": bool(matched),
                    "reason": str(reason),
                    "llm_tokens_used": 0,
                },
                scrub_pii=False,
            )
        return {"ok": False, "error": "Provide 'rule_id' or 'predicate' + 'payload'"}

    def bench(self, *, force_run: bool = False) -> dict[str, Any]:
        with self._lock:
            if self._bench_cache is not None and not force_run:
                return dict(self._bench_cache)
        suite = BenchmarkSuite(dynamic_dir=self.engine.dynamic_dir)
        report = suite.run()
        with self._lock:
            self._bench_cache = report
        return dict(report)

    def close(self) -> None:
        self.mcp_core.close()


class WebConsoleHandler(BaseHTTPRequestHandler):
    """HTTP handler serving the inline SPA and JSON APIs on localhost."""

    server_version = f"SwallowWebConsole/{CONSOLE_VERSION}"

    @property
    def app(self) -> WebConsoleApp:
        return self.server.console_app  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _send_bytes(self, code: int, body: bytes, content_type: str, *, cache_control: str = "no-store") -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", cache_control)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, code: int, payload: Any) -> None:
        clean = scrub_outbound(payload, scrub_pii=False)
        raw = json.dumps(clean, ensure_ascii=False).encode("utf-8")
        self._send_bytes(code, raw, "application/json; charset=utf-8")

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or "0")
        if length < 0 or length > 4 * 1024 * 1024:
            raise ValueError("Payload too large")
        if length == 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        if not raw.strip():
            return {}
        parsed = json.loads(raw)
        if not isinstance(parsed, Mapping):
            raise ValueError("JSON body must be an object")
        return dict(parsed)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        path = parsed.path

        if path in ("/", "/index.html"):
            self._send_bytes(200, _CONSOLE_HTML.encode("utf-8"), "text/html; charset=utf-8", cache_control="no-cache")
            return

        if path in ("/health", "/healthz"):
            pkgs = self.app.engine.discover_packages()
            self._send_json(
                200,
                {
                    "ok": True,
                    "service": "swallow-web-console",
                    "version": CONSOLE_VERSION,
                    "capabilities_indexed": len(pkgs),
                    "tools_count": len(self.app.mcp_core.tools_list_payload()),
                    "tools_schema_bytes": self.app.mcp_core.tools_schema_bytes(),
                },
            )
            return

        if path == "/api/overview":
            self._send_json(200, self.app.overview())
            return

        if path == "/api/inventory":
            self._send_json(200, self.app.inventory())
            return

        if path == "/api/search":
            q = (qs.get("q") or qs.get("query") or [""])[0]
            surf = (qs.get("surface") or [""])[0]
            inc = (qs.get("include_schema") or ["false"])[0].lower() in ("1", "true", "yes")
            try:
                lim = int((qs.get("limit") or ["25"])[0])
            except ValueError:
                lim = 25
            self._send_json(200, self.app.search(query=q, surface=surf, include_schema=inc, limit=lim))
            return

        if path == "/api/watch":
            self._send_json(200, self.app.watch_state())
            return

        if path == "/api/bench":
            force = (qs.get("run") or ["0"])[0].lower() in ("1", "true", "yes")
            self._send_json(200, self.app.bench(force_run=force))
            return

        if path == "/v1/tools":
            oa = self.app.mcp_core.export_openai_tools()
            self._send_json(200, {"ok": True, "format": "openai_tools", "count": len(oa), "tools": oa})
            return

        self._send_json(404, {"ok": False, "error": f"Unknown endpoint: {path}"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        try:
            body = self._read_json_body()
        except Exception as exc:
            self._send_json(400, {"ok": False, "error": scrub_string_secrets(str(exc))})
            return

        try:
            if path == "/api/call":
                self._send_json(200, self.app.call_tool(body))
                return
            if path == "/api/code":
                self._send_json(200, self.app.run_code(body))
                return
            if path == "/api/crystallize":
                self._send_json(200, self.app.crystallize(body))
                return
            if path == "/api/watch/add":
                self._send_json(200, self.app.watch_add(body))
                return
            if path == "/api/watch/test":
                self._send_json(200, self.app.watch_test(body))
                return
            if path == "/api/bench":
                self._send_json(200, self.app.bench(force_run=True))
                return
        except Exception as exc:
            self._send_json(500, {"ok": False, "error": scrub_string_secrets(f"{type(exc).__name__}: {exc}")})
            return

        self._send_json(404, {"ok": False, "error": f"Unknown endpoint: {path}"})


class WebConsoleServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], console_app: WebConsoleApp) -> None:
        self.console_app = console_app
        super().__init__(server_address, WebConsoleHandler)


def create_console_server(
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    dynamic_dir: Path | str | None = None,
    engine: CodeModeEngine | None = None,
    watcher: Any = None,
    allow_remote: bool = False,
) -> WebConsoleServer:
    eff_host = str(host or DEFAULT_HOST).strip()
    if not allow_remote and eff_host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(f"Refusing non-loopback bind {eff_host!r} without allow_remote=True")
    app = WebConsoleApp(engine=engine, dynamic_dir=dynamic_dir, watcher=watcher)
    return WebConsoleServer((eff_host, int(port)), app)


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Swallow-Anything V3 Zero-Dependency Real-Time Web Console")
    ap.add_argument("--host", default=DEFAULT_HOST, help="Bind host (default: 127.0.0.1)")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT, help="Bind port (default: 8765)")
    ap.add_argument("--no-browser", action="store_true", help="Do not auto-open browser window")
    ap.add_argument("--allow-remote", action="store_true", help="Explicitly allow non-loopback bind")
    ap.add_argument("--dynamic-dir", default="", help="Override dynamic packages directory")
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    srv = create_console_server(
        host=args.host,
        port=args.port,
        dynamic_dir=args.dynamic_dir or None,
        allow_remote=bool(args.allow_remote),
    )
    h, p = srv.server_address[:2]
    url = f"http://{h}:{p}/"
    print(
        json.dumps(
            {
                "ok": True,
                "service": "swallow-web-console",
                "version": CONSOLE_VERSION,
                "url": url,
                "health_url": f"http://{h}:{p}/health",
                "overview_url": f"http://{h}:{p}/api/overview",
            },
            ensure_ascii=False,
        ),
        flush=True,
    )
    if not args.no_browser and sys.stdout.isatty():
        try:
            threading.Timer(0.4, lambda: webbrowser.open(url)).start()
        except Exception:
            pass
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
        srv.console_app.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
