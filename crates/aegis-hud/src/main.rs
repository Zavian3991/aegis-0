use std::collections::BTreeMap;
use std::env;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use aegis_bridge::json::{self, JsonValue};
use aegis_hud::{sense, synth, HudRuntime, RuneOptions};

const MAX_REQUEST_BYTES: usize = 64 * 1024;

const HUD_HTML: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Aegis Morph — Liquid Desktop HUD</title>
<style>
  :root {
    --bg: #070b0e;
    --panel: #0d1419;
    --panel2: #111a21;
    --line: #1a2a33;
    --line-hi: #24404d;
    --text: #dce9ef;
    --muted: #6f8a96;
    --emerald: #00ff9d;
    --emerald-dim: rgba(0, 255, 157, 0.12);
    --amber: #ffb84d;
    --amber-dim: rgba(255, 184, 77, 0.14);
    --red: #ff5c72;
    --red-dim: rgba(255, 92, 114, 0.14);
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0; padding: 0; height: 100%;
    background: var(--bg);
    background-image:
      linear-gradient(rgba(0,255,157,0.03) 1px, transparent 1px),
      linear-gradient(90deg, rgba(0,255,157,0.03) 1px, transparent 1px);
    background-size: 32px 32px;
    color: var(--text);
    font-family: ui-monospace, SFMono-Regular, "JetBrains Mono", Menlo, Consolas, monospace;
    font-size: 13px;
  }
  .app { display: grid; grid-template-rows: auto 1fr auto; height: 100vh; }
  header {
    display: flex; align-items: center; gap: 12px;
    padding: 10px 16px;
    background: rgba(7, 11, 14, 0.92);
    border-bottom: 1px solid var(--line);
    backdrop-filter: blur(8px);
  }
  .brand {
    display: flex; align-items: center; gap: 8px;
    font-weight: 700; letter-spacing: 0.08em; color: var(--emerald);
    white-space: nowrap;
  }
  .brand-dot {
    width: 9px; height: 9px; border-radius: 50%;
    background: var(--emerald);
    box-shadow: 0 0 10px var(--emerald);
  }
  .brand-dot.paused { background: var(--amber); box-shadow: 0 0 10px var(--amber); }
  .cmd-form { flex: 1; display: flex; gap: 8px; max-width: 780px; }
  .cmd-input {
    flex: 1; background: var(--panel); color: var(--text);
    border: 1px solid var(--line-hi); border-radius: 6px;
    padding: 8px 12px; font: inherit; outline: none;
  }
  .cmd-input:focus { border-color: var(--emerald); box-shadow: 0 0 0 2px var(--emerald-dim); }
  button {
    font: inherit; cursor: pointer; border-radius: 6px;
    border: 1px solid var(--line-hi); background: var(--panel2); color: var(--text);
    padding: 7px 12px; transition: border-color .15s, background .15s;
  }
  button:hover { border-color: var(--emerald); background: var(--emerald-dim); }
  button.primary { border-color: var(--emerald); color: var(--emerald); background: var(--emerald-dim); }
  button.danger { border-color: rgba(255,92,114,0.45); color: var(--red); }
  button.danger:hover { background: var(--red-dim); border-color: var(--red); }
  button.sm { padding: 3px 8px; font-size: 11px; }
  .spine-bar { margin-left: auto; display: flex; align-items: center; gap: 8px; white-space: nowrap; }
  .pill {
    padding: 5px 10px; border-radius: 999px; font-size: 11px; font-weight: 600;
    border: 1px solid rgba(0,255,157,0.35); color: var(--emerald); background: var(--emerald-dim);
  }
  .pill.paused {
    border-color: rgba(255,184,77,0.5); color: var(--amber); background: var(--amber-dim);
  }
  .pill.brain {
    cursor: pointer; border-color: var(--line-hi); color: var(--text); background: var(--panel);
  }
  .pill.brain.ai {
    border-color: rgba(0,255,157,0.45); color: var(--emerald); background: var(--emerald-dim);
  }
  .brain-bar {
    display: none; align-items: center; gap: 8px; flex-wrap: wrap;
    padding: 8px 16px; background: var(--panel); border-bottom: 1px solid var(--line-hi);
  }
  .brain-bar.open { display: flex; }
  .brain-bar select, .brain-bar input {
    background: var(--bg); color: var(--text); border: 1px solid var(--line-hi);
    border-radius: 5px; padding: 5px 8px; font: inherit; font-size: 12px;
  }
  .src-badge {
    display: inline-block; margin-left: 6px; padding: 1px 6px; border-radius: 999px;
    font-size: 9px; letter-spacing: 0.08em; text-transform: uppercase;
    border: 1px solid var(--line-hi); color: var(--muted);
  }
  .src-badge.ai { color: var(--emerald); border-color: rgba(0,255,157,0.4); background: var(--emerald-dim); }
  .card-head-btns { display: flex; gap: 5px; align-items: center; }
  .live-btn.on { border-color: var(--emerald); color: var(--emerald); background: var(--emerald-dim); }
  .spark-wrap {
    margin: 0 12px 8px; padding: 6px 8px; border-radius: 6px;
    background: #05080a; border: 1px solid var(--line);
    display: flex; align-items: center; gap: 10px;
  }
  .spark-meta { font-size: 10.5px; color: var(--emerald); white-space: nowrap; min-width: 78px; }
  .spark-svg { flex: 1; height: 26px; display: block; }

  main { display: grid; grid-template-columns: 310px 1fr; overflow: hidden; }
  aside {
    border-right: 1px solid var(--line);
    background: rgba(13, 20, 25, 0.85);
    overflow-y: auto; padding: 12px; display: flex; flex-direction: column; gap: 14px;
  }
  .sec-title {
    font-size: 10px; letter-spacing: 0.14em; text-transform: uppercase;
    color: var(--muted); margin: 0 0 6px; display: flex; justify-content: space-between;
  }
  .list { display: flex; flex-direction: column; gap: 5px; }
  .item {
    display: flex; align-items: center; justify-content: space-between; gap: 6px;
    padding: 7px 9px; border-radius: 6px;
    background: var(--panel); border: 1px solid var(--line);
    cursor: pointer;
  }
  .item:hover { border-color: var(--line-hi); background: var(--panel2); }
  .item.focused { border-color: rgba(0,255,157,0.45); }
  .item-main { min-width: 0; flex: 1; }
  .item-title { font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .item-sub { font-size: 11px; color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .ws-row { display: flex; flex-wrap: wrap; gap: 6px; }
  .limbs { display: flex; flex-wrap: wrap; gap: 5px; }
  .chip {
    font-size: 11px; padding: 2px 7px; border-radius: 4px;
    border: 1px solid var(--line-hi); color: var(--muted); background: var(--panel);
  }
  .chip.hi { color: var(--emerald); border-color: rgba(0,255,157,0.3); }

  section.canvas {
    overflow-y: auto; padding: 16px; display: flex; flex-direction: column; gap: 14px;
  }
  .cmd-toast {
    padding: 9px 12px; border-radius: 6px; border: 1px solid var(--line-hi);
    background: var(--panel); white-space: pre-wrap; max-height: 160px; overflow-y: auto;
    display: none;
  }
  .cmd-toast.show { display: block; }
  .cmd-toast.err { border-color: var(--red); background: var(--red-dim); color: #ffd4da; }
  .cmd-toast.ok { border-color: rgba(0,255,157,0.4); }

  .cards { display: grid; grid-template-columns: repeat(auto-fill, minmax(330px, 1fr)); gap: 14px; }
  .card {
    background: var(--panel); border: 1px solid var(--line-hi); border-radius: 8px;
    display: flex; flex-direction: column; overflow: hidden;
    box-shadow: 0 8px 24px rgba(0,0,0,0.35);
  }
  .card-head {
    display: flex; align-items: flex-start; justify-content: space-between; gap: 8px;
    padding: 10px 12px; border-bottom: 1px solid var(--line); background: var(--panel2);
  }
  .card-kind { font-size: 10px; text-transform: uppercase; letter-spacing: 0.12em; color: var(--emerald); }
  .card-title { font-size: 14px; font-weight: 700; margin-top: 2px; }
  .card-sub { font-size: 11px; color: var(--muted); word-break: break-all; }
  .card-actions { display: flex; flex-wrap: wrap; gap: 6px; padding: 10px 12px; }
  .card.drop-over, .item.drop-over {
    border-color: var(--emerald) !important;
    box-shadow: 0 0 0 2px rgba(0,255,157,0.35), 0 8px 24px rgba(0,255,157,0.12);
    background: var(--panel2);
  }
  .rune-tray {
    display: flex; align-items: center; gap: 8px; flex-wrap: wrap;
    padding: 8px 12px; border-radius: 8px;
    background: rgba(13,20,25,0.9); border: 1px solid var(--line-hi);
  }
  .rune-tray-label {
    font-size: 10px; letter-spacing: 0.14em; text-transform: uppercase; color: var(--muted);
    margin-right: 4px;
  }
  .rune-chip {
    display: inline-flex; align-items: center; gap: 5px;
    padding: 5px 10px; border-radius: 999px; cursor: grab; user-select: none;
    font-size: 11.5px; font-weight: 600;
    background: var(--panel2); border: 1px solid rgba(0,255,157,0.4); color: var(--emerald);
  }
  .rune-chip:active { cursor: grabbing; }
  .rune-chip.guard { border-color: rgba(255,184,77,0.5); color: var(--amber); }
  .rune-chip.link { border-color: rgba(125,211,252,0.5); color: #7dd3fc; }
  .rune-chip.echo { border-color: rgba(196,181,253,0.5); color: #c4b5fd; }
  .rune-chip.alert { border-color: rgba(255,92,114,0.5); color: #ff8fa0; }
  .rune-chip.freeze { border-color: rgba(103,232,249,0.5); color: #67e8f9; }
  .rune-chip.snap { border-color: rgba(253,224,71,0.45); color: #fde047; }
  .rune-chip.redact { border-color: rgba(251,146,60,0.5); color: #fb923c; }
  .rune-chip.ghost { border-color: rgba(203,213,225,0.45); color: #cbd5e1; }
  .rune-chip.heal { border-color: rgba(52,211,153,0.5); color: #34d399; }
  .rune-chip.pulse { border-color: rgba(250,204,21,0.55); color: #facc15; }
  .rune-chip.fix { border-color: rgba(244,114,182,0.5); color: #f472b6; }
  .card-runes { display: flex; flex-wrap: wrap; gap: 5px; padding: 0 12px 8px; }
  .rune-badge {
    display: inline-flex; align-items: center; gap: 5px;
    padding: 2px 7px; border-radius: 999px; font-size: 10px; font-weight: 600;
    border: 1px solid rgba(0,255,157,0.35); color: var(--emerald); background: var(--emerald-dim);
  }
  .rune-badge.guard { border-color: rgba(255,184,77,0.5); color: var(--amber); background: var(--amber-dim); }
  .rune-badge.link { border-color: rgba(125,211,252,0.5); color: #7dd3fc; background: rgba(125,211,252,0.12); }
  .rune-badge.echo { border-color: rgba(196,181,253,0.5); color: #c4b5fd; background: rgba(196,181,253,0.12); }
  .rune-badge.alert { border-color: rgba(255,92,114,0.5); color: #ff8fa0; background: var(--red-dim); }
  .rune-badge.freeze { border-color: rgba(103,232,249,0.55); color: #67e8f9; background: rgba(103,232,249,0.12); }
  .rune-badge.snap { border-color: rgba(253,224,71,0.45); color: #fde047; background: rgba(253,224,71,0.1); }
  .rune-badge.redact { border-color: rgba(251,146,60,0.5); color: #fb923c; background: rgba(251,146,60,0.12); }
  .rune-badge.ghost { border-color: rgba(203,213,225,0.45); color: #cbd5e1; background: rgba(203,213,225,0.1); }
  .rune-badge.heal { border-color: rgba(52,211,153,0.5); color: #34d399; background: rgba(52,211,153,0.12); }
  .rune-badge.pulse { border-color: rgba(250,204,21,0.55); color: #facc15; background: rgba(250,204,21,0.12); }
  .rune-badge.fix { border-color: rgba(244,114,182,0.5); color: #f472b6; background: rgba(244,114,182,0.12); }
  .rune-badge button {
    border: none; background: transparent; color: inherit; padding: 0 2px; font-size: 11px; line-height: 1;
  }
  .rune-badge button:hover { background: transparent; opacity: 0.7; }
  .chain-note {
    margin: 0 12px 8px; padding: 4px 8px; border-radius: 4px;
    font-size: 10.5px; color: #7dd3fc; background: rgba(125,211,252,0.08);
    border: 1px solid rgba(125,211,252,0.22);
  }
  .pill.glue.on { border-color: rgba(0,255,157,0.45); color: var(--emerald); background: var(--emerald-dim); }
  .form-bar {
    display: flex; align-items: center; gap: 6px; flex-wrap: wrap;
    padding: 6px 10px; border-radius: 7px;
    background: rgba(13,20,25,0.85); border: 1px solid var(--line-hi);
  }
  .form-btn { font-size: 11px; padding: 3px 9px; border-radius: 999px; }
  .form-btn.active { border-color: var(--emerald); color: var(--emerald); background: var(--emerald-dim); }
  .form-active-tag { font-size: 10.5px; color: var(--muted); margin-left: auto; }
  section.canvas[data-form="server"] { --form-accent: #38bdf8; border-top: 2px solid rgba(56,189,248,0.45); }
  section.canvas[data-form="risk"] { --form-accent: #ffb84d; border-top: 2px solid rgba(255,184,77,0.55); }
  section.canvas[data-form="code"] { --form-accent: #00ff9d; border-top: 2px solid rgba(0,255,157,0.45); }
  section.canvas[data-form="server"] .form-btn.active { border-color: #38bdf8; color: #38bdf8; background: rgba(56,189,248,0.14); }
  section.canvas[data-form="risk"] .form-btn.active { border-color: #ffb84d; color: #ffb84d; background: rgba(255,184,77,0.14); }
  .hidden-pill {
    font-size: 11px; color: var(--muted); background: var(--panel); border: 1px dashed var(--line-hi);
    border-radius: 999px; padding: 3px 10px; cursor: pointer;
  }
  .card-out {
    margin: 0 12px 12px; padding: 9px; border-radius: 6px;
    background: #05080a; border: 1px solid var(--line);
    color: #b7d7c8; font-size: 11.5px; line-height: 1.4;
    white-space: pre-wrap; max-height: 170px; overflow-y: auto;
  }

  footer {
    border-top: 1px solid var(--line); background: rgba(7,11,14,0.95);
    padding: 6px 14px;
  }
  .log-toggle {
    display: flex; justify-content: space-between; align-items: center;
    cursor: pointer; color: var(--muted); font-size: 11px; padding: 2px 0;
  }
  .log-body {
    max-height: 140px; overflow-y: auto; margin-top: 6px;
    display: none; flex-direction: column; gap: 3px; font-size: 11.5px;
  }
  .log-body.open { display: flex; }
  .log-row { display: flex; gap: 8px; padding: 2px 4px; border-radius: 4px; }
  .log-row.deny { color: var(--red); background: var(--red-dim); }
  .log-row.allow { color: #b7d7c8; }
</style>
</head>
<body>
<div class="app">
  <header>
    <div class="brand">
      <span id="brandDot" class="brand-dot"></span>
      <span>AEGIS MORPH</span>
    </div>
    <form id="cmdForm" class="cmd-form">
      <input id="cmdInput" class="cmd-input" type="text"
             placeholder="Goal or command (/): watch port 7777 · focus kitty · probe 8787 · git-status · find main" />
      <button id="morphGoalBtn" class="primary" type="button" title="Synthesize a live card (Ctrl+Enter)">✨ Morph Goal</button>
      <button type="submit">Run</button>
    </form>
    <div class="spine-bar">
      <button id="gluePill" class="pill brain glue on" type="button" title="Toggle cross-app clipboard & window Liquid Glue">GLUE: ON</button>
      <button id="brainPill" class="pill brain" type="button" title="Configure optional LLM brain">BRAIN: LOCAL</button>
      <span id="spinePill" class="pill">AEGIS SPINE: ARMED · epoch 1</span>
      <button id="pauseBtn" type="button">PAUSE</button>
      <button id="refreshBtn" type="button" title="Rescan desktop">Scan</button>
    </div>
  </header>

  <div id="brainBar" class="brain-bar">
    <span style="color:var(--muted);font-size:11px;letter-spacing:0.1em;">SYNTH BRAIN:</span>
    <select id="brainProvider">
      <option value="local">local (offline heuristic)</option>
      <option value="gemini">gemini</option>
      <option value="openai">openai</option>
      <option value="ollama">ollama (local LLM)</option>
    </select>
    <input id="brainModel" type="text" placeholder="model (optional)" size="18" />
    <input id="brainEndpoint" type="text" placeholder="endpoint override (optional)" size="26" />
    <input id="brainKey" type="password" placeholder="API key (memory only)" size="22" />
    <button id="brainSaveBtn" class="primary sm" type="button">Save Brain</button>
    <span id="brainNote" style="color:var(--muted);font-size:11px;"></span>
  </div>

  <main>
    <aside>
      <div>
        <div class="sec-title"><span>Workspaces</span><span id="hostTag"></span></div>
        <div id="wsList" class="ws-row"></div>
      </div>
      <div>
        <div class="sec-title"><span>Windows (Niri)</span><span id="winCount">0</span></div>
        <div id="winList" class="list"></div>
      </div>
      <div>
        <div class="sec-title"><span>Listening Ports</span><span id="portCount">0</span></div>
        <div id="portList" class="list"></div>
      </div>
      <div>
        <div class="sec-title"><span>Workspace</span><span id="branchTag"></span></div>
        <div id="repoBox" class="item">
          <div class="item-main">
            <div id="repoRoot" class="item-title"></div>
            <div id="repoSub" class="item-sub"></div>
          </div>
          <button id="morphRepoBtn" class="sm" type="button">Morph</button>
        </div>
      </div>
      <div>
        <div class="sec-title"><span>Machine Limbs</span><span id="limbCount">0</span></div>
        <div id="limbList" class="limbs"></div>
      </div>
    </aside>

    <section id="canvasSection" class="canvas" data-form="all">
      <div class="form-bar">
        <span class="rune-tray-label">Form:</span>
        <button class="form-btn active" data-mode="auto" type="button">AUTO</button>
        <button class="form-btn" data-mode="code" type="button">CODE</button>
        <button class="form-btn" data-mode="server" type="button">SERVER</button>
        <button class="form-btn" data-mode="risk" type="button">RISK</button>
        <button class="form-btn" data-mode="all" type="button">ALL</button>
        <span id="formActiveTag" class="form-active-tag">AUTO → ALL</span>
      </div>
      <div class="rune-tray">
        <span class="rune-tray-label">Runes (drag onto any card/item):</span>
        <span class="rune-chip watch" draggable="true" data-rune="watch" title="Auto-poll read-only status + latency sparkline">👁 Watch</span>
        <span class="rune-chip guard" draggable="true" data-rune="guard" title="Shield lock: block mutating commands on this card">🛡 Guard</span>
        <span class="rune-chip link" draggable="true" data-rune="link" title="Chain: run a target command on latency spike or error">🔗 Link</span>
        <span class="rune-chip echo" draggable="true" data-rune="echo" title="Stream every card event to /tmp/aegis-hud-echo-*.jsonl">📜 Echo</span>
        <span class="rune-chip alert" draggable="true" data-rune="alert" title="Desktop notification via notify-send on error or >200ms">🔔 Alert</span>
        <span class="rune-chip freeze" draggable="true" data-rune="freeze" title="SIGSTOP freeze process/window PID (remove rune to thaw)">❄️ Freeze</span>
        <span class="rune-chip snap" draggable="true" data-rune="snap" title="Line diff showing only what changed since last check">📸 Snap</span>
        <span class="rune-chip redact" draggable="true" data-rune="redact" title="Scrub tokens, IPs, emails before display & Echo log">✂️ Redact</span>
        <span class="rune-chip ghost" draggable="true" data-rune="ghost" title="Dry-run preview: never execute mutating buttons">👻 Ghost</span>
        <span class="rune-chip heal" draggable="true" data-rune="heal" title="Bounded revive command after 3 consecutive failures">🔁 Heal</span>
        <span class="rune-chip pulse" draggable="true" data-rune="pulse" title="Custom timer cadence (stops when PAUSED)">⚡ Pulse</span>
        <span class="rune-chip fix" draggable="true" data-rune="fix" title="Diagnose card error and add a 1-click fix button">🧠 Fix</span>
        <button id="wrapCliBtn" class="sm" type="button" style="margin-left:auto;">+ Wrap CLI</button>
      </div>
      <div id="toast" class="cmd-toast"></div>
      <div class="sec-title">
        <span>Active Morph Cards (click or drop a Rune onto any window/port on the left)</span>
        <span id="morphCount">0</span>
      </div>
      <div id="cards" class="cards"></div>
    </section>
  </main>

  <footer>
    <div id="logToggle" class="log-toggle">
      <span>Activity Log (quiet Aegis Spine decisions)</span>
      <span id="logCount">0 events · click to toggle</span>
    </div>
    <div id="logBody" class="log-body"></div>
  </footer>
</div>

<script>
let currentPaused = false;
let currentGlue = true;
let currentMorphs = [];
let currentChains = [];
let draggedRune = null;
const pollState = {};
const SYNTH_PREFIXES = ['build ', 'make ', 'watch ', 'create ', 'upgrade ', 'monitor ', 'synthesize '];

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

function showToast(text, isErr) {
  const t = document.getElementById('toast');
  t.textContent = text;
  t.className = 'cmd-toast show ' + (isErr ? 'err' : 'ok');
}

function renderSparklineSvg(samples) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 120 26');
  svg.setAttribute('preserveAspectRatio', 'none');
  svg.classList.add('spark-svg');
  if (!samples || samples.length < 2) {
    const line = document.createElementNS(ns, 'line');
    line.setAttribute('x1', '0'); line.setAttribute('y1', '20');
    line.setAttribute('x2', '120'); line.setAttribute('y2', '20');
    line.setAttribute('stroke', 'rgba(0,255,157,0.25)');
    line.setAttribute('stroke-width', '1');
    svg.appendChild(line);
    return svg;
  }
  const max = Math.max(...samples, 1);
  const min = Math.min(...samples, 0);
  const span = Math.max(max - min, 0.1);
  const pts = samples.map((v, i) => {
    const x = (i / (samples.length - 1)) * 120;
    const y = 23 - ((v - min) / span) * 19;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(' ');
  const poly = document.createElementNS(ns, 'polyline');
  poly.setAttribute('fill', 'none');
  poly.setAttribute('stroke', '#00ff9d');
  poly.setAttribute('stroke-width', '1.6');
  poly.setAttribute('points', pts);
  svg.appendChild(poly);
  return svg;
}

async function api(path, body) {
  const opts = body ? {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(body),
  } : { method: 'GET' };
  const res = await fetch(path, opts);
  return res.json();
}

async function runCommand(command, morphId, quiet) {
  const data = await api('/api/command', { command, morph_id: morphId || '' });
  if (morphId && data.allowed && typeof data.output === 'string') {
    const m = data.output.match(/\((\d+(?:\.\d+)?)\s*ms\)/);
    if (m) {
      const st = pollState[morphId] || { active: true, samples: [], lastRun: 0 };
      st.samples.push(parseFloat(m[1]));
      if (st.samples.length > 24) st.samples.shift();
      pollState[morphId] = st;
    }
  }
  if (!quiet) {
    showToast((data.allowed ? 'OK · ' : 'BLOCKED · ') + data.output, !data.allowed);
  }
  await refresh();
}

async function synthesizeGoal(goal) {
  const trimmed = (goal || '').trim();
  if (!trimmed) return;
  showToast('Synthesizing live Morph card for "' + trimmed + '"...', false);
  const data = await api('/api/synthesize', { goal: trimmed });
  if (data.card) {
    if (data.card.poll_ms >= 1000 && data.card.poll_command) {
      pollState[data.card.id] = { active: true, samples: [], lastRun: 0 };
    }
    if (data.warning) {
      showToast('WARN · ' + data.warning, true);
    } else {
      showToast('MORPHED · ' + data.card.title + ' (' + data.card.source + ')', false);
    }
  } else {
    showToast('BLOCKED · ' + (data.error || 'synthesis failed'), true);
  }
  await refresh();
}

async function morphEntity(kind, target, label) {
  await api('/api/morph', { kind, target: String(target), label: label || '' });
  await refresh();
}

async function detachMorph(id) {
  delete pollState[id];
  await api('/api/morph/detach', { id });
  await refresh();
}

async function applyRunePayload(payload) {
  const rune = payload.rune;
  if (rune === 'link' && !payload.target_command) {
    const cmd = prompt('Link chain target command (e.g., focus kitty or pause):', 'focus kitty');
    if (!cmd) return;
    const thrRaw = prompt('Trigger latency threshold in ms (0 = trigger on error):', '200');
    const thr = parseInt(thrRaw || '200', 10);
    payload.target_command = cmd.trim();
    payload.threshold_ms = isNaN(thr) ? 200 : thr;
  } else if (rune === 'heal' && !payload.target_command) {
    const cmd = prompt('Heal restart command (fires after 3 failures, max 3x):', 'shell echo restarting');
    if (!cmd) return;
    payload.target_command = cmd.trim();
  } else if (rune === 'pulse' && !payload.target_command) {
    const cmd = prompt('Pulse command to run on timer (leave empty for card first action):', '');
    const secRaw = prompt('Interval in seconds (min 5s):', '30');
    const sec = Math.max(5, parseInt(secRaw || '30', 10) || 30);
    if (cmd && cmd.trim()) payload.target_command = cmd.trim();
    payload.pulse_ms = sec * 1000;
  }
  const data = await api('/api/rune', payload);
  if (data.error) {
    showToast('BLOCKED · ' + data.error, true);
  } else if (data.card) {
    if (data.card.poll_ms >= 1000 && data.card.poll_command) {
      pollState[data.card.id] = pollState[data.card.id] || { active: true, samples: [], lastRun: 0 };
    }
    showToast(`RUNE · attached ${rune.toUpperCase()} to ${data.card.title}`, false);
  }
  await refresh();
}

async function removeRune(cardId, rune) {
  await api('/api/rune/remove', { card_id: cardId, rune });
  showToast(`RUNE · removed ${rune.toUpperCase()} from ${cardId}`, false);
  await refresh();
}

function wireDropTarget(node, getPayload) {
  node.addEventListener('dragover', (ev) => {
    ev.preventDefault();
    node.classList.add('drop-over');
  });
  node.addEventListener('dragleave', () => {
    node.classList.remove('drop-over');
  });
  node.addEventListener('drop', async (ev) => {
    ev.preventDefault();
    node.classList.remove('drop-over');
    const rune = (ev.dataTransfer && ev.dataTransfer.getData('text/plain')) || draggedRune;
    if (!rune) return;
    const payload = Object.assign({ rune }, getPayload());
    await applyRunePayload(payload);
  });
}

function render(data) {
  const snap = data.snapshot;
  currentPaused = !!data.paused;
  currentGlue = data.glue_enabled !== false;
  currentMorphs = data.morphs || [];
  currentChains = data.chains || [];
  const formMode = data.form_mode || 'auto';
  const activeForm = data.active_form || 'all';
  document.getElementById('canvasSection').dataset.form = activeForm;
  document.getElementById('formActiveTag').textContent =
    formMode === 'auto' ? `AUTO → ${activeForm.toUpperCase()}` : activeForm.toUpperCase();
  for (const fb of document.querySelectorAll('.form-btn')) {
    fb.classList.toggle('active', fb.dataset.mode === formMode);
  }

  const gp = document.getElementById('gluePill');
  gp.className = 'pill brain glue' + (currentGlue ? ' on' : '');
  gp.textContent = `GLUE: ${currentGlue ? 'ON' : 'OFF'}`;

  if (data.brain) {
    const bp = document.getElementById('brainPill');
    const isAi = data.brain.provider !== 'local';
    bp.className = 'pill brain' + (isAi ? ' ai' : '');
    bp.textContent = `BRAIN: ${data.brain.provider.toUpperCase()}`;
    document.getElementById('brainNote').textContent =
      `active: ${data.brain.provider} · ${data.brain.model}` + (data.brain.has_key ? ' · key loaded' : '');
  }

  const dot = document.getElementById('brandDot');
  const pill = document.getElementById('spinePill');
  const pauseBtn = document.getElementById('pauseBtn');
  dot.className = 'brand-dot' + (currentPaused ? ' paused' : '');
  pill.className = 'pill' + (currentPaused ? ' paused' : '');
  pill.textContent = `AEGIS SPINE: ${currentPaused ? 'PAUSED' : 'ARMED'} · epoch ${data.epoch}`;
  pauseBtn.textContent = currentPaused ? 'RESUME' : 'PAUSE';
  pauseBtn.className = currentPaused ? 'primary' : 'danger';

  document.getElementById('hostTag').textContent = `${snap.hostname} · ${snap.desktop}`;

  const wsList = document.getElementById('wsList');
  wsList.innerHTML = '';
  for (const ws of snap.workspaces) {
    const b = el('button', 'sm' + (ws.is_focused ? ' primary' : ''), `WS ${ws.idx}`);
    b.onclick = () => runCommand(`workspace ${ws.idx}`);
    wsList.appendChild(b);
  }

  const winList = document.getElementById('winList');
  winList.innerHTML = '';
  document.getElementById('winCount').textContent = snap.windows.length;
  for (const w of snap.windows) {
    const row = el('div', 'item' + (w.is_focused ? ' focused' : ''));
    const info = el('div', 'item-main');
    info.appendChild(el('div', 'item-title', `${w.app_id} (#${w.id})`));
    info.appendChild(el('div', 'item-sub', w.title || `pid ${w.pid}`));
    info.onclick = () => morphEntity('window', w.id, `${w.app_id} (#${w.id})`);
    const fb = el('button', 'sm', 'Focus');
    fb.onclick = (ev) => { ev.stopPropagation(); runCommand(`focus ${w.id}`); };
    row.appendChild(info);
    row.appendChild(fb);
    wireDropTarget(row, () => ({ kind: 'window', target: String(w.id), label: `${w.app_id} (#${w.id})` }));
    winList.appendChild(row);
  }

  const portList = document.getElementById('portList');
  portList.innerHTML = '';
  document.getElementById('portCount').textContent = snap.ports.length;
  for (const p of snap.ports) {
    const row = el('div', 'item');
    const info = el('div', 'item-main');
    info.appendChild(el('div', 'item-title', `:${p.port} · ${p.process}`));
    info.appendChild(el('div', 'item-sub', `${p.addr} (pid ${p.pid})`));
    info.onclick = () => morphEntity('port', p.port, `${p.process} :${p.port}`);
    const pb = el('button', 'sm', 'Probe');
    pb.onclick = (ev) => { ev.stopPropagation(); runCommand(`probe ${p.port} /`); };
    row.appendChild(info);
    row.appendChild(pb);
    wireDropTarget(row, () => ({ kind: 'port', target: String(p.port), label: `${p.process} :${p.port}` }));
    portList.appendChild(row);
  }

  document.getElementById('branchTag').textContent = snap.repo.branch;
  document.getElementById('repoRoot').textContent = snap.repo.root.split('/').pop() || snap.repo.root;
  document.getElementById('repoSub').textContent = `${snap.repo.dirty_count} changed · ${snap.repo.root}`;
  document.getElementById('morphRepoBtn').onclick = () => morphEntity('repo', snap.repo.root, 'Workspace Upgrade');
  wireDropTarget(document.getElementById('repoBox'), () => ({ kind: 'repo', target: snap.repo.root, label: 'Workspace Upgrade' }));

  const limbList = document.getElementById('limbList');
  limbList.innerHTML = '';
  document.getElementById('limbCount').textContent = snap.limbs.length;
  for (const l of snap.limbs) {
    limbList.appendChild(el('span', 'chip hi', l));
  }

  const cards = document.getElementById('cards');
  cards.innerHTML = '';
  const FORM_KINDS = {
    code: ['repo', 'debug', 'cli', 'window', 'custom', 'system'],
    server: ['port', 'monitor', 'system', 'cli'],
    risk: ['guard', 'window', 'monitor'],
  };
  const allowedKinds = FORM_KINDS[activeForm] || null;
  const visibleMorphs = allowedKinds ? currentMorphs.filter(c => allowedKinds.includes(c.kind)) : currentMorphs;
  const hiddenCount = currentMorphs.length - visibleMorphs.length;
  const countEl = document.getElementById('morphCount');
  countEl.innerHTML = '';
  countEl.appendChild(document.createTextNode(`${visibleMorphs.length}/${currentMorphs.length}`));
  if (hiddenCount > 0) {
    const showAll = el('button', 'hidden-pill', `+ ${hiddenCount} in other forms · Show All`);
    showAll.style.marginLeft = '8px';
    showAll.onclick = async () => { await api('/api/form', { mode: 'all' }); await refresh(); };
    countEl.appendChild(showAll);
  }
  for (const c of visibleMorphs) {
    const hasPoll = c.poll_ms >= 1000 && c.poll_command;
    if (hasPoll && !pollState[c.id]) {
      pollState[c.id] = { active: true, samples: [], lastRun: 0 };
    }
    const pst = pollState[c.id];

    const card = el('div', 'card');
    const head = el('div', 'card-head');
    const meta = el('div');
    const kindRow = el('div', 'card-kind', c.kind + ' morph');
    const src = c.source || 'manual';
    const srcBadge = el('span', 'src-badge' + (src.startsWith('ai-') ? ' ai' : ''), src);
    kindRow.appendChild(srcBadge);
    meta.appendChild(kindRow);
    meta.appendChild(el('div', 'card-title', c.title));
    meta.appendChild(el('div', 'card-sub', c.subtitle));

    const headBtns = el('div', 'card-head-btns');
    if (hasPoll) {
      const liveBtn = el('button', 'sm live-btn' + (pst.active ? ' on' : ''),
        (pst.active ? '● LIVE ' : '○ PAUSED ') + (c.poll_ms / 1000).toFixed(1) + 's');
      liveBtn.onclick = () => { pst.active = !pst.active; render(data); };
      headBtns.appendChild(liveBtn);
    }
    const detach = el('button', 'sm', '× Detach');
    detach.onclick = () => detachMorph(c.id);
    headBtns.appendChild(detach);
    head.appendChild(meta);
    head.appendChild(headBtns);
    card.appendChild(head);

    const acts = el('div', 'card-actions');
    for (const a of c.actions) {
      const btn = el('button', 'sm' + (a.mutating ? ' danger' : ''), a.label);
      btn.onclick = () => runCommand(a.command, c.id);
      acts.appendChild(btn);
    }
    card.appendChild(acts);

    if (c.runes && c.runes.length) {
      const rr = el('div', 'card-runes');
      const icons = {
        watch: '👁', guard: '🛡', link: '🔗', echo: '📜',
        alert: '🔔', freeze: '❄️', snap: '📸', redact: '✂️',
        ghost: '👻', heal: '🔁', pulse: '⚡', fix: '🧠',
      };
      for (const r of c.runes) {
        const label = r === 'freeze' && c.frozen_pid > 0 ? `FREEZE PID ${c.frozen_pid}` : r.toUpperCase();
        const badge = el('span', 'rune-badge ' + r, `${icons[r] || '◆'} ${label}`);
        const x = el('button', '', '×');
        x.title = `Remove ${r} rune`;
        x.onclick = () => removeRune(c.id, r);
        badge.appendChild(x);
        rr.appendChild(badge);
      }
      card.appendChild(rr);
    }

    const cardChains = currentChains.filter(ch => ch.source_id === c.id);
    for (const ch of cardChains) {
      const cond = ch.trigger === 'on_error' ? 'on error' : `> ${ch.threshold_ms} ms`;
      card.appendChild(el('div', 'chain-note', `🔗 LINK (${cond}) → ${ch.target_command}`));
    }
    if (c.heal_command) {
      card.appendChild(el('div', 'chain-note', `🔁 HEAL (${c.heal_count || 0}/3) → ${c.heal_command}`));
    }
    if (c.pulse_ms >= 5000 && c.pulse_command) {
      card.appendChild(el('div', 'chain-note', `⚡ PULSE (${Math.round(c.pulse_ms / 1000)}s) → ${c.pulse_command}`));
    }

    if (hasPoll) {
      const sparkWrap = el('div', 'spark-wrap');
      const last = pst.samples.length ? pst.samples[pst.samples.length - 1].toFixed(1) + ' ms' : 'waiting...';
      sparkWrap.appendChild(el('span', 'spark-meta', last));
      sparkWrap.appendChild(renderSparklineSvg(pst.samples));
      card.appendChild(sparkWrap);
    }

    card.appendChild(el('pre', 'card-out', c.live_output));
    wireDropTarget(card, () => ({ card_id: c.id }));
    cards.appendChild(card);
  }

  const logBody = document.getElementById('logBody');
  logBody.innerHTML = '';
  const acts = (data.activity || []).slice().reverse();
  document.getElementById('logCount').textContent = `${acts.length} events · click to toggle`;
  for (const a of acts) {
    const row = el('div', 'log-row ' + (a.allowed ? 'allow' : 'deny'));
    row.appendChild(el('span', '', `[e${a.epoch}]`));
    row.appendChild(el('span', '', a.allowed ? 'ALLOW' : 'BLOCK'));
    row.appendChild(el('span', '', a.summary));
    logBody.appendChild(row);
  }
}

async function refresh() {
  try {
    const data = await api('/api/sense');
    render(data);
  } catch (e) {
    showToast('Refresh error: ' + e, true);
  }
}

document.getElementById('cmdForm').onsubmit = async (ev) => {
  ev.preventDefault();
  const input = document.getElementById('cmdInput');
  const val = input.value.trim();
  if (!val) return;
  input.value = '';
  const lower = val.toLowerCase();
  if (SYNTH_PREFIXES.some(p => lower.startsWith(p))) {
    await synthesizeGoal(val);
  } else {
    await runCommand(val);
  }
};

document.getElementById('morphGoalBtn').onclick = async () => {
  const input = document.getElementById('cmdInput');
  const val = input.value.trim();
  if (!val) return;
  input.value = '';
  await synthesizeGoal(val);
};

document.getElementById('cmdInput').addEventListener('keydown', async (ev) => {
  if (ev.key === 'Enter' && (ev.ctrlKey || ev.metaKey)) {
    ev.preventDefault();
    const val = ev.target.value.trim();
    if (!val) return;
    ev.target.value = '';
    await synthesizeGoal(val);
  }
});

document.getElementById('brainPill').onclick = () => {
  document.getElementById('brainBar').classList.toggle('open');
};

document.getElementById('gluePill').onclick = async () => {
  await api('/api/glue', { enabled: !currentGlue });
  await refresh();
};

for (const fb of document.querySelectorAll('.form-btn')) {
  fb.addEventListener('click', async () => {
    await api('/api/form', { mode: fb.dataset.mode });
    await refresh();
  });
}

document.getElementById('wrapCliBtn').onclick = async () => {
  const tool = prompt('Local CLI binary to wrap (e.g., git, cargo, docker, gh):', 'git');
  if (!tool || !tool.trim()) return;
  await morphEntity('cli', tool.trim(), `CLI: ${tool.trim()}`);
};

for (const chip of document.querySelectorAll('.rune-chip')) {
  chip.addEventListener('dragstart', (ev) => {
    draggedRune = chip.dataset.rune;
    if (ev.dataTransfer) ev.dataTransfer.setData('text/plain', draggedRune);
  });
  chip.addEventListener('dragend', () => { draggedRune = null; });
}

document.getElementById('brainSaveBtn').onclick = async () => {
  const provider = document.getElementById('brainProvider').value;
  const model = document.getElementById('brainModel').value.trim();
  const endpoint = document.getElementById('brainEndpoint').value.trim();
  const api_key = document.getElementById('brainKey').value.trim();
  await api('/api/brain', { provider, model, endpoint, api_key });
  document.getElementById('brainKey').value = '';
  showToast('Brain updated to ' + provider.toUpperCase() + '.', false);
  await refresh();
};

document.getElementById('pauseBtn').onclick = async () => {
  await api('/api/spine', { paused: !currentPaused });
  await refresh();
};

document.getElementById('refreshBtn').onclick = refresh;

document.getElementById('logToggle').onclick = () => {
  document.getElementById('logBody').classList.toggle('open');
};

document.addEventListener('keydown', (ev) => {
  if (ev.key === '/' && !['INPUT', 'SELECT', 'TEXTAREA'].includes(document.activeElement.tagName)) {
    ev.preventDefault();
    document.getElementById('cmdInput').focus();
  }
});

const pulseLastRun = {};
async function tickPolls() {
  const now = Date.now();
  for (const c of currentMorphs) {
    if (c.poll_ms >= 1000 && c.poll_command) {
      const pst = pollState[c.id];
      if (pst && pst.active && (now - pst.lastRun) >= c.poll_ms) {
        pst.lastRun = now;
        runCommand(c.poll_command, c.id, true);
      }
    }
    if (!currentPaused && c.pulse_ms >= 5000 && c.pulse_command) {
      const last = pulseLastRun[c.id] || 0;
      if ((now - last) >= c.pulse_ms) {
        pulseLastRun[c.id] = now;
        runCommand(c.pulse_command, c.id, true);
      }
    }
  }
}

refresh();
setInterval(refresh, 5000);
setInterval(tickPolls, 500);
</script>
</body>
</html>
"##;

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn read_http_request(stream: &mut TcpStream) -> Option<(String, String, String)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = 0usize;

    loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_REQUEST_BYTES {
            return None;
        }
        if header_end.is_none() {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let end = pos + 4;
                header_end = Some(end);
                let headers = String::from_utf8_lossy(&buf[..pos]);
                for line in headers.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
            }
        }
        if let Some(end) = header_end {
            if buf.len() >= end + content_len {
                break;
            }
        }
    }

    let end = header_end?;
    let head = String::from_utf8_lossy(&buf[..end]);
    let mut req_line = head.lines().next()?.split_whitespace();
    let method = req_line.next()?.to_string();
    let path = req_line.next()?.split('?').next().unwrap_or("/").to_string();
    let body_end = (end + content_len).min(buf.len());
    let body = String::from_utf8_lossy(&buf[end..body_end]).to_string();
    Some((method, path, body))
}

fn write_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn write_json(stream: &mut TcpStream, status: &str, val: &JsonValue) {
    write_response(
        stream,
        status,
        "application/json; charset=utf-8",
        &val.to_json_string(),
    );
}

fn handle_client(mut stream: TcpStream, state: Arc<Mutex<HudRuntime>>) {
    let Some((method, path, body)) = read_http_request(&mut stream) else {
        write_response(&mut stream, "400 Bad Request", "text/plain", "bad request");
        return;
    };

    match (method.as_str(), path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") => {
            write_response(&mut stream, "200 OK", "text/html; charset=utf-8", HUD_HTML);
        }
        ("GET", "/api/sense") => {
            let (workspace, glue_on) = {
                let guard = state.lock().expect("hud mutex poisoned");
                (guard.workspace().to_path_buf(), guard.glue_enabled())
            };
            let snap = sense::sense_machine(&workspace);
            let clip = if glue_on {
                sense::sense_clipboard()
            } else {
                None
            };
            let mut guard = state.lock().expect("hud mutex poisoned");
            guard.sync_snapshot(&snap);
            if glue_on {
                let _ = guard.process_liquid_glue(&snap, clip.as_deref(), now_ns());
            }

            let mut out = BTreeMap::new();
            out.insert("snapshot".to_string(), snap.to_json());
            out.insert("paused".to_string(), JsonValue::Bool(guard.paused()));
            out.insert(
                "glue_enabled".to_string(),
                JsonValue::Bool(guard.glue_enabled()),
            );
            out.insert("epoch".to_string(), JsonValue::Int(guard.epoch() as i64));
            out.insert(
                "morphs".to_string(),
                JsonValue::Array(guard.morphs().iter().map(|m| m.to_json()).collect()),
            );
            out.insert(
                "chains".to_string(),
                JsonValue::Array(guard.chains().iter().map(|c| c.to_json()).collect()),
            );
            out.insert(
                "activity".to_string(),
                JsonValue::Array(guard.activity().iter().map(|a| a.to_json()).collect()),
            );
            out.insert("brain".to_string(), guard.brain_status_json());
            out.insert(
                "form_mode".to_string(),
                JsonValue::Str(guard.form_mode().to_string()),
            );
            out.insert(
                "detected_form".to_string(),
                JsonValue::Str(guard.detected_form().to_string()),
            );
            out.insert(
                "active_form".to_string(),
                JsonValue::Str(guard.active_form().to_string()),
            );
            write_json(&mut stream, "200 OK", &JsonValue::Object(out));
        }
        ("POST", "/api/form") => {
            let Ok(parsed) = json::parse(&body) else {
                write_response(&mut stream, "400 Bad Request", "text/plain", "invalid json");
                return;
            };
            let mode = parsed
                .get("mode")
                .and_then(JsonValue::as_str)
                .unwrap_or("auto");
            let mut guard = state.lock().expect("hud mutex poisoned");
            let form_mode = guard.set_form_mode(mode, now_ns());
            let mut out = BTreeMap::new();
            out.insert("form_mode".to_string(), JsonValue::Str(form_mode));
            out.insert(
                "detected_form".to_string(),
                JsonValue::Str(guard.detected_form().to_string()),
            );
            out.insert(
                "active_form".to_string(),
                JsonValue::Str(guard.active_form().to_string()),
            );
            write_json(&mut stream, "200 OK", &JsonValue::Object(out));
        }
        ("POST", "/api/rune") => {
            let Ok(parsed) = json::parse(&body) else {
                write_response(&mut stream, "400 Bad Request", "text/plain", "invalid json");
                return;
            };
            let rune = parsed
                .get("rune")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let opts = RuneOptions {
                target_command: parsed
                    .get("target_command")
                    .and_then(JsonValue::as_str)
                    .map(ToOwned::to_owned),
                threshold_ms: parsed.get("threshold_ms").and_then(JsonValue::as_u64),
                pid: parsed
                    .get("pid")
                    .and_then(JsonValue::as_u64)
                    .and_then(|v| u32::try_from(v).ok()),
                pulse_ms: parsed.get("pulse_ms").and_then(JsonValue::as_u64),
            };
            let (card_id, card_opt, workspace, brain_cfg) = {
                let mut guard = state.lock().expect("hud mutex poisoned");
                let cid = if let Some(cid) = parsed
                    .get("card_id")
                    .and_then(JsonValue::as_str)
                    .filter(|s| !s.is_empty())
                {
                    cid.to_string()
                } else {
                    let kind = parsed
                        .get("kind")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("custom");
                    let target = parsed
                        .get("target")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("");
                    let label = parsed
                        .get("label")
                        .and_then(JsonValue::as_str)
                        .filter(|s| !s.is_empty());
                    guard.create_morph(kind, target, label).id
                };
                let snapshot_card = guard.morphs().iter().find(|m| m.id == cid).cloned();
                (
                    cid,
                    snapshot_card,
                    guard.workspace().to_path_buf(),
                    guard.brain_config().clone(),
                )
            };

            let result = if rune == "fix" {
                if let Some(card_snap) = card_opt {
                    let mach = sense::sense_machine(&workspace);
                    let (diag, action) = synth::diagnose_error(&card_snap, &mach, &brain_cfg);
                    let mut guard = state.lock().expect("hud mutex poisoned");
                    guard.apply_fix_diagnosis(&card_id, diag, action, now_ns())
                } else {
                    Err(format!("unknown card '{card_id}'"))
                }
            } else {
                let mut guard = state.lock().expect("hud mutex poisoned");
                guard.apply_rune(&card_id, &rune, opts, now_ns())
            };

            let guard = state.lock().expect("hud mutex poisoned");
            match result {
                Ok(card) => {
                    let mut out = BTreeMap::new();
                    out.insert("card".to_string(), card.to_json());
                    out.insert(
                        "chains".to_string(),
                        JsonValue::Array(guard.chains().iter().map(|c| c.to_json()).collect()),
                    );
                    write_json(&mut stream, "200 OK", &JsonValue::Object(out));
                }
                Err(e) => {
                    let mut out = BTreeMap::new();
                    out.insert("error".to_string(), JsonValue::Str(e));
                    write_json(&mut stream, "400 Bad Request", &JsonValue::Object(out));
                }
            }
        }
        ("POST", "/api/rune/remove") => {
            let Ok(parsed) = json::parse(&body) else {
                write_response(&mut stream, "400 Bad Request", "text/plain", "invalid json");
                return;
            };
            let card_id = parsed.get("card_id").and_then(JsonValue::as_str).unwrap_or("");
            let rune = parsed.get("rune").and_then(JsonValue::as_str).unwrap_or("");
            let mut guard = state.lock().expect("hud mutex poisoned");
            let card_json = guard
                .remove_rune(card_id, rune, now_ns())
                .map(|c| c.to_json())
                .unwrap_or(JsonValue::Null);
            let mut out = BTreeMap::new();
            out.insert("card".to_string(), card_json);
            out.insert(
                "chains".to_string(),
                JsonValue::Array(guard.chains().iter().map(|c| c.to_json()).collect()),
            );
            write_json(&mut stream, "200 OK", &JsonValue::Object(out));
        }
        ("POST", "/api/glue") => {
            let Ok(parsed) = json::parse(&body) else {
                write_response(&mut stream, "400 Bad Request", "text/plain", "invalid json");
                return;
            };
            let enabled = parsed
                .get("enabled")
                .and_then(JsonValue::as_bool)
                .unwrap_or(true);
            let mut guard = state.lock().expect("hud mutex poisoned");
            let glue_enabled = guard.set_glue_enabled(enabled, now_ns());
            let mut out = BTreeMap::new();
            out.insert("glue_enabled".to_string(), JsonValue::Bool(glue_enabled));
            write_json(&mut stream, "200 OK", &JsonValue::Object(out));
        }
        ("POST", "/api/synthesize") => {
            let Ok(parsed) = json::parse(&body) else {
                write_response(&mut stream, "400 Bad Request", "text/plain", "invalid json");
                return;
            };
            let goal = parsed
                .get("goal")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if goal.is_empty() {
                write_response(&mut stream, "400 Bad Request", "text/plain", "empty goal");
                return;
            }
            let (workspace, brain_cfg) = {
                let guard = state.lock().expect("hud mutex poisoned");
                (
                    guard.workspace().to_path_buf(),
                    guard.brain_config().clone(),
                )
            };
            let snap = sense::sense_machine(&workspace);
            let (card, warning) = synth::synthesize_morph(&goal, &snap, &brain_cfg);
            let mut guard = state.lock().expect("hud mutex poisoned");
            guard.sync_snapshot(&snap);
            let saved = guard.add_synthesized_morph(card, now_ns());
            let mut out = BTreeMap::new();
            out.insert("card".to_string(), saved.to_json());
            out.insert(
                "warning".to_string(),
                match warning {
                    Some(w) => JsonValue::Str(w),
                    None => JsonValue::Null,
                },
            );
            out.insert("epoch".to_string(), JsonValue::Int(guard.epoch() as i64));
            write_json(&mut stream, "200 OK", &JsonValue::Object(out));
        }
        ("POST", "/api/brain") => {
            let Ok(parsed) = json::parse(&body) else {
                write_response(&mut stream, "400 Bad Request", "text/plain", "invalid json");
                return;
            };
            let provider = parsed
                .get("provider")
                .and_then(JsonValue::as_str)
                .unwrap_or("local");
            let model = parsed.get("model").and_then(JsonValue::as_str);
            let endpoint = parsed.get("endpoint").and_then(JsonValue::as_str);
            let api_key = parsed.get("api_key").and_then(JsonValue::as_str);
            let mut guard = state.lock().expect("hud mutex poisoned");
            let brain = guard.set_brain_config(provider, model, endpoint, api_key);
            let mut out = BTreeMap::new();
            out.insert("brain".to_string(), brain);
            write_json(&mut stream, "200 OK", &JsonValue::Object(out));
        }
        ("POST", "/api/morph") => {
            let Ok(parsed) = json::parse(&body) else {
                write_response(&mut stream, "400 Bad Request", "text/plain", "invalid json");
                return;
            };
            let kind = parsed
                .get("kind")
                .and_then(JsonValue::as_str)
                .unwrap_or("custom");
            let target = parsed
                .get("target")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let label = parsed
                .get("label")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty());
            let mut guard = state.lock().expect("hud mutex poisoned");
            let card = guard.create_morph(kind, target, label);
            write_json(&mut stream, "200 OK", &card.to_json());
        }
        ("POST", "/api/morph/detach") => {
            let Ok(parsed) = json::parse(&body) else {
                write_response(&mut stream, "400 Bad Request", "text/plain", "invalid json");
                return;
            };
            let id = parsed.get("id").and_then(JsonValue::as_str).unwrap_or("");
            let mut guard = state.lock().expect("hud mutex poisoned");
            let removed = guard.detach_morph(id);
            let mut out = BTreeMap::new();
            out.insert("detached".to_string(), JsonValue::Bool(removed));
            write_json(&mut stream, "200 OK", &JsonValue::Object(out));
        }
        ("POST", "/api/command") => {
            let Ok(parsed) = json::parse(&body) else {
                write_response(&mut stream, "400 Bad Request", "text/plain", "invalid json");
                return;
            };
            let command = parsed
                .get("command")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let morph_id = parsed
                .get("morph_id")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty());
            let mut guard = state.lock().expect("hud mutex poisoned");
            let result = guard.execute_command(command, morph_id, now_ns());
            write_json(&mut stream, "200 OK", &result.to_json());
        }
        ("POST", "/api/spine") => {
            let Ok(parsed) = json::parse(&body) else {
                write_response(&mut stream, "400 Bad Request", "text/plain", "invalid json");
                return;
            };
            let paused = parsed
                .get("paused")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let mut guard = state.lock().expect("hud mutex poisoned");
            let epoch = guard.set_paused(paused, now_ns());
            let mut out = BTreeMap::new();
            out.insert("paused".to_string(), JsonValue::Bool(guard.paused()));
            out.insert("epoch".to_string(), JsonValue::Int(epoch as i64));
            write_json(&mut stream, "200 OK", &JsonValue::Object(out));
        }
        _ => {
            write_response(&mut stream, "404 Not Found", "text/plain", "not found");
        }
    }
}

fn main() -> ExitCode {
    let mut port: u16 = 7777;
    let mut workspace = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" => match args.next().and_then(|v| v.parse::<u16>().ok()) {
                Some(p) => port = p,
                None => {
                    eprintln!("invalid --port value");
                    return ExitCode::FAILURE;
                }
            },
            "--workspace" => match args.next() {
                Some(p) => workspace = PathBuf::from(p),
                None => {
                    eprintln!("missing --workspace path");
                    return ExitCode::FAILURE;
                }
            },
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::FAILURE;
            }
        }
    }

    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("FAIL: could not bind 127.0.0.1:{port}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let actual_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    let url = format!("http://127.0.0.1:{actual_port}");
    println!("LISTENING={url}");
    let _ = std::io::stdout().flush();

    let state = Arc::new(Mutex::new(HudRuntime::new(workspace)));

    for stream_res in listener.incoming() {
        match stream_res {
            Ok(stream) => {
                let st = Arc::clone(&state);
                thread::spawn(move || handle_client(stream, st));
            }
            Err(_) => continue,
        }
    }

    ExitCode::SUCCESS
}
