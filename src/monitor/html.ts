export const MONITOR_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Warden - Live Agent Monitor</title>
  <style>
    :root {
      --bg: #090b10;
      --card: #0f121a;
      --card-border: #1a1e2d;
      --card-hover: #141824;
      --terminal-bg: #07080c;
      --terminal-border: #141722;
      --text: #f0f4f8;
      --text-muted: #8c96a8;
      --text-dim: #545d70;
      --accent: #38bdf8;
      --accent-subtle: rgba(56, 189, 248, 0.12);
      --green: #10b981;
      --green-subtle: rgba(16, 185, 129, 0.12);
      --amber: #f59e0b;
      --amber-subtle: rgba(245, 158, 11, 0.12);
      --crimson: #f43f5e;
      --crimson-subtle: rgba(244, 63, 94, 0.16);
      --violet: #a78bfa;
      --font-sans: "Geist", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", sans-serif;
      --font-mono: "JetBrains Mono", "Geist Mono", "SF Mono", Menlo, Consolas, monospace;
    }

    * { box-sizing: border-box; margin: 0; padding: 0; }

    body {
      background: var(--bg);
      color: var(--text);
      font-family: var(--font-sans);
      padding: 24px;
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }

    .header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 20px;
      padding-bottom: 16px;
      border-bottom: 1px solid var(--card-border);
      flex-wrap: wrap;
      gap: 16px;
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 14px;
    }

    .brand-icon {
      width: 44px;
      height: 44px;
      border-radius: 10px;
      background: linear-gradient(135deg, rgba(56, 189, 248, 0.15) 0%, rgba(16, 185, 129, 0.1) 100%);
      border: 1px solid rgba(56, 189, 248, 0.3);
      display: flex;
      align-items: center;
      justify-content: center;
      color: var(--accent);
      flex-shrink: 0;
    }

    .brand h2 {
      font-size: 19px;
      font-weight: 700;
      letter-spacing: -0.02em;
      color: var(--text);
    }

    .brand p {
      font-size: 12px;
      color: var(--text-muted);
      margin-top: 1px;
    }

    .badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 4px 12px;
      border-radius: 9999px;
      font-size: 11px;
      font-weight: 700;
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
      font-feature-settings: "tnum" 1;
      letter-spacing: 0.05em;
      text-transform: uppercase;
      transition: background-color 150ms ease-out, border-color 150ms ease-out, color 150ms ease-out;
    }

    .badge-ACTIVE {
      background: var(--green-subtle);
      color: var(--green);
      border: 1px solid rgba(16, 185, 129, 0.35);
    }

    .badge-STALE {
      background: var(--amber-subtle);
      color: var(--amber);
      border: 1px solid rgba(245, 158, 11, 0.35);
    }

    .badge-LOCKED {
      background: var(--crimson-subtle);
      color: var(--crimson);
      border: 1px solid rgba(244, 63, 94, 0.4);
    }

    .badge-KILLED {
      background: #0f0a0d;
      color: #ff4d5e;
      border: 1px solid rgba(255, 77, 94, 0.45);
      box-shadow: 0 0 12px rgba(255, 77, 94, 0.25);
    }

    .actions {
      display: flex;
      gap: 10px;
      align-items: center;
      flex-wrap: wrap;
    }

    .btn {
      border: none;
      min-height: 44px;
      padding: 0 18px;
      border-radius: 8px;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      font-family: inherit;
      text-decoration: none;
      transition: transform 120ms cubic-bezier(0.16, 1, 0.3, 1),
                  background-color 120ms ease-out,
                  border-color 120ms ease-out,
                  box-shadow 120ms ease-out;
      user-select: none;
    }

    .btn:active {
      transform: scale(0.97);
    }

    .btn:focus-visible {
      outline: 2px solid var(--accent);
      outline-offset: 2px;
    }

    .btn-export {
      background: #141724;
      color: var(--text);
      border: 1px solid var(--card-border);
    }

    .btn-export:hover {
      background: #1a1e30;
      border-color: #2b334d;
    }

    .btn-kill {
      background: #dc2626;
      color: #ffffff;
      border: 1px solid #ef4444;
      box-shadow: 0 0 16px rgba(220, 38, 38, 0.35);
    }

    .btn-kill:hover {
      background: #b91c1c;
      box-shadow: 0 0 20px rgba(220, 38, 38, 0.5);
    }

    .btn-kill:disabled {
      background: #33394a;
      border-color: #3f475c;
      color: #717d96;
      cursor: not-allowed;
      box-shadow: none;
      transform: none;
    }

    .btn-resume {
      background: #059669;
      color: #ffffff;
      display: none;
      border: 1px solid #10b981;
      box-shadow: 0 0 16px rgba(16, 185, 129, 0.35);
    }

    .btn-resume:hover {
      background: #047857;
    }

    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
      gap: 16px;
      margin-bottom: 16px;
    }

    .card {
      background: var(--card);
      border: 1px solid var(--card-border);
      border-radius: 12px;
      padding: 18px 20px;
      position: relative;
    }

    .card-title {
      font-size: 11px;
      text-transform: uppercase;
      color: var(--text-muted);
      margin-bottom: 8px;
      letter-spacing: 0.06em;
      font-weight: 600;
    }

    .card-value {
      font-size: 26px;
      font-weight: 700;
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
      font-feature-settings: "tnum" 1;
      letter-spacing: -0.02em;
    }

    .card-sub {
      font-size: 12px;
      color: var(--text-muted);
      margin-top: 6px;
    }

    .tool-badge {
      background: #141724;
      border: 1px solid #232a3d;
      color: #38bdf8;
      font-family: var(--font-mono);
      font-size: 11px;
      font-weight: 600;
      padding: 4px 10px;
      border-radius: 6px;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      box-shadow: 0 1px 3px rgba(0, 0, 0, 0.3);
      transition: border-color 150ms ease-out;
    }

    .tool-badge:hover {
      border-color: rgba(56, 189, 248, 0.4);
    }

    .telemetry-panel {
      background: var(--card);
      border: 1px solid var(--card-border);
      border-radius: 12px;
      padding: 18px 20px;
    }

    .panel-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 14px;
      flex-wrap: wrap;
      gap: 12px;
    }

    .status-indicator {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      font-size: 12px;
      color: var(--text-muted);
    }

    .pulse-dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--green);
      position: relative;
    }

    .pulse-dot::after {
      content: '';
      position: absolute;
      top: -2px;
      left: -2px;
      width: 12px;
      height: 12px;
      border-radius: 50%;
      border: 1px solid var(--green);
      animation: pulseRadar 2s infinite ease-out;
    }

    @keyframes pulseRadar {
      0% { transform: scale(0.8); opacity: 0.8; }
      100% { transform: scale(2.4); opacity: 0; }
    }

    .controls {
      display: flex;
      gap: 8px;
      align-items: center;
    }

    .search-wrap {
      position: relative;
      display: flex;
      align-items: center;
    }

    .search-icon {
      position: absolute;
      left: 10px;
      color: var(--text-dim);
      pointer-events: none;
    }

    .search-input {
      background: var(--terminal-bg);
      border: 1px solid var(--card-border);
      color: var(--text);
      padding: 7px 12px 7px 30px;
      border-radius: 6px;
      font-size: 12px;
      outline: none;
      width: 180px;
      font-family: inherit;
      transition: border-color 150ms ease-out, width 150ms ease-out;
    }

    .search-input:focus {
      border-color: var(--accent);
      width: 220px;
    }

    .filter-btn {
      background: #141724;
      border: 1px solid var(--card-border);
      color: var(--text-muted);
      padding: 6px 12px;
      border-radius: 6px;
      font-size: 11px;
      font-weight: 600;
      cursor: pointer;
      transition: background-color 120ms ease-out, border-color 120ms ease-out, color 120ms ease-out;
    }

    .filter-btn:hover {
      color: var(--text);
      border-color: #2b334d;
    }

    .filter-btn.active {
      background: var(--accent);
      color: #090b10;
      border-color: var(--accent);
      font-weight: 700;
    }

    .terminal {
      background: var(--terminal-bg);
      border: 1px solid var(--terminal-border);
      border-radius: 8px;
      padding: 14px;
      font-family: var(--font-mono);
      font-size: 12px;
      height: 340px;
      overflow-y: auto;
      font-variant-numeric: tabular-nums;
      font-feature-settings: "tnum" 1;
    }

    .log-row {
      margin-bottom: 4px;
      padding: 6px 10px;
      border-radius: 6px;
      border-bottom: 1px solid #10131d;
      display: flex;
      gap: 12px;
      align-items: flex-start;
      line-height: 1.4;
      cursor: pointer;
      user-select: none;
      transition: background-color 100ms ease, border-color 100ms ease;
    }

    .log-row:hover {
      background-color: #121624;
      border-bottom-color: #1b2133;
    }

    .log-row:active {
      background-color: #171c2e;
    }

    .log-row:focus-visible {
      outline: 2px solid var(--accent);
      outline-offset: -1px;
    }

    .log-time { color: var(--text-dim); min-width: 80px; }
    .log-tool { color: var(--accent); font-weight: 600; min-width: 130px; }
    .log-decision-ALLOWED { color: var(--green); font-weight: 600; min-width: 70px; }
    .log-decision-BLOCKED { color: var(--crimson); font-weight: 700; min-width: 70px; }
    .log-decision-HALTED { color: #ff4d5e; font-weight: 700; min-width: 70px; }
    .log-decision-INFO { color: #38bdf8; font-weight: 600; min-width: 70px; }
    .log-meta { color: #94a3b8; flex: 1; word-break: break-all; }

    /* Modal styling with Emil Kowalski animations */
    .modal-backdrop {
      position: fixed;
      top: 0; left: 0; right: 0; bottom: 0;
      background: rgba(4, 6, 10, 0.82);
      backdrop-filter: blur(6px);
      display: none;
      align-items: center;
      justify-content: center;
      z-index: 1000;
    }

    .modal-box {
      background: #111420;
      border: 1px solid rgba(244, 63, 94, 0.45);
      border-radius: 12px;
      padding: 24px;
      max-width: 440px;
      width: 90%;
      box-shadow: 0 0 32px rgba(244, 63, 94, 0.25);
      animation: modalEnter 180ms cubic-bezier(0.16, 1, 0.3, 1) forwards;
    }

    @keyframes modalEnter {
      from {
        opacity: 0;
        transform: scale(0.96);
      }
      to {
        opacity: 1;
        transform: scale(1);
      }
    }

    .modal-header {
      display: flex;
      align-items: center;
      gap: 12px;
      margin-bottom: 12px;
    }

    .modal-header h3 {
      color: var(--crimson);
      font-size: 16px;
      font-weight: 700;
    }

    /* Slide-over Inspector Drawer */
    .inspector-backdrop {
      position: fixed;
      top: 0; left: 0; right: 0; bottom: 0;
      background: rgba(4, 6, 10, 0.72);
      backdrop-filter: blur(4px);
      opacity: 0;
      pointer-events: none;
      transition: opacity 180ms cubic-bezier(0.16, 1, 0.3, 1);
      z-index: 998;
    }

    .inspector-backdrop.open {
      opacity: 1;
      pointer-events: auto;
    }

    .inspector-drawer {
      position: fixed;
      top: 0; right: 0; bottom: 0;
      width: 480px;
      max-width: 90vw;
      background: #0d1019;
      border-left: 1px solid var(--card-border);
      box-shadow: -12px 0 36px rgba(0, 0, 0, 0.65);
      transform: translateX(100%);
      transition: transform 220ms cubic-bezier(0.16, 1, 0.3, 1);
      z-index: 999;
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }

    .inspector-drawer.open {
      transform: translateX(0);
    }

    .inspector-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 16px 20px;
      border-bottom: 1px solid var(--card-border);
      background: #111422;
    }

    .inspector-title-group {
      display: flex;
      align-items: center;
      gap: 10px;
      min-width: 0;
    }

    .inspector-tool-name {
      font-size: 15px;
      font-weight: 700;
      color: var(--text);
      font-family: var(--font-mono);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .inspector-close-btn {
      background: transparent;
      border: none;
      color: var(--text-muted);
      cursor: pointer;
      padding: 6px;
      border-radius: 6px;
      display: flex;
      align-items: center;
      justify-content: center;
      transition: color 120ms ease, background-color 120ms ease;
    }

    .inspector-close-btn:hover {
      color: var(--text);
      background: rgba(255, 255, 255, 0.08);
    }

    .inspector-body {
      padding: 20px;
      overflow-y: auto;
      flex: 1;
    }

    .inspector-meta-grid {
      display: grid;
      grid-template-columns: repeat(2, 1fr);
      gap: 10px;
      margin-bottom: 18px;
    }

    .inspector-meta-item {
      background: var(--card);
      border: 1px solid var(--card-border);
      border-radius: 8px;
      padding: 10px 12px;
    }

    .inspector-meta-label {
      display: block;
      font-size: 10px;
      font-weight: 700;
      color: var(--text-dim);
      letter-spacing: 0.06em;
      margin-bottom: 4px;
    }

    .inspector-meta-val {
      font-size: 12px;
      font-weight: 600;
      font-family: var(--font-mono);
      color: var(--text);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .inspector-section-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.06em;
      color: var(--text-muted);
      margin-bottom: 8px;
    }

    .btn-copy-json {
      background: #141826;
      border: 1px solid var(--card-border);
      color: var(--text-muted);
      padding: 4px 10px;
      border-radius: 6px;
      font-size: 11px;
      font-weight: 600;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      transition: color 120ms ease, border-color 120ms ease, background-color 120ms ease;
    }

    .btn-copy-json:hover {
      color: var(--text);
      border-color: var(--accent);
      background: #182033;
    }

    .inspector-code-wrap {
      background: var(--terminal-bg);
      border: 1px solid var(--terminal-border);
      border-radius: 8px;
      padding: 14px;
      max-height: 380px;
      overflow-y: auto;
    }

    .inspector-code-wrap pre {
      margin: 0;
      font-family: var(--font-mono);
      font-size: 12px;
      line-height: 1.5;
      color: #94a3b8;
      white-space: pre-wrap;
      word-break: break-all;
    }

    .inspector-rationale-box {
      background: var(--card);
      border: 1px solid var(--card-border);
      border-radius: 8px;
      padding: 12px;
      font-size: 12px;
      color: var(--text-muted);
      line-height: 1.5;
    }

    @media (max-width: 640px) {
      body {
        padding: 12px;
      }
      .header {
        flex-direction: column;
        align-items: stretch;
      }
      .actions {
        width: 100%;
      }
      .actions .btn {
        flex: 1;
      }
      .controls {
        flex-wrap: wrap;
        width: 100%;
      }
      .search-wrap {
        width: 100%;
      }
      .search-input {
        width: 100% !important;
      }
      .log-row {
        flex-direction: column;
        gap: 4px;
      }
      .log-row > span {
        min-width: unset;
      }
      .inspector-drawer {
        width: 100vw !important;
        max-width: 100vw !important;
      }
    }

    @media (prefers-reduced-motion: reduce) {
      *, *::before, *::after {
        animation-duration: 0.01ms !important;
        animation-iteration-count: 1 !important;
        transition-duration: 0.01ms !important;
      }
    }
  </style>
</head>
<body>
  <div class="header">
    <div class="brand">
      <div class="brand-icon">
        <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
        </svg>
      </div>
      <div>
        <h2>Warden Monitor</h2>
        <p>Fail-Closed Security Harness for Autonomous AI Agents</p>
      </div>
      <span id="state-badge" class="badge badge-ACTIVE" role="status" aria-live="polite">ACTIVE</span>
    </div>

    <div class="actions">
      <a id="btn-export" href="/api/audit/export" download="warden_audit_export.jsonl" class="btn btn-export" title="Export tamper-evident audit trail as JSONL">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/>
          <polyline points="7 10 12 15 17 10"/>
          <line x1="12" y1="15" x2="12" y2="3"/>
        </svg>
        <span>Export Audit Log</span>
      </a>
      <button id="btn-resume" class="btn btn-resume" onclick="resumeSession()">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <rect x="3" y="11" width="18" height="11" rx="2" ry="2"/>
          <path d="M7 11V7a5 5 0 0 1 9.9-1"/>
        </svg>
        <span>RESUME SESSION</span>
      </button>
      <button id="btn-kill" class="btn btn-kill" onclick="openKillModal()" title="Emergency process-tree termination (Ctrl+Shift+K)">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <polygon points="7.86 2 16.14 2 22 7.86 22 16.14 16.14 22 7.86 22 2 16.14 2 7.86 7.86 2"/>
          <line x1="12" y1="8" x2="12" y2="12"/>
          <line x1="12" y1="16" x2="12.01" y2="16"/>
        </svg>
        <span>EMERGENCY STOP</span>
      </button>
    </div>
  </div>

  <div class="grid">
    <div class="card">
      <div class="card-title">Authority State</div>
      <div id="state-val" class="card-value" style="color: var(--green);">ACTIVE</div>
      <div id="state-reason" class="card-sub">All policy checks normal</div>
    </div>
    <div class="card">
      <div class="card-title">Budget Remaining</div>
      <div id="budget-val" class="card-value" style="color: var(--accent);">$10.00</div>
      <div id="budget-sub" class="card-sub">Spent: $0.00 / Limit: $10.00</div>
      <div id="budget-velocity" class="card-sub" style="color: var(--accent); font-weight: 600; margin-top: 2px;">Velocity: $0.00/min</div>
      <div style="margin-top: 8px; height: 20px; width: 100%;">
        <svg id="spend-sparkline" width="100%" height="20" style="overflow: visible; display: block;"></svg>
      </div>
    </div>
    <div class="card">
      <div class="card-title">Blast Radius (Rule of Two)</div>
      <div id="blast-val" class="card-value">30 / 100</div>
      <div id="blast-sub" class="card-sub" style="color: var(--green);">Safe: No toxic combination</div>
    </div>
    <div class="card">
      <div class="card-title">Kill Switch Latency</div>
      <div id="latency-val" class="card-value" style="color: var(--violet);">&lt;0.1 ms</div>
      <div class="card-sub">Kernel Job Object Standby</div>
    </div>
  </div>

  <div class="card" style="margin-bottom: 16px; padding: 14px 20px;">
    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
      <div class="card-title" style="margin-bottom: 0;">Active Capability Leases (Least-Privilege Allowlist)</div>
      <span id="tool-count" class="badge" style="background: var(--accent-subtle); color: var(--accent); border: 1px solid rgba(56, 189, 248, 0.35);">0 Tools Granted</span>
    </div>
    <div id="active-tools-tray" style="display: flex; flex-wrap: wrap; gap: 8px; align-items: center;">
      <span style="font-size: 12px; color: var(--text-muted); font-style: italic;">No tools granted in active lease</span>
    </div>
  </div>

  <div class="telemetry-panel">
    <div class="panel-header">
      <div style="display: flex; align-items: center; gap: 12px;">
        <span style="font-weight: 600; font-size: 14px;">Live Gatekeeper Telemetry</span>
        <div class="status-indicator">
          <div id="pulse-dot" class="pulse-dot"></div>
          <span id="conn-status" style="font-weight: 500;">Connected</span>
        </div>
      </div>
      <div class="controls">
        <div class="search-wrap">
          <svg class="search-icon" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>
          </svg>
          <input type="text" id="search-box" class="search-input" placeholder="Search [/]..." oninput="filterLogs()" aria-label="Search telemetry log">
        </div>
        <button class="filter-btn active" data-filter="ALL" onclick="setFilter('ALL', this)" title="Show all events (Key: 1)">All</button>
        <button class="filter-btn" data-filter="ALLOWED" onclick="setFilter('ALLOWED', this)" title="Show allowed calls (Key: 2)">Allowed</button>
        <button class="filter-btn" data-filter="BLOCKED" onclick="setFilter('BLOCKED', this)" title="Show blocked calls (Key: 3)">Blocked</button>
        <button class="filter-btn" data-filter="HALTED" onclick="setFilter('HALTED', this)" title="Show halted/quarantined calls (Key: 4)">Halted</button>
        <button id="btn-pause" class="filter-btn" onclick="togglePause()" title="Pause live terminal feed (Key: Space or P)">Pause</button>
        <button id="btn-clear" class="filter-btn" onclick="clearTerminal()" title="Clear terminal view">Clear</button>
      </div>
    </div>
    <div id="terminal" class="terminal" role="log" aria-live="polite">
      <div class="log-row">
        <span class="log-time">00:00:00</span>
        <span class="log-tool">SYSTEM</span>
        <span class="log-decision-ALLOWED">INFO</span>
        <span class="log-meta">Warden Gatekeeper initialized. Tamper-evident audit trail running.</span>
      </div>
    </div>
  </div>

  <!-- Inspector Backdrop & Drawer -->
  <div id="inspector-backdrop" class="inspector-backdrop" onclick="closeInspector()"></div>
  <aside id="inspector-drawer" class="inspector-drawer" role="dialog" aria-modal="true" aria-label="Tool Call Inspector">
    <div class="inspector-header">
      <div class="inspector-title-group">
        <span id="inspector-badge" class="badge badge-ACTIVE">ALLOWED</span>
        <h3 id="inspector-tool-name" class="inspector-tool-name">tool_call</h3>
      </div>
      <button class="inspector-close-btn" onclick="closeInspector()" title="Close inspector (Esc)" aria-label="Close inspector">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <line x1="18" y1="6" x2="6" y2="18"></line>
          <line x1="6" y1="6" x2="18" y2="18"></line>
        </svg>
      </button>
    </div>
    <div class="inspector-body">
      <div class="inspector-meta-grid">
        <div class="inspector-meta-item">
          <span class="inspector-meta-label">TIMESTAMP</span>
          <span class="inspector-meta-val" id="inspector-time">--:--:--</span>
        </div>
        <div class="inspector-meta-item">
          <span class="inspector-meta-label">DECISION</span>
          <span class="inspector-meta-val" id="inspector-decision">ALLOWED</span>
        </div>
        <div class="inspector-meta-item">
          <span class="inspector-meta-label">SPEND / COST</span>
          <span class="inspector-meta-val" id="inspector-cost">--</span>
        </div>
        <div class="inspector-meta-item">
          <span class="inspector-meta-label">BLAST RADIUS</span>
          <span class="inspector-meta-val" id="inspector-blast">--</span>
        </div>
      </div>

      <div class="inspector-section-header">
        <span>PAYLOAD &amp; ARGUMENTS</span>
        <button id="btn-copy-json" class="btn-copy-json" onclick="copyInspectorJSON()">
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect>
            <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>
          </svg>
          <span id="copy-json-text">Copy JSON</span>
        </button>
      </div>

      <div class="inspector-code-wrap">
        <pre><code id="inspector-json">{}</code></pre>
      </div>

      <div id="inspector-rationale-section" style="margin-top: 16px; display: none;">
        <div class="inspector-section-header">
          <span>RATIONALE / REASON</span>
        </div>
        <div id="inspector-rationale" class="inspector-rationale-box"></div>
      </div>
    </div>
  </aside>

  <!-- Kill Modal -->
  <div id="kill-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="kill-title" aria-describedby="kill-desc">
    <div class="modal-box">
      <div class="modal-header">
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#f43f5e" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/>
          <line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>
        </svg>
        <h3 id="kill-title">Trigger Emergency Kill Switch?</h3>
      </div>
      <p id="kill-desc" style="font-size: 13px; color: var(--text-muted); margin-bottom: 20px; line-height: 1.5;">
        This will immediately terminate the agent process tree, abort in-flight network requests, and permanently lock the session. This cannot be undone.
      </p>
      <div style="display: flex; justify-content: flex-end; gap: 12px;">
        <button id="modal-cancel-btn" class="btn btn-export" onclick="closeKillModal()">Cancel</button>
        <button id="modal-confirm-btn" class="btn btn-kill" onclick="confirmKill()">Confirm Immediate Kill</button>
      </div>
    </div>
  </div>

  <script>
    const evtSource = new EventSource('/api/stream');
    const terminal = document.getElementById('terminal');
    const connStatus = document.getElementById('conn-status');
    const pulseDot = document.getElementById('pulse-dot');
    const btnResume = document.getElementById('btn-resume');
    const btnKill = document.getElementById('btn-kill');

    let currentFilter = 'ALL';
    let searchQuery = '';
    let spendHistory = [];
    let lastFocusedElement = null;
    let isFeedPaused = false;
    let pausedBuffer = [];
    let activeInspectorData = null;

    function getAuthHeaders() {
      const h = { 'Content-Type': 'application/json' };
      const token = window.__WARDEN_OPERATOR_TOKEN || window.__WARDEN_SECRET;
      if (token) {
        h['Authorization'] = 'Bearer ' + token;
      }
      return h;
    }

    evtSource.onopen = () => {
      connStatus.textContent = 'Live Connected';
      connStatus.style.color = 'var(--green)';
      pulseDot.style.backgroundColor = 'var(--green)';
    };

    evtSource.onerror = () => {
      connStatus.textContent = 'Reconnecting...';
      connStatus.style.color = 'var(--crimson)';
      pulseDot.style.backgroundColor = 'var(--crimson)';
    };

    function appendLog(time, tool, decision, meta, rawData) {
      if (isFeedPaused) {
        pausedBuffer.push({ time, tool, decision, meta, rawData });
        if (pausedBuffer.length > 500) pausedBuffer.shift();
        return;
      }

      const row = document.createElement('div');
      row.className = 'log-row';
      row.tabIndex = 0;
      row.setAttribute('role', 'button');
      row.setAttribute('aria-label', 'Inspect ' + tool + ' (' + decision + ')');
      row.dataset.decision = decision;
      row.dataset.text = (tool + ' ' + decision + ' ' + meta).toLowerCase();

      const rowData = rawData || { time, tool_name: tool, decision, meta, arguments: {} };
      row.onclick = () => openInspector(rowData);
      row.onkeydown = (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          openInspector(rowData);
        }
      };

      const timeSpan = document.createElement('span');
      timeSpan.className = 'log-time';
      timeSpan.textContent = time;

      const toolSpan = document.createElement('span');
      toolSpan.className = 'log-tool';
      toolSpan.textContent = tool;

      const decisionSpan = document.createElement('span');
      decisionSpan.className = 'log-decision-' + decision;
      decisionSpan.textContent = decision;

      const metaSpan = document.createElement('span');
      metaSpan.className = 'log-meta';
      metaSpan.textContent = meta;

      row.appendChild(timeSpan);
      row.appendChild(toolSpan);
      row.appendChild(decisionSpan);
      row.appendChild(metaSpan);

      applyFilterToRow(row);
      terminal.prepend(row);

      if (terminal.children.length > 250) {
        terminal.removeChild(terminal.lastChild);
      }
    }

    function updateToolsTray(tools) {
      const tray = document.getElementById('active-tools-tray');
      const countBadge = document.getElementById('tool-count');
      if (!tray) return;
      tray.innerHTML = '';
      if (!tools || tools.length === 0) {
        tray.innerHTML = '<span style="font-size: 12px; color: var(--text-muted); font-style: italic;">No tools granted in active lease</span>';
        if (countBadge) countBadge.textContent = '0 Tools Granted';
        return;
      }
      if (countBadge) countBadge.textContent = tools.length + (tools.length === 1 ? ' Tool Granted' : ' Tools Granted');
      tools.forEach(tool => {
        const badge = document.createElement('span');
        badge.className = 'tool-badge';
        badge.innerHTML = '<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg> ' + tool;
        tray.appendChild(badge);
      });
    }

    function updateBlastRadius(score, toxic) {
      const blastVal = document.getElementById('blast-val');
      const blastSub = document.getElementById('blast-sub');
      if (!blastVal) return;
      blastVal.textContent = (score !== undefined ? score : '--') + ' / 100';
      if (toxic) {
        blastVal.style.color = 'var(--crimson)';
        blastSub.textContent = 'Rule-of-Two Blast Radius Violation!';
        blastSub.style.color = 'var(--crimson)';
      } else if (score > 60) {
        blastVal.style.color = 'var(--amber)';
        blastSub.textContent = 'Elevated: High-impact actions permitted';
        blastSub.style.color = 'var(--amber)';
      } else {
        blastVal.style.color = 'var(--green)';
        blastSub.textContent = 'Safe: Within blast radius boundaries';
        blastSub.style.color = 'var(--green)';
      }
    }

    evtSource.addEventListener('snapshot', (e) => {
      const d = JSON.parse(e.data);
      updateState(d.state);
      if (spendHistory.length === 0) {
        const now = Date.now();
        const curSpend = d.current_spend || 0;
        if (curSpend > 0) {
          spendHistory.push({ time: now - 30000, spent: 0 });
        }
        spendHistory.push({ time: now, spent: curSpend });
        renderSparkline();
      }
      updateBudget(d.current_spend, d.remaining_budget);
      updateBlastRadius(d.capability_score, d.violates_rule_of_two);
      updateToolsTray(d.tools);
    });

    evtSource.addEventListener('state_change', (e) => {
      const d = JSON.parse(e.data);
      updateState(d.to, d.reason);
      appendLog(new Date().toLocaleTimeString(), 'STATE', d.to === 'LOCKED' ? 'BLOCKED' : 'ALLOWED', 'Transition: ' + d.from + ' -> ' + d.to + ' (' + d.reason + ')', d);
    });

    evtSource.addEventListener('tool_call', (e) => {
      const d = JSON.parse(e.data);
      updateBudget(d.current_spend, d.remaining_budget);
      if (d.capability_score !== undefined) {
        updateBlastRadius(d.capability_score, d.violates_rule_of_two);
      }
      appendLog(new Date().toLocaleTimeString(), d.tool_name, d.decision, JSON.stringify(d.arguments || {}) + (d.cost_cents ? ' [' + d.cost_cents + 'c]' : ''), d);
    });

    evtSource.addEventListener('kill_executed', (e) => {
      const d = JSON.parse(e.data);
      updateState('KILLED', 'Out-of-process kill switch triggered');
      document.getElementById('latency-val').textContent = d.latency_ms + ' ms';
      appendLog(new Date().toLocaleTimeString(), 'KILL_SWITCH', 'HALTED', 'Process tree terminated in ' + d.latency_ms + 'ms', d);
    });

    function updateState(state, reason = '') {
      const badge = document.getElementById('state-badge');
      const val = document.getElementById('state-val');
      const reasonEl = document.getElementById('state-reason');

      badge.className = 'badge badge-' + state;
      badge.textContent = state;
      val.textContent = state;
      if (state === 'ACTIVE') val.style.color = 'var(--green)';
      else if (state === 'STALE') val.style.color = 'var(--amber)';
      else if (state === 'LOCKED') val.style.color = 'var(--crimson)';
      else if (state === 'KILLED') { val.style.color = '#ff3344'; btnKill.disabled = true; }

      if (reason && reasonEl) reasonEl.textContent = reason;

      if (state === 'LOCKED') {
        btnResume.style.display = 'inline-flex';
      } else {
        btnResume.style.display = 'none';
      }
    }

    function renderSparkline() {
      const svg = document.getElementById('spend-sparkline');
      if (!svg || spendHistory.length < 2) return;
      const rect = svg.getBoundingClientRect();
      const width = rect.width || 200;
      const height = rect.height || 20;

      const minTime = spendHistory[0].time;
      const maxTime = Math.max(spendHistory[spendHistory.length - 1].time, minTime + 1000);
      const minSpent = spendHistory[0].spent;
      const maxSpent = Math.max(...spendHistory.map(p => p.spent), minSpent + 1);

      const points = spendHistory.map(p => {
        const x = ((p.time - minTime) / (maxTime - minTime)) * width;
        const y = height - (((p.spent - minSpent) / (maxSpent - minSpent)) * (height - 4) + 2);
        return x.toFixed(1) + ',' + y.toFixed(1);
      }).join(' ');

      svg.innerHTML = '<polyline fill="none" stroke="#38bdf8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" points="' + points + '" />';
    }

    function updateBudget(spent, remaining) {
      const now = Date.now();
      if (remaining !== undefined) document.getElementById('budget-val').textContent = '$' + (remaining / 100).toFixed(2);
      if (spent !== undefined) {
        document.getElementById('budget-sub').textContent = 'Spent: $' + (spent / 100).toFixed(2);
        spendHistory.push({ time: now, spent });
        spendHistory = spendHistory.filter(pt => now - pt.time <= 60000);
        if (spendHistory.length > 1) {
          const deltaSpent = (spendHistory[spendHistory.length - 1].spent - spendHistory[0].spent) / 100;
          const deltaMin = Math.max((spendHistory[spendHistory.length - 1].time - spendHistory[0].time) / 60000, 0.05);
          const vel = Math.max(0, deltaSpent / deltaMin);
          document.getElementById('budget-velocity').textContent = 'Velocity: $' + vel.toFixed(2) + '/min';
        } else {
          document.getElementById('budget-velocity').textContent = 'Velocity: $0.00/min';
        }
        renderSparkline();
      }
    }

    function openKillModal() {
      lastFocusedElement = document.activeElement;
      const modal = document.getElementById('kill-modal');
      modal.style.display = 'flex';
      document.querySelectorAll('.header, .grid, .telemetry-panel').forEach(el => el.setAttribute('aria-hidden', 'true'));
      const cancelBtn = document.getElementById('modal-cancel-btn');
      if (cancelBtn) cancelBtn.focus();
    }

    function closeKillModal() {
      document.getElementById('kill-modal').style.display = 'none';
      document.querySelectorAll('.header, .grid, .telemetry-panel').forEach(el => el.removeAttribute('aria-hidden'));
      if (lastFocusedElement && typeof lastFocusedElement.focus === 'function') {
        lastFocusedElement.focus();
      }
    }

    function togglePause() {
      isFeedPaused = !isFeedPaused;
      const btn = document.getElementById('btn-pause');
      if (btn) {
        if (isFeedPaused) {
          btn.textContent = 'Resume Feed';
          btn.classList.add('active');
        } else {
          btn.textContent = 'Pause';
          btn.classList.remove('active');
          while (pausedBuffer.length > 0) {
            const item = pausedBuffer.shift();
            appendLog(item.time, item.tool, item.decision, item.meta, item.rawData);
          }
        }
      }
    }

    function openInspector(data) {
      if (!data) return;
      activeInspectorData = data;
      const drawer = document.getElementById('inspector-drawer');
      const backdrop = document.getElementById('inspector-backdrop');
      const toolName = data.tool_name || data.tool || 'EVENT';
      const decision = data.decision || (data.to === 'LOCKED' ? 'BLOCKED' : (data.to === 'KILLED' ? 'HALTED' : 'ALLOWED'));
      const time = data.time || new Date().toLocaleTimeString();

      document.getElementById('inspector-tool-name').textContent = toolName;
      const badge = document.getElementById('inspector-badge');
      badge.className = 'badge badge-' + (decision === 'ALLOWED' ? 'ACTIVE' : (decision === 'HALTED' ? 'KILLED' : 'LOCKED'));
      badge.textContent = decision;

      document.getElementById('inspector-time').textContent = time;
      document.getElementById('inspector-decision').textContent = decision;

      const costEl = document.getElementById('inspector-cost');
      if (data.cost_cents !== undefined) {
        costEl.textContent = '$' + (data.cost_cents / 100).toFixed(2) + ' (' + data.cost_cents + '¢)';
      } else if (data.current_spend !== undefined) {
        costEl.textContent = '$' + (data.current_spend / 100).toFixed(2);
      } else {
        costEl.textContent = '--';
      }

      const blastEl = document.getElementById('inspector-blast');
      if (data.capability_score !== undefined) {
        blastEl.textContent = data.capability_score + ' / 100' + (data.violates_rule_of_two ? ' (VIOLATION)' : '');
        blastEl.style.color = data.violates_rule_of_two ? 'var(--crimson)' : 'var(--text)';
      } else {
        blastEl.textContent = '--';
        blastEl.style.color = 'var(--text)';
      }

      const jsonPayload = data.arguments ? data.arguments : (data.rawJson || data);
      document.getElementById('inspector-json').textContent = JSON.stringify(jsonPayload, null, 2);

      const ratSection = document.getElementById('inspector-rationale-section');
      const ratEl = document.getElementById('inspector-rationale');
      if (data.reason || data.rationale) {
        ratEl.textContent = data.reason || data.rationale;
        ratSection.style.display = 'block';
      } else {
        ratSection.style.display = 'none';
      }

      drawer.classList.add('open');
      backdrop.classList.add('open');
    }

    function closeInspector() {
      const drawer = document.getElementById('inspector-drawer');
      const backdrop = document.getElementById('inspector-backdrop');
      if (drawer) drawer.classList.remove('open');
      if (backdrop) backdrop.classList.remove('open');
    }

    async function copyInspectorJSON() {
      if (!activeInspectorData) return;
      const text = JSON.stringify(activeInspectorData.arguments || activeInspectorData, null, 2);
      try {
        await navigator.clipboard.writeText(text);
        const label = document.getElementById('copy-json-text');
        const prev = label.textContent;
        label.textContent = 'Copied!';
        setTimeout(() => { label.textContent = prev; }, 1500);
      } catch (err) {
        console.error('Clipboard copy failed:', err);
      }
    }

    function clearTerminal() {
      terminal.innerHTML = '';
      pausedBuffer = [];
    }

    window.addEventListener('keydown', (e) => {
      const drawer = document.getElementById('inspector-drawer');
      if (drawer && drawer.classList.contains('open')) {
        if (e.key === 'Escape') {
          closeInspector();
          return;
        }
      }

      const modal = document.getElementById('kill-modal');
      const isModalOpen = modal && modal.style.display === 'flex';

      if (isModalOpen) {
        if (e.key === 'Escape') {
          closeKillModal();
          return;
        }
        if (e.key === 'Tab') {
          const cancelBtn = document.getElementById('modal-cancel-btn');
          const confirmBtn = document.getElementById('modal-confirm-btn');
          if (e.shiftKey) {
            if (document.activeElement === cancelBtn) {
              e.preventDefault();
              confirmBtn.focus();
            }
          } else {
            if (document.activeElement === confirmBtn) {
              e.preventDefault();
              cancelBtn.focus();
            }
          }
        }
        return;
      }

      if ((e.ctrlKey || e.metaKey) && e.shiftKey && (e.key === 'K' || e.key === 'k')) {
        e.preventDefault();
        openKillModal();
        return;
      }

      const activeTag = document.activeElement ? document.activeElement.tagName.toLowerCase() : '';
      const isInputFocused = activeTag === 'input' || activeTag === 'textarea';
      if (isInputFocused) return;

      if (e.key === 'p' || e.key === 'P') {
        e.preventDefault();
        togglePause();
      } else if (e.key === '/') {
        e.preventDefault();
        const searchBox = document.getElementById('search-box');
        if (searchBox) { searchBox.focus(); searchBox.select(); }
      } else if (e.key === '1') {
        const btn = document.querySelector('.filter-btn[data-filter="ALL"]');
        if (btn) setFilter('ALL', btn);
      } else if (e.key === '2') {
        const btn = document.querySelector('.filter-btn[data-filter="ALLOWED"]');
        if (btn) setFilter('ALLOWED', btn);
      } else if (e.key === '3') {
        const btn = document.querySelector('.filter-btn[data-filter="BLOCKED"]');
        if (btn) setFilter('BLOCKED', btn);
      } else if (e.key === '4') {
        const btn = document.querySelector('.filter-btn[data-filter="HALTED"]');
        if (btn) setFilter('HALTED', btn);
      }
    });

    document.getElementById('kill-modal').addEventListener('click', (e) => {
      if (e.target === e.currentTarget) closeKillModal();
    });

    async function confirmKill() {
      closeKillModal();
      btnKill.disabled = true;
      const prevHtml = btnKill.innerHTML;
      btnKill.innerHTML = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/></svg> <span>TERMINATING...</span>';
      try {
        const res = await fetch('/api/kill', {
          method: 'POST',
          headers: getAuthHeaders()
        });
        if (!res.ok) throw new Error('HTTP ' + res.status);
      } catch (err) {
        btnKill.disabled = false;
        btnKill.innerHTML = prevHtml;
        alert('Failed to trigger kill switch: ' + (err instanceof Error ? err.message : String(err)));
      }
    }

    async function resumeSession() {
      btnResume.disabled = true;
      const prevHtml = btnResume.innerHTML;
      btnResume.innerHTML = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/></svg> <span>RESUMING...</span>';
      try {
        const res = await fetch('/api/resume', {
          method: 'POST',
          headers: getAuthHeaders()
        });
        if (res.ok) {
          updateState('ACTIVE', 'Session resumed by operator');
        } else {
          alert('Failed to resume session: HTTP ' + res.status);
        }
      } catch (err) {
        alert('Failed to resume session: ' + (err instanceof Error ? err.message : String(err)));
      } finally {
        btnResume.disabled = false;
        btnResume.innerHTML = prevHtml;
      }
    }

    function setFilter(filter, btn) {
      currentFilter = filter;
      document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      filterLogs();
    }

    function filterLogs() {
      searchQuery = document.getElementById('search-box').value.toLowerCase();
      Array.from(terminal.children).forEach(applyFilterToRow);
    }

    function applyFilterToRow(row) {
      const matchFilter = currentFilter === 'ALL' || row.dataset.decision === currentFilter;
      const matchSearch = !searchQuery || (row.dataset.text && row.dataset.text.includes(searchQuery));
      row.style.display = (matchFilter && matchSearch) ? 'flex' : 'none';
    }
  </script>
</body>
</html>`;
