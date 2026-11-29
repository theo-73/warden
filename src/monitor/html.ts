export const MONITOR_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Warden v2 - Live Agent Monitor</title>
  <style>
    :root {
      --bg: #090a0f;
      --card: #12141c;
      --card-border: #1e2230;
      --card-hover: #181b26;
      --text: #e6edf3;
      --text-muted: #8b949e;
      --accent: #38bdf8;
      --green: #22c55e;
      --amber: #f59e0b;
      --crimson: #ef4444;
      --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      padding: 24px;
      line-height: 1.5;
    }
    .header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 24px;
      padding-bottom: 16px;
      border-bottom: 1px solid var(--card-border);
      flex-wrap: wrap;
      gap: 16px;
    }
    .brand { display: flex; align-items: center; gap: 12px; }
    .badge {
      display: inline-block;
      padding: 4px 10px;
      border-radius: 9999px;
      font-size: 12px;
      font-weight: 700;
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
      transition: all 0.2s ease;
    }
    .badge-ACTIVE { background: rgba(34, 197, 94, 0.15); color: var(--green); border: 1px solid var(--green); }
    .badge-STALE { background: rgba(245, 158, 11, 0.15); color: var(--amber); border: 1px solid var(--amber); }
    .badge-LOCKED { background: rgba(239, 68, 68, 0.2); color: var(--crimson); border: 1px solid var(--crimson); }
    .badge-KILLED { background: #000; color: #ff3344; border: 1px solid #ff3344; box-shadow: 0 0 12px rgba(255,51,68,0.5); }
    
    .actions { display: flex; gap: 12px; align-items: center; }
    .btn {
      border: none;
      min-height: 44px;
      padding: 12px 24px;
      border-radius: 8px;
      font-size: 13px;
      font-weight: 700;
      cursor: pointer;
      display: flex;
      align-items: center;
      gap: 8px;
      transition: all 0.15s ease;
      font-family: inherit;
    }
    .btn:active { transform: translateY(1px); }
    .btn-kill {
      background: #dc2626;
      color: white;
      box-shadow: 0 0 16px rgba(220, 38, 38, 0.4);
    }
    .btn-kill:hover { background: #b91c1c; }
    .btn-kill:disabled { background: #555; cursor: not-allowed; box-shadow: none; }
    .btn-resume {
      background: #15803d;
      color: white;
      display: none;
      box-shadow: 0 0 16px rgba(21, 128, 61, 0.4);
    }
    .btn-resume:hover { background: #166534; }

    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 16px; margin-bottom: 24px; }
    .card { background: var(--card); border: 1px solid var(--card-border); border-radius: 12px; padding: 18px; }
    .card-title { font-size: 11px; text-transform: uppercase; color: var(--text-muted); margin-bottom: 8px; letter-spacing: 0.5px; }
    .card-value { font-size: 26px; font-weight: 700; font-family: var(--font-mono); font-variant-numeric: tabular-nums; }
    .card-sub { font-size: 12px; color: var(--text-muted); margin-top: 4px; }

    .telemetry-panel { background: var(--card); border: 1px solid var(--card-border); border-radius: 12px; padding: 18px; }
    .panel-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; flex-wrap: wrap; gap: 12px; }
    .controls { display: flex; gap: 8px; align-items: center; }
    .search-input {
      background: #06070a;
      border: 1px solid var(--card-border);
      color: var(--text);
      padding: 6px 12px;
      border-radius: 6px;
      font-size: 12px;
      outline: none;
      width: 160px;
    }
    .search-input:focus { border-color: var(--accent); }
    .filter-btn {
      background: #181a24;
      border: 1px solid var(--card-border);
      color: var(--text-muted);
      padding: 5px 10px;
      border-radius: 6px;
      font-size: 11px;
      font-weight: 600;
      cursor: pointer;
    }
    .filter-btn.active { background: var(--accent); color: #000; border-color: var(--accent); }

    .terminal { background: #06070a; border: 1px solid #181a24; border-radius: 8px; padding: 12px; font-family: var(--font-mono); font-size: 12px; height: 340px; overflow-y: auto; font-variant-numeric: tabular-nums; }
    .log-row { margin-bottom: 6px; padding-bottom: 6px; border-bottom: 1px solid #141722; display: flex; gap: 12px; align-items: flex-start; }
    .log-time { color: var(--text-muted); min-width: 80px; }
    .log-tool { color: var(--accent); font-weight: 600; min-width: 120px; }
    .log-decision-ALLOWED { color: var(--green); font-weight: 600; min-width: 70px; }
    .log-decision-BLOCKED { color: var(--crimson); font-weight: 700; min-width: 70px; }
    .log-decision-HALTED { color: #ff4444; font-weight: 700; min-width: 70px; }
    .log-decision-INFO { color: #38bdf8; font-weight: 600; min-width: 70px; }
    .log-meta { color: #8892b0; flex: 1; word-break: break-all; }

    /* Modal styling */
    .modal-backdrop {
      position: fixed; top: 0; left: 0; right: 0; bottom: 0;
      background: rgba(0,0,0,0.75); backdrop-filter: blur(4px);
      display: none; align-items: center; justify-content: center; z-index: 1000;
    }
    .modal-box {
      background: #161822; border: 1px solid #ef4444; border-radius: 12px;
      padding: 24px; max-width: 440px; width: 90%; box-shadow: 0 0 32px rgba(239, 68, 68, 0.4);
    }
  </style>
</head>
<body>
  <div class="header">
    <div class="brand">
      <span style="font-size: 26px;">🛡️</span>
      <div>
        <h2>Warden v2 Monitor</h2>
        <p style="font-size: 12px; color: var(--text-muted);">Fail-Closed Capability Harness for Unattended Agents</p>
      </div>
      <span id="state-badge" class="badge badge-ACTIVE" role="status" aria-live="polite">ACTIVE</span>
    </div>

    <div class="actions">
      <button id="btn-resume" class="btn btn-resume" onclick="resumeSession()"><span>🔓</span> RESUME SESSION</button>
      <button id="btn-kill" class="btn btn-kill" onclick="openKillModal()"><span>🛑</span> EMERGENCY STOP</button>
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
    </div>
    <div class="card">
      <div class="card-title">Blast Radius (Rule of Two)</div>
      <div id="blast-val" class="card-value">30 / 100</div>
      <div id="blast-sub" class="card-sub" style="color: var(--green);">Safe: No toxic combination</div>
    </div>
    <div class="card">
      <div class="card-title">Kill Switch Latency</div>
      <div id="latency-val" class="card-value" style="color: #a78bfa;">-- ms</div>
      <div class="card-sub">Process-Tree Termination Standby</div>
    </div>
  </div>

  <div class="telemetry-panel">
    <div class="panel-header">
      <div style="display: flex; align-items: center; gap: 12px;">
        <span style="font-weight: 600; font-size: 14px;">Live Gatekeeper Telemetry (SSE)</span>
        <span id="conn-status" style="color: var(--green); font-size: 12px;">● Connected</span>
      </div>
      <div class="controls">
        <input type="text" id="search-box" class="search-input" placeholder="Search tool or args..." oninput="filterLogs()">
        <button class="filter-btn active" onclick="setFilter('ALL', this)">All</button>
        <button class="filter-btn" onclick="setFilter('ALLOWED', this)">Allowed</button>
        <button class="filter-btn" onclick="setFilter('BLOCKED', this)">Blocked</button>
        <button class="filter-btn" onclick="setFilter('HALTED', this)">Halted</button>
      </div>
    </div>
    <div id="terminal" class="terminal">
      <div class="log-row">
        <span class="log-time">00:00:00</span>
        <span class="log-tool">SYSTEM</span>
        <span class="log-decision-ALLOWED">INFO</span>
        <span class="log-meta">Warden Gatekeeper initialized. Tamper-evident audit trail running.</span>
      </div>
    </div>
  </div>

  <!-- Kill Modal -->
  <div id="kill-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="kill-title" aria-describedby="kill-desc">
    <div class="modal-box">
      <h3 id="kill-title" style="color: #ef4444; margin-bottom: 8px;">⚠️ Trigger Emergency Kill Switch?</h3>
      <p id="kill-desc" style="font-size: 13px; color: var(--text-muted); margin-bottom: 20px;">
        This will immediately terminate the agent process tree, abort in-flight network requests, and permanently lock the session. This cannot be undone.
      </p>
      <div style="display: flex; justify-content: flex-end; gap: 12px;">
        <button id="modal-cancel-btn" class="btn" style="background: #252836; color: var(--text);" onclick="closeKillModal()">Cancel</button>
        <button id="modal-confirm-btn" class="btn btn-kill" onclick="confirmKill()">Confirm Immediate Kill</button>
      </div>
    </div>
  </div>

  <script>
    const evtSource = new EventSource('/api/stream');
    const terminal = document.getElementById('terminal');
    const connStatus = document.getElementById('conn-status');
    const btnResume = document.getElementById('btn-resume');
    const btnKill = document.getElementById('btn-kill');

    let currentFilter = 'ALL';
    let searchQuery = '';

    evtSource.onopen = () => {
      connStatus.textContent = '● Live Connected';
      connStatus.style.color = 'var(--green)';
    };

    evtSource.onerror = () => {
      connStatus.textContent = '○ Reconnecting...';
      connStatus.style.color = 'var(--crimson)';
    };

    function appendLog(time, tool, decision, meta) {
      const row = document.createElement('div');
      row.className = 'log-row';
      row.dataset.decision = decision;
      row.dataset.text = (tool + ' ' + decision + ' ' + meta).toLowerCase();

      // Secure DOM textContent construction to prevent Stored XSS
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

      // Cap at 250 rows to keep DOM performant
      if (terminal.children.length > 250) {
        terminal.removeChild(terminal.lastChild);
      }
    }

    evtSource.addEventListener('snapshot', (e) => {
      const d = JSON.parse(e.data);
      updateState(d.state);
      updateBudget(d.current_spend, d.remaining_budget);
      document.getElementById('blast-val').textContent = d.capability_score + ' / 100';
    });

    evtSource.addEventListener('state_change', (e) => {
      const d = JSON.parse(e.data);
      updateState(d.to, d.reason);
      appendLog(new Date().toLocaleTimeString(), 'STATE', d.to === 'LOCKED' ? 'BLOCKED' : 'ALLOWED', 'Transition: ' + d.from + ' -> ' + d.to + ' (' + d.reason + ')');
    });

    evtSource.addEventListener('tool_call', (e) => {
      const d = JSON.parse(e.data);
      updateBudget(d.current_spend, d.remaining_budget);
      appendLog(new Date().toLocaleTimeString(), d.tool_name, d.decision, JSON.stringify(d.arguments || {}) + (d.cost_cents ? ' [' + d.cost_cents + 'c]' : ''));
    });

    evtSource.addEventListener('kill_executed', (e) => {
      const d = JSON.parse(e.data);
      updateState('KILLED', 'Out-of-process kill switch triggered');
      document.getElementById('latency-val').textContent = d.latency_ms + ' ms';
      appendLog(new Date().toLocaleTimeString(), 'KILL_SWITCH', 'HALTED', 'Process tree terminated in ' + d.latency_ms + 'ms');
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

      // Show/hide resume button
      if (state === 'LOCKED') {
        btnResume.style.display = 'flex';
      } else {
        btnResume.style.display = 'none';
      }
    }

    let lastFocusedElement = null;
    let spendHistory = [];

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
      }
    }

    function openKillModal() {
      lastFocusedElement = document.activeElement;
      const modal = document.getElementById('kill-modal');
      modal.style.display = 'flex';
      const cancelBtn = document.getElementById('modal-cancel-btn');
      if (cancelBtn) cancelBtn.focus();
    }

    function closeKillModal() {
      document.getElementById('kill-modal').style.display = 'none';
      if (lastFocusedElement && typeof lastFocusedElement.focus === 'function') {
        lastFocusedElement.focus();
      }
    }

    // Modal dismissal via Escape key and backdrop click + Tab focus trap
    window.addEventListener('keydown', (e) => {
      const modal = document.getElementById('kill-modal');
      if (modal.style.display !== 'flex') return;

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
    });

    document.getElementById('kill-modal').addEventListener('click', (e) => {
      if (e.target === e.currentTarget) closeKillModal();
    });

    async function confirmKill() {
      closeKillModal();
      btnKill.disabled = true;
      const prevHtml = btnKill.innerHTML;
      btnKill.innerHTML = '<span>⏳</span> TERMINATING...';
      try {
        const res = await fetch('/api/kill', { method: 'POST' });
        if (!res.ok) throw new Error('HTTP ' + res.status);
      } catch (err) {
        btnKill.disabled = false;
        btnKill.innerHTML = prevHtml;
        alert('Failed to trigger kill switch: ' + (err instanceof Error ? err.message : String(err)));
      }
    }

    async function resumeSession() {
      const res = await fetch('/api/resume', { method: 'POST' });
      if (res.ok) {
        updateState('ACTIVE', 'Session resumed by operator');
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
