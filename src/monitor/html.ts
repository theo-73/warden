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
      margin-bottom: 20px;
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
    
    .actions { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
    .btn {
      border: none;
      min-height: 40px;
      padding: 10px 18px;
      border-radius: 8px;
      font-size: 13px;
      font-weight: 700;
      cursor: pointer;
      display: flex;
      align-items: center;
      gap: 8px;
      transition: all 0.15s ease;
      font-family: inherit;
      text-decoration: none;
    }
    .btn:active { transform: translateY(1px); }
    .btn-export {
      background: #1e2230;
      color: var(--text);
      border: 1px solid var(--card-border);
    }
    .btn-export:hover { background: #262c3f; border-color: #3b4259; }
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

    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 16px; margin-bottom: 16px; }
    .card { background: var(--card); border: 1px solid var(--card-border); border-radius: 12px; padding: 18px; }
    .card-title { font-size: 11px; text-transform: uppercase; color: var(--text-muted); margin-bottom: 8px; letter-spacing: 0.5px; }
    .card-value { font-size: 26px; font-weight: 700; font-family: var(--font-mono); font-variant-numeric: tabular-nums; }
    .card-sub { font-size: 12px; color: var(--text-muted); margin-top: 4px; }

    .tool-badge {
      background: #181b26;
      border: 1px solid #2a3144;
      color: #38bdf8;
      font-family: var(--font-mono);
      font-size: 11px;
      font-weight: 600;
      padding: 4px 10px;
      border-radius: 6px;
      display: inline-flex;
      align-items: center;
      gap: 4px;
      box-shadow: 0 1px 3px rgba(0,0,0,0.3);
    }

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
      width: 170px;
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
      <a id="btn-export" href="/api/audit/export" download="warden_audit_export.jsonl" class="btn btn-export" title="Export tamper-evident audit trail as JSONL">
        <span>📥</span> Export Audit Log
      </a>
      <button id="btn-resume" class="btn btn-resume" onclick="resumeSession()"><span>🔓</span> RESUME SESSION</button>
      <button id="btn-kill" class="btn btn-kill" onclick="openKillModal()" title="Emergency process-tree termination (Ctrl+Shift+K)"><span>🛑</span> EMERGENCY STOP</button>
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
      <div style="margin-top: 6px; height: 20px; width: 100%;">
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
      <div id="latency-val" class="card-value" style="color: #a78bfa;">-- ms</div>
      <div class="card-sub">Process-Tree Termination Standby</div>
    </div>
  </div>

  <div class="card" style="margin-bottom: 16px; padding: 14px 18px;">
    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
      <div class="card-title" style="margin-bottom: 0;">Active Capability Leases (Least-Privilege Allowlist)</div>
      <span id="tool-count" class="badge" style="background: rgba(56, 189, 248, 0.15); color: var(--accent); border: 1px solid var(--accent);">0 Tools Granted</span>
    </div>
    <div id="active-tools-tray" style="display: flex; flex-wrap: wrap; gap: 8px; align-items: center;">
      <span style="font-size: 12px; color: var(--text-muted); font-style: italic;">No tools granted in active lease</span>
    </div>
  </div>

  <div class="telemetry-panel">
    <div class="panel-header">
      <div style="display: flex; align-items: center; gap: 12px;">
        <span style="font-weight: 600; font-size: 14px;">Live Gatekeeper Telemetry (SSE)</span>
        <span id="conn-status" style="color: var(--green); font-size: 12px;">● Connected</span>
      </div>
      <div class="controls">
        <input type="text" id="search-box" class="search-input" placeholder="Search [/]..." oninput="filterLogs()">
        <button class="filter-btn active" data-filter="ALL" onclick="setFilter('ALL', this)" title="Show all events (Key: 1)">All</button>
        <button class="filter-btn" data-filter="ALLOWED" onclick="setFilter('ALLOWED', this)" title="Show allowed calls (Key: 2)">Allowed</button>
        <button class="filter-btn" data-filter="BLOCKED" onclick="setFilter('BLOCKED', this)" title="Show blocked calls (Key: 3)">Blocked</button>
        <button class="filter-btn" data-filter="HALTED" onclick="setFilter('HALTED', this)" title="Show halted/quarantined calls (Key: 4)">Halted</button>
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
    let spendHistory = [];
    let lastFocusedElement = null;

    function getAuthHeaders() {
      const h = { 'Content-Type': 'application/json' };
      const token = window.__WARDEN_OPERATOR_TOKEN || window.__WARDEN_SECRET;
      if (token) {
        h['Authorization'] = 'Bearer ' + token;
      }
      return h;
    }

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
        badge.textContent = '⚡ ' + tool;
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
        blastSub.textContent = '⚠️ Toxic: Rule-of-Two Violation Detected!';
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
      updateBudget(d.current_spend, d.remaining_budget);
      updateBlastRadius(d.capability_score, d.violates_rule_of_two);
      updateToolsTray(d.tools);
    });

    evtSource.addEventListener('state_change', (e) => {
      const d = JSON.parse(e.data);
      updateState(d.to, d.reason);
      appendLog(new Date().toLocaleTimeString(), 'STATE', d.to === 'LOCKED' ? 'BLOCKED' : 'ALLOWED', 'Transition: ' + d.from + ' -> ' + d.to + ' (' + d.reason + ')');
    });

    evtSource.addEventListener('tool_call', (e) => {
      const d = JSON.parse(e.data);
      updateBudget(d.current_spend, d.remaining_budget);
      if (d.capability_score !== undefined) {
        updateBlastRadius(d.capability_score, d.violates_rule_of_two);
      }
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

      if (state === 'LOCKED') {
        btnResume.style.display = 'flex';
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
      const cancelBtn = document.getElementById('modal-cancel-btn');
      if (cancelBtn) cancelBtn.focus();
    }

    function closeKillModal() {
      document.getElementById('kill-modal').style.display = 'none';
      if (lastFocusedElement && typeof lastFocusedElement.focus === 'function') {
        lastFocusedElement.focus();
      }
    }

    window.addEventListener('keydown', (e) => {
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

      if (e.key === '/') {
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
      btnKill.innerHTML = '<span>⏳</span> TERMINATING...';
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
