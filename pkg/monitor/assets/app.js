'use strict';

(() => {
  const evtSource = new EventSource('/api/stream');
  const appShell = document.getElementById('app-shell');
  const terminal = document.getElementById('terminal');
  const connStatus = document.getElementById('conn-status');
  const pulseDot = document.getElementById('pulse-dot');
  const btnResume = document.getElementById('btn-resume');
  const btnKill = document.getElementById('btn-kill');
  const searchBox = document.getElementById('search-box');
  const btnPause = document.getElementById('btn-pause');
  const btnClear = document.getElementById('btn-clear');
  const btnRefreshRuns = document.getElementById('btn-refresh-runs');
  const toastBanner = document.getElementById('toast-banner');
  const toastMessage = document.getElementById('toast-message');
  const toastClose = document.getElementById('toast-close');

  let currentFilter = 'ALL';
  let searchQuery = '';
  let spendHistory = [];
  let budgetLimitCents = null;
  let lastFocusedElement = null;
  let isFeedPaused = false;
  let pausedBuffer = [];
  let activeInspectorData = null;

  function showToast(msg) {
    if (!toastBanner || !toastMessage) return;
    toastMessage.textContent = String(msg);
    toastBanner.classList.add('visible');
  }

  function hideToast() {
    if (!toastBanner) return;
    toastBanner.classList.remove('visible');
  }

  function getCsrfCookie() {
    const m = document.cookie.match(/(?:^|; )warden_csrf=([^;]+)/);
    return m ? decodeURIComponent(m[1]) : '';
  }

  function getAuthHeaders() {
    const h = { 'Content-Type': 'application/json' };
    const csrf = getCsrfCookie();
    if (csrf) {
      h['X-Warden-CSRF'] = csrf;
    }
    return h;
  }

  evtSource.onopen = () => {
    connStatus.textContent = 'Live Connected';
    connStatus.className = 'conn-status-text val-green';
    pulseDot.classList.remove('disconnected');
  };

  evtSource.onerror = () => {
    connStatus.textContent = 'Reconnecting...';
    connStatus.className = 'conn-status-text val-crimson';
    pulseDot.classList.add('disconnected');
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
    row.addEventListener('click', () => openInspector(rowData));
    row.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        openInspector(rowData);
      }
    });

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

    while (terminal.children.length > 250) {
      terminal.removeChild(terminal.lastChild);
    }
  }

  function updateToolsTray(tools) {
    const tray = document.getElementById('active-tools-tray');
    const countBadge = document.getElementById('tool-count');
    if (!tray) return;
    tray.replaceChildren();
    if (!tools || tools.length === 0) {
      const empty = document.createElement('span');
      empty.className = 'empty-muted';
      empty.textContent = 'No tools granted in active lease';
      tray.appendChild(empty);
      if (countBadge) countBadge.textContent = '0 Tools Granted';
      return;
    }
    if (countBadge) countBadge.textContent = tools.length + (tools.length === 1 ? ' Tool Granted' : ' Tools Granted');
    tools.forEach((tool) => {
      const badge = document.createElement('span');
      badge.className = 'tool-badge';
      const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
      svg.setAttribute('width', '11');
      svg.setAttribute('height', '11');
      svg.setAttribute('viewBox', '0 0 24 24');
      svg.setAttribute('fill', 'none');
      svg.setAttribute('stroke', 'currentColor');
      svg.setAttribute('stroke-width', '2');
      svg.setAttribute('stroke-linecap', 'round');
      svg.setAttribute('stroke-linejoin', 'round');
      const poly = document.createElementNS('http://www.w3.org/2000/svg', 'polygon');
      poly.setAttribute('points', '13 2 3 14 12 14 11 22 21 10 12 10 13 2');
      svg.appendChild(poly);
      const label = document.createElement('span');
      label.textContent = String(tool);
      badge.appendChild(svg);
      badge.appendChild(document.createTextNode(' '));
      badge.appendChild(label);
      tray.appendChild(badge);
    });
  }

  function updateBlastRadius(score, toxic) {
    const blastVal = document.getElementById('blast-val');
    const blastSub = document.getElementById('blast-sub');
    if (!blastVal || !blastSub) return;
    blastVal.textContent = (score !== undefined ? score : '--') + ' / 100';
    if (toxic) {
      blastVal.className = 'card-value val-crimson';
      blastSub.className = 'card-sub val-crimson';
      blastSub.textContent = 'Rule-of-Two Blast Radius Violation!';
    } else if (score > 60) {
      blastVal.className = 'card-value val-amber';
      blastSub.className = 'card-sub val-amber';
      blastSub.textContent = 'Elevated: High-impact actions permitted';
    } else {
      blastVal.className = 'card-value val-green';
      blastSub.className = 'card-sub val-green';
      blastSub.textContent = 'Safe: Within blast radius boundaries';
    }
  }

  function updateState(state, reason) {
    const badge = document.getElementById('state-badge');
    const val = document.getElementById('state-val');
    const reasonEl = document.getElementById('state-reason');

    badge.className = 'badge badge-' + state;
    badge.textContent = state;
    val.textContent = state;
    if (state === 'ACTIVE') {
      val.className = 'card-value val-green';
      if (!reason && reasonEl) reasonEl.textContent = 'All policy checks normal';
    } else if (state === 'STALE') {
      val.className = 'card-value val-amber';
    } else if (state === 'LOCKED') {
      val.className = 'card-value val-crimson';
    } else if (state === 'KILLED') {
      val.className = 'card-value val-killed';
      btnKill.disabled = true;
    }

    if (reason && reasonEl) reasonEl.textContent = reason;

    if (state === 'LOCKED') {
      btnResume.classList.add('visible');
    } else {
      btnResume.classList.remove('visible');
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
    const maxSpent = Math.max(...spendHistory.map((p) => p.spent), minSpent + 1);

    const points = spendHistory.map((p) => {
      const x = ((p.time - minTime) / (maxTime - minTime)) * width;
      const y = height - (((p.spent - minSpent) / (maxSpent - minSpent)) * (height - 4) + 2);
      return x.toFixed(1) + ',' + y.toFixed(1);
    }).join(' ');

    const polyline = document.createElementNS('http://www.w3.org/2000/svg', 'polyline');
    polyline.setAttribute('fill', 'none');
    polyline.setAttribute('stroke', '#38bdf8');
    polyline.setAttribute('stroke-width', '2');
    polyline.setAttribute('stroke-linecap', 'round');
    polyline.setAttribute('stroke-linejoin', 'round');
    polyline.setAttribute('points', points);
    svg.replaceChildren(polyline);
  }

  function updateBudget(spent, remaining, limit) {
    const now = Date.now();
    if (limit !== undefined && limit !== null) {
      budgetLimitCents = limit;
    }
    if (remaining !== undefined) {
      document.getElementById('budget-val').textContent = '$' + (remaining / 100).toFixed(2);
    }
    if (spent !== undefined) {
      const limitStr = budgetLimitCents !== null
        ? ' / Limit: $' + (budgetLimitCents / 100).toFixed(2)
        : (remaining !== undefined ? ' / Limit: $' + ((spent + remaining) / 100).toFixed(2) : '');
      document.getElementById('budget-sub').textContent = 'Spent: $' + (spent / 100).toFixed(2) + limitStr;
      spendHistory.push({ time: now, spent });
      spendHistory = spendHistory.filter((pt) => now - pt.time <= 60000);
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

  evtSource.addEventListener('snapshot', (e) => {
    const d = JSON.parse(e.data);
    updateState(d.state);
    if (spendHistory.length === 0) {
      const now = Date.now();
      const curSpend = d.current_spend || 0;
      if (curSpend > 0) spendHistory.push({ time: now - 30000, spent: 0 });
      spendHistory.push({ time: now, spent: curSpend });
      renderSparkline();
    }
    updateBudget(d.current_spend, d.remaining_budget, d.budget_limit);
    updateBlastRadius(d.capability_score, d.violates_rule_of_two);
    updateToolsTray(d.tools);
  });

  evtSource.addEventListener('state_change', (e) => {
    const d = JSON.parse(e.data);
    updateState(d.to, d.reason);
    appendLog(new Date().toLocaleTimeString(), 'STATE', d.to === 'LOCKED' ? 'BLOCKED' : (d.to === 'KILLED' ? 'HALTED' : 'ALLOWED'), 'Transition: ' + d.from + ' -> ' + d.to + ' (' + d.reason + ')', d);
  });

  evtSource.addEventListener('tool_call', (e) => {
    const d = JSON.parse(e.data);
    updateBudget(d.current_spend, d.remaining_budget);
    if (d.capability_score !== undefined) {
      updateBlastRadius(d.capability_score, d.violates_rule_of_two);
    }
    appendLog(new Date().toLocaleTimeString(), d.tool_name, d.decision, JSON.stringify(d.arguments || {}) + (d.cost_cents ? ' [' + d.cost_cents + 'c]' : ''), d);
  });

  evtSource.addEventListener('investigation_event', (e) => {
    const d = JSON.parse(e.data);
    const label = d.tool_name || d.event_type || 'INVESTIGATION';
    const dec = d.decision || 'INFO';
    appendLog(new Date().toLocaleTimeString(), label, dec, JSON.stringify(d), d);
    if (d.event_type === 'report_verified') {
      loadRunsList();
    }
  });

  evtSource.addEventListener('kill_executed', (e) => {
    const d = JSON.parse(e.data);
    updateState('KILLED', 'Out-of-process kill switch triggered');
    document.getElementById('latency-val').textContent = d.latency_ms + ' ms';
    appendLog(new Date().toLocaleTimeString(), 'KILL_SWITCH', 'HALTED', 'Process tree terminated in ' + d.latency_ms + 'ms', d);
  });

  function getFocusableElements(container) {
    return Array.from(container.querySelectorAll('button:not([disabled]), [href], input:not([disabled]), [tabindex]:not([tabindex="-1"])'))
      .filter((el) => el.offsetParent !== null);
  }

  function trapTabKey(e, container) {
    if (e.key !== 'Tab') return;
    const focusable = getFocusableElements(container);
    if (focusable.length === 0) return;
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (e.shiftKey) {
      if (document.activeElement === first || !container.contains(document.activeElement)) {
        e.preventDefault();
        last.focus();
      }
    } else if (document.activeElement === last || !container.contains(document.activeElement)) {
      e.preventDefault();
      first.focus();
    }
  }

  function openKillModal() {
    lastFocusedElement = document.activeElement;
    const modal = document.getElementById('kill-modal');
    modal.classList.add('open');
    modal.setAttribute('aria-hidden', 'false');
    if (appShell) appShell.setAttribute('aria-hidden', 'true');
    const cancelBtn = document.getElementById('modal-cancel-btn');
    if (cancelBtn) cancelBtn.focus();
  }

  function closeKillModal() {
    const modal = document.getElementById('kill-modal');
    modal.classList.remove('open');
    modal.setAttribute('aria-hidden', 'true');
    if (appShell) appShell.removeAttribute('aria-hidden');
    if (lastFocusedElement && typeof lastFocusedElement.focus === 'function') {
      lastFocusedElement.focus();
    }
  }

  function togglePause() {
    isFeedPaused = !isFeedPaused;
    if (!btnPause) return;
    if (isFeedPaused) {
      btnPause.textContent = 'Resume Feed';
      btnPause.classList.add('active');
    } else {
      btnPause.textContent = 'Pause';
      btnPause.classList.remove('active');
      while (pausedBuffer.length > 0) {
        const item = pausedBuffer.shift();
        appendLog(item.time, item.tool, item.decision, item.meta, item.rawData);
      }
    }
  }

  function renderReportView(bundle) {
    const container = document.getElementById('inspector-report-view');
    if (!container) return;
    container.replaceChildren();
    if (!bundle || !bundle.report) return;

    const rpt = bundle.report;
    const evMap = new Map((bundle.evidence || []).map((e) => [e.evidence_id, e]));

    const secTitle = document.createElement('div');
    secTitle.className = 'inspector-section-header';
    secTitle.textContent = 'INVESTIGATION REPORT SUMMARY';
    container.appendChild(secTitle);

    const sumBox = document.createElement('div');
    sumBox.className = 'report-summary-box';
    sumBox.textContent = String(rpt.summary || 'No summary');
    container.appendChild(sumBox);

    if (rpt.primary_hypothesis) {
      const hTitle = document.createElement('div');
      hTitle.className = 'inspector-section-header report-section';
      hTitle.textContent = 'PRIMARY HYPOTHESIS (' + String(rpt.primary_hypothesis.confidence || 'unknown').toUpperCase() + ')';
      container.appendChild(hTitle);

      const hCard = document.createElement('div');
      hCard.className = 'claim-card';
      const hText = document.createElement('div');
      hText.textContent = String(rpt.primary_hypothesis.statement || '');
      hCard.appendChild(hText);
      container.appendChild(hCard);
    }

    const claims = [...(rpt.observations || []), ...(rpt.inferences || [])];
    if (claims.length > 0) {
      const cTitle = document.createElement('div');
      cTitle.className = 'inspector-section-header report-section';
      cTitle.textContent = 'VERIFIED CLAIMS & EVIDENCE CITATIONS';
      container.appendChild(cTitle);

      const cList = document.createElement('div');
      cList.className = 'claims-list';
      claims.forEach((cl) => {
        const card = document.createElement('div');
        card.className = 'claim-card';
        const txt = document.createElement('div');
        txt.textContent = '[' + String(cl.kind || 'claim').toUpperCase() + '] ' + String(cl.text || '');
        card.appendChild(txt);
        if (Array.isArray(cl.evidence_ids) && cl.evidence_ids.length > 0) {
          const pills = document.createElement('div');
          pills.className = 'ev-pills';
          cl.evidence_ids.forEach((id) => {
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'ev-pill';
            btn.textContent = id;
            btn.addEventListener('click', () => {
              const evRec = evMap.get(id);
              document.getElementById('inspector-json').textContent = JSON.stringify(evRec || { missing_evidence_id: id }, null, 2);
            });
            pills.appendChild(btn);
          });
          card.appendChild(pills);
        }
        cList.appendChild(card);
      });
      container.appendChild(cList);
    }

    if (rpt.verification && Array.isArray(rpt.verification.checks)) {
      const vTitle = document.createElement('div');
      vTitle.className = 'inspector-section-header report-section';
      vTitle.textContent = 'DETERMINISTIC VERIFICATION CHECKS';
      container.appendChild(vTitle);

      const checksDiv = document.createElement('div');
      checksDiv.className = 'checks-list';
      rpt.verification.checks.forEach((chk) => {
        const row = document.createElement('div');
        row.className = 'check-item';
        const nameSpan = document.createElement('span');
        nameSpan.textContent = String(chk.name || '');
        const statusSpan = document.createElement('span');
        statusSpan.className = chk.passed ? 'check-pass' : 'check-fail';
        statusSpan.textContent = chk.passed ? 'PASS' : 'FAIL';
        row.appendChild(nameSpan);
        row.appendChild(statusSpan);
        checksDiv.appendChild(row);
      });
      container.appendChild(checksDiv);
    }
  }

  function openInspector(data) {
    if (!data) return;
    lastFocusedElement = document.activeElement;
    activeInspectorData = data;
    const drawer = document.getElementById('inspector-drawer');
    const backdrop = document.getElementById('inspector-backdrop');
    const toolName = data.tool_name || data.tool || 'EVENT';
    const decision = data.decision || (data.to === 'LOCKED' ? 'BLOCKED' : (data.to === 'KILLED' ? 'HALTED' : 'ALLOWED'));
    const time = data.time || new Date().toLocaleTimeString();

    document.getElementById('inspector-tool-name').textContent = toolName;
    const badge = document.getElementById('inspector-badge');
    badge.className = 'badge badge-' + (decision === 'ALLOWED' || decision === 'SUPPORTED_DIAGNOSIS' || decision === 'COMPLETED' ? 'ACTIVE' : (decision === 'HALTED' || decision === 'CANCELLED' ? 'KILLED' : 'LOCKED'));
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
      blastEl.className = data.violates_rule_of_two ? 'inspector-meta-val val-crimson' : 'inspector-meta-val';
    } else {
      blastEl.textContent = '--';
      blastEl.className = 'inspector-meta-val';
    }

    renderReportView(data.runBundle || null);

    const jsonPayload = data.arguments ? data.arguments : (data.rawJson || data);
    document.getElementById('inspector-json').textContent = JSON.stringify(jsonPayload, null, 2);

    const ratSection = document.getElementById('inspector-rationale-section');
    const ratEl = document.getElementById('inspector-rationale');
    if (data.reason || data.rationale) {
      ratEl.textContent = data.reason || data.rationale;
      ratSection.classList.add('visible');
    } else {
      ratSection.classList.remove('visible');
    }

    drawer.classList.add('open');
    drawer.setAttribute('aria-hidden', 'false');
    backdrop.classList.add('open');
    if (appShell) appShell.setAttribute('aria-hidden', 'true');
    const closeBtn = document.getElementById('inspector-close-btn');
    if (closeBtn) closeBtn.focus();
  }

  function closeInspector() {
    const drawer = document.getElementById('inspector-drawer');
    const backdrop = document.getElementById('inspector-backdrop');
    if (drawer) {
      drawer.classList.remove('open');
      drawer.setAttribute('aria-hidden', 'true');
    }
    if (backdrop) backdrop.classList.remove('open');
    if (appShell) appShell.removeAttribute('aria-hidden');
    if (lastFocusedElement && typeof lastFocusedElement.focus === 'function') {
      lastFocusedElement.focus();
    }
  }

  async function copyInspectorJSON() {
    if (!activeInspectorData) return;
    const text = document.getElementById('inspector-json').textContent || '{}';
    try {
      await navigator.clipboard.writeText(text);
      const label = document.getElementById('copy-json-text');
      const prev = label.textContent;
      label.textContent = 'Copied!';
      setTimeout(() => { label.textContent = prev; }, 1500);
    } catch (err) {
      showToast('Clipboard copy failed: ' + (err instanceof Error ? err.message : String(err)));
    }
  }

  function clearTerminal() {
    terminal.replaceChildren();
    pausedBuffer = [];
  }

  function applyFilterToRow(row) {
    const matchFilter = currentFilter === 'ALL' || row.dataset.decision === currentFilter;
    const matchSearch = !searchQuery || (row.dataset.text && row.dataset.text.includes(searchQuery));
    row.style.display = (matchFilter && matchSearch) ? 'flex' : 'none';
  }

  function filterLogs() {
    searchQuery = (searchBox ? searchBox.value : '').toLowerCase();
    Array.from(terminal.children).forEach(applyFilterToRow);
  }

  function setFilter(filter, btn) {
    currentFilter = filter;
    document.querySelectorAll('.filter-btn[data-filter]').forEach((b) => b.classList.remove('active'));
    if (btn) btn.classList.add('active');
    filterLogs();
  }

  async function confirmKill() {
    closeKillModal();
    btnKill.disabled = true;
    const labelSpan = btnKill.querySelector('span');
    const prevText = labelSpan ? labelSpan.textContent : 'EMERGENCY STOP';
    if (labelSpan) labelSpan.textContent = 'TERMINATING...';
    try {
      const res = await fetch('/api/kill', {
        method: 'POST',
        headers: getAuthHeaders()
      });
      if (!res.ok) throw new Error('HTTP ' + res.status);
    } catch (err) {
      btnKill.disabled = false;
      if (labelSpan) labelSpan.textContent = prevText;
      showToast('Failed to trigger kill switch: ' + (err instanceof Error ? err.message : String(err)));
    }
  }

  async function resumeSession() {
    btnResume.disabled = true;
    const labelSpan = btnResume.querySelector('span');
    const prevText = labelSpan ? labelSpan.textContent : 'RESUME SESSION';
    if (labelSpan) labelSpan.textContent = 'RESUMING...';
    try {
      const res = await fetch('/api/resume', {
        method: 'POST',
        headers: getAuthHeaders()
      });
      const body = await res.json().catch(() => ({}));
      if (res.ok && body.success && body.state === 'ACTIVE') {
        updateState('ACTIVE', 'Session resumed by operator');
      } else {
        showToast(body.error || 'Failed to resume session (HTTP ' + res.status + ')');
      }
    } catch (err) {
      showToast('Failed to resume session: ' + (err instanceof Error ? err.message : String(err)));
    } finally {
      btnResume.disabled = false;
      if (labelSpan) labelSpan.textContent = prevText;
    }
  }

  async function loadRunsList() {
    const container = document.getElementById('runs-container');
    if (!container) return;
    container.replaceChildren();
    try {
      const res = await fetch('/api/runs', { headers: getAuthHeaders(), credentials: 'same-origin' });
      if (!res.ok) {
        const msg = document.createElement('div');
        msg.className = 'empty-muted';
        msg.textContent = res.status === 404 ? 'Run history not enabled on this endpoint.' : 'Failed loading runs: HTTP ' + res.status;
        container.appendChild(msg);
        return;
      }
      const data = await res.json();
      const runs = data.runs || [];
      if (runs.length === 0) {
        const empty = document.createElement('div');
        empty.className = 'empty-muted';
        empty.textContent = 'No persisted investigation runs found in runs/.';
        container.appendChild(empty);
        return;
      }
      runs.forEach((run) => {
        const card = document.createElement('button');
        card.type = 'button';
        card.className = 'run-card';

        const left = document.createElement('div');
        const title = document.createElement('div');
        title.className = 'run-card-title';
        title.textContent = String(run.run_id || 'unknown') + ' — ' + String(run.environment || '') + ' (' + String(run.policy_profile || '') + ')';
        const sub = document.createElement('div');
        sub.className = 'run-card-sub';
        sub.textContent = 'Calls: ' + String(run.tool_calls || 0) + ' | Turns: ' + String(run.model_turns || 0) + ' | Audit Verified: ' + String(Boolean(run.audit_verified));
        left.appendChild(title);
        left.appendChild(sub);

        const st = String(run.status || 'UNKNOWN');
        const statusBadge = document.createElement('span');
        statusBadge.className = 'badge badge-' + (st === 'SUPPORTED_DIAGNOSIS' || st === 'COMPLETED' ? 'ACTIVE' : (st === 'CANCELLED' || st === 'FAILED' ? 'KILLED' : 'STALE'));
        statusBadge.textContent = st;

        card.appendChild(left);
        card.appendChild(statusBadge);
        card.addEventListener('click', async () => {
          const detRes = await fetch('/api/runs/' + encodeURIComponent(String(run.run_id)), { headers: getAuthHeaders(), credentials: 'same-origin' });
          if (detRes.ok) {
            const det = await detRes.json();
            openInspector({
              tool_name: run.run_id,
              decision: st,
              time: run.started_at || '--',
              runBundle: det,
              arguments: det
            });
          } else {
            showToast('Failed loading run details: HTTP ' + detRes.status);
          }
        });
        container.appendChild(card);
      });
    } catch {
      const errEl = document.createElement('div');
      errEl.className = 'empty-muted';
      errEl.textContent = 'Error loading runs';
      container.appendChild(errEl);
    }
  }

  // Event bindings (no inline onclick)
  if (btnKill) btnKill.addEventListener('click', openKillModal);
  if (btnResume) btnResume.addEventListener('click', resumeSession);
  if (toastClose) toastClose.addEventListener('click', hideToast);
  if (searchBox) searchBox.addEventListener('input', filterLogs);
  if (btnPause) btnPause.addEventListener('click', togglePause);
  if (btnClear) btnClear.addEventListener('click', clearTerminal);
  if (btnRefreshRuns) btnRefreshRuns.addEventListener('click', loadRunsList);

  document.querySelectorAll('.filter-btn[data-filter]').forEach((btn) => {
    btn.addEventListener('click', () => setFilter(btn.dataset.filter || 'ALL', btn));
  });

  const inspectorCloseBtn = document.getElementById('inspector-close-btn');
  const inspectorBackdrop = document.getElementById('inspector-backdrop');
  const copyJsonBtn = document.getElementById('btn-copy-json');
  const modalCancelBtn = document.getElementById('modal-cancel-btn');
  const modalConfirmBtn = document.getElementById('modal-confirm-btn');
  const killModal = document.getElementById('kill-modal');

  if (inspectorCloseBtn) inspectorCloseBtn.addEventListener('click', closeInspector);
  if (inspectorBackdrop) inspectorBackdrop.addEventListener('click', closeInspector);
  if (copyJsonBtn) copyJsonBtn.addEventListener('click', copyInspectorJSON);
  if (modalCancelBtn) modalCancelBtn.addEventListener('click', closeKillModal);
  if (modalConfirmBtn) modalConfirmBtn.addEventListener('click', confirmKill);
  if (killModal) {
    killModal.addEventListener('click', (e) => {
      if (e.target === e.currentTarget) closeKillModal();
    });
  }

  window.addEventListener('keydown', (e) => {
    const drawer = document.getElementById('inspector-drawer');
    if (drawer && drawer.classList.contains('open')) {
      if (e.key === 'Escape') {
        closeInspector();
        return;
      }
      trapTabKey(e, drawer);
      return;
    }

    if (killModal && killModal.classList.contains('open')) {
      if (e.key === 'Escape') {
        closeKillModal();
        return;
      }
      trapTabKey(e, killModal);
      return;
    }

    if ((e.ctrlKey || e.metaKey) && e.shiftKey && (e.key === 'K' || e.key === 'k')) {
      e.preventDefault();
      openKillModal();
      return;
    }

    const activeTag = document.activeElement ? document.activeElement.tagName.toLowerCase() : '';
    const isInteractive = activeTag === 'input' || activeTag === 'textarea' || activeTag === 'button' || activeTag === 'a';
    if (activeTag === 'input' || activeTag === 'textarea') return;

    if (e.key === 'p' || e.key === 'P' || (e.key === ' ' && !isInteractive)) {
      e.preventDefault();
      togglePause();
    } else if (e.key === '/') {
      e.preventDefault();
      if (searchBox) {
        searchBox.focus();
        searchBox.select();
      }
    } else if (e.key === '1' || e.key === '2' || e.key === '3' || e.key === '4') {
      const map = { '1': 'ALL', '2': 'ALLOWED', '3': 'BLOCKED', '4': 'HALTED' };
      const btn = document.querySelector('.filter-btn[data-filter="' + map[e.key] + '"]');
      if (btn) setFilter(map[e.key], btn);
    }
  });

  loadRunsList();
})();
