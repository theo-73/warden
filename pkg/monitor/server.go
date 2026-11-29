package monitor

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/hackathon-raptors/warden/pkg/audit"
	"github.com/hackathon-raptors/warden/pkg/gateway"
	"github.com/hackathon-raptors/warden/pkg/lease"
	"github.com/hackathon-raptors/warden/pkg/sandbox"
	"github.com/hackathon-raptors/warden/pkg/state"
	"github.com/hackathon-raptors/warden/pkg/types"
)

type Server struct {
	Proxy     *gateway.GatekeeperProxy
	Logger    *audit.HashChainedAuditLogger
	Job       *sandbox.JobObject
	clientsMu sync.Mutex
	clients   map[chan string]bool
}

func NewServer(p *gateway.GatekeeperProxy, l *audit.HashChainedAuditLogger, j *sandbox.JobObject) *Server {
	s := &Server{
		Proxy:   p,
		Logger:  l,
		Job:     j,
		clients: make(map[chan string]bool),
	}

	// Listen for proxy state changes and broadcast to SSE
	p.StateMachine.OnChange(func(evt state.StateChangeEvent) {
		b, _ := json.Marshal(evt)
		s.Broadcast("state_change", string(b))
		if l != nil {
			_, _ = l.LogEvent("STATE_TRANSITION", "system", map[string]interface{}{
				"state_from": evt.From,
				"state_to":   evt.To,
				"rationale":  evt.Reason,
			})
		}
	})

	// Listen for tool execution events
	go func() {
		for evt := range p.Events() {
			evt["remaining_budget"] = p.Spend.GetRemaining()
			evt["current_spend"] = p.Spend.GetCurrentSpend()
			b, _ := json.Marshal(evt)
			s.Broadcast("tool_call", string(b))
			if l != nil {
				_, _ = l.LogEvent("TOOL_CALL", "active_lease", evt)
			}
		}
	}()

	return s
}

func (s *Server) Broadcast(eventType string, data string) {
	s.clientsMu.Lock()
	defer s.clientsMu.Unlock()
	msg := fmt.Sprintf("event: %s\ndata: %s\n\n", eventType, data)
	for ch := range s.clients {
		select {
		case ch <- msg:
		default:
		}
	}
}

func (s *Server) Start(port int) error {
	mux := http.NewServeMux()

	// 1. Dashboard UI
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/monitor" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(DashboardHTML))
	})

	// 2. Server-Sent Events (SSE) Stream
	mux.HandleFunc("/api/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("Access-Control-Allow-Origin", "*")

		ch := make(chan string, 16)
		s.clientsMu.Lock()
		s.clients[ch] = true
		s.clientsMu.Unlock()

		defer func() {
			s.clientsMu.Lock()
			delete(s.clients, ch)
			s.clientsMu.Unlock()
		}()

		// Send initial snapshot
		capAnalysis := lease.AnalyzeCapabilityGraph(s.Proxy.GetRegisteredTools())
		snapshotData, _ := json.Marshal(map[string]interface{}{
			"state":                s.Proxy.StateMachine.GetState(),
			"budget_limit":         s.Proxy.Spend.GetLimit(),
			"current_spend":        s.Proxy.Spend.GetCurrentSpend(),
			"remaining_budget":     s.Proxy.Spend.GetRemaining(),
			"capability_score":     capAnalysis.BlastRadiusScore,
			"violates_rule_of_two": capAnalysis.ViolatesRuleOfTwo,
		})
		_, _ = fmt.Fprintf(w, "event: snapshot\ndata: %s\n\n", snapshotData)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}

		ctx := r.Context()
		for {
			select {
			case <-ctx.Done():
				return
			case msg := <-ch:
				_, _ = fmt.Fprint(w, msg)
				if flusher, ok := w.(http.Flusher); ok {
					flusher.Flush()
				}
			}
		}
	})

	// 3. Emergency Kill Switch API
	mux.HandleFunc("/api/kill", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Content-Type", "application/json")

		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}

		var latency time.Duration
		var err error

		if s.Job != nil {
			latency, err = s.Job.Terminate()
		}

		s.Proxy.StateMachine.Kill("Manual emergency kill switch triggered")
		resBytes, _ := json.Marshal(map[string]interface{}{
			"status":     "KILLED",
			"latency_ms": float64(latency.Microseconds()) / 1000.0,
			"error":      fmt.Sprintf("%v", err),
		})
		s.Broadcast("kill_executed", string(resBytes))

		if s.Logger != nil {
			_, _ = s.Logger.LogEvent("KILL_TRIGGERED", "system", map[string]interface{}{
				"decision":   "HALTED",
				"latency_ms": float64(latency.Microseconds()) / 1000.0,
				"rationale":  "Physical kill switch executed",
			})
		}

		_, _ = w.Write(resBytes)
	})

	// 4. Operator Resume API
	mux.HandleFunc("/api/resume", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Content-Type", "application/json")

		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}

		s.Proxy.StateMachine.OwnerResume("Authorized owner resume via Monitor UI")
		resBytes, _ := json.Marshal(map[string]interface{}{
			"success": true,
			"state":   s.Proxy.StateMachine.GetState(),
		})
		_, _ = w.Write(resBytes)
	})

	// 5. JSON-RPC MCP Proxy Endpoint
	mux.HandleFunc("/rpc", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Content-Type", "application/json")

		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}

		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "Bad Request", http.StatusBadRequest)
			return
		}

		var rpcReq types.JSONRPCRequest
		if err := json.Unmarshal(body, &rpcReq); err != nil {
			resp, _ := json.Marshal(types.JSONRPCResponse{
				JSONRPC: "2.0",
				Error:   &types.JSONRPCError{Code: -32700, Message: "Parse error"},
			})
			_, _ = w.Write(resp)
			return
		}

		token := r.Header.Get("Authorization")
		if len(token) > 7 && token[:7] == "Bearer " {
			token = token[7:]
		}
		if token == "" {
			token = r.URL.Query().Get("token")
		}

		resp, _ := s.Proxy.HandleJSONRPC(rpcReq, token)
		respBytes, _ := json.Marshal(resp)
		_, _ = w.Write(respBytes)
	})

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	return http.ListenAndServe(addr, mux)
}

const DashboardHTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Warden v2 - Native Go Security Harness & Monitor</title>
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
    .log-ALLOWED, .log-decision-ALLOWED { color: var(--green); font-weight: 600; min-width: 70px; }
    .log-BLOCKED, .log-decision-BLOCKED { color: var(--crimson); font-weight: 700; min-width: 70px; }
    .log-HALTED, .log-decision-HALTED { color: #ff4444; font-weight: 700; min-width: 70px; }
    .log-INFO, .log-decision-INFO { color: #38bdf8; font-weight: 600; min-width: 70px; }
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
        <h2>Warden v2 Native Go Core</h2>
        <p style="font-size: 12px; color: var(--text-muted);">Win32 Kernel Job Object Harness & MCP Proxy</p>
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
      <div id="state-sub" class="card-sub">All policy checks normal</div>
    </div>
    <div class="card">
      <div class="card-title">Budget Remaining</div>
      <div id="budget-val" class="card-value" style="color: var(--accent);">$10.00</div>
      <div id="budget-sub" class="card-sub">Spent: $0.00 / Limit: $10.00</div>
      <div id="budget-velocity" class="card-sub" style="color: var(--accent); font-weight: 600; margin-top: 2px;">Velocity: $0.00/min</div>
    </div>
    <div class="card">
      <div class="card-title">Rule of Two Score</div>
      <div id="blast-val" class="card-value">30 / 100</div>
      <div id="blast-sub" class="card-sub" style="color: var(--green);">Safe: No toxic combination</div>
    </div>
    <div class="card">
      <div class="card-title">Kernel Kill Latency</div>
      <div id="latency-val" class="card-value" style="color: #a78bfa;">-- ms</div>
      <div class="card-sub">Win32 Job Object Standby</div>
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
        <span class="log-ALLOWED">INFO</span>
        <span class="log-meta">Warden Native Go Gateway online. Win32 Job Object initialized.</span>
      </div>
    </div>
  </div>

  <!-- Kill Modal -->
  <div id="kill-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="kill-title" aria-describedby="kill-desc">
    <div class="modal-box">
      <h3 id="kill-title" style="color: #ef4444; margin-bottom: 8px;">⚠️ Trigger Emergency Kill Switch?</h3>
      <p id="kill-desc" style="font-size: 13px; color: var(--text-muted); margin-bottom: 20px;">
        This will immediately terminate the Win32 Kernel Job Object, abort all in-flight network requests, and permanently lock the session. This cannot be undone.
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
      appendLog(new Date().toLocaleTimeString(), 'KILL_SWITCH', 'HALTED', 'Kernel Job Object terminated in ' + d.latency_ms + 'ms');
    });

    function updateState(state, reason = '') {
      const badge = document.getElementById('state-badge');
      const val = document.getElementById('state-val');
      badge.className = 'badge badge-' + state;
      badge.textContent = state;
      val.textContent = state;
      if (state === 'ACTIVE') val.style.color = 'var(--green)';
      else if (state === 'STALE') val.style.color = 'var(--amber)';
      else if (state === 'LOCKED') val.style.color = 'var(--crimson)';
      else if (state === 'KILLED') { val.style.color = '#ff3344'; btnKill.disabled = true; }

      if (reason) document.getElementById('state-sub').textContent = reason;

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
</html>`
