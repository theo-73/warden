package monitor

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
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
	Proxy              *gateway.GatekeeperProxy
	Logger             *audit.HashChainedAuditLogger
	Job                *sandbox.JobObject
	OperatorToken      string
	clientsMu          sync.Mutex
	clients            map[chan string]bool
	mcpSessionsMu      sync.Mutex
	mcpSessions        map[string]chan string
	metricsMu          sync.Mutex
	totalToolCalls     map[string]map[string]int64
	totalBreakerTrips  map[string]int64
	killSwitchExecuted int64
}

func NewServer(p *gateway.GatekeeperProxy, l *audit.HashChainedAuditLogger, j *sandbox.JobObject) *Server {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	operatorToken := hex.EncodeToString(b)

	s := &Server{
		Proxy:              p,
		Logger:             l,
		Job:                j,
		OperatorToken:      operatorToken,
		clients:            make(map[chan string]bool),
		mcpSessions:        make(map[string]chan string),
		totalToolCalls:     make(map[string]map[string]int64),
		totalBreakerTrips:  make(map[string]int64),
	}

	// Listen for proxy state changes and broadcast to SSE
	p.StateMachine.OnChange(func(evt state.StateChangeEvent) {
		if evt.To == types.StateLocked && evt.Reason != "" {
			s.metricsMu.Lock()
			s.totalBreakerTrips[evt.Reason]++
			s.metricsMu.Unlock()
		}
		b, _ := json.Marshal(evt)
		s.Broadcast("state_change", string(b))
		if l != nil {
			decision := "ALLOWED"
			if evt.To == types.StateLocked || evt.To == types.StateKilled {
				decision = "HALTED"
			}
			_, _ = l.LogEvent("STATE_TRANSITION", "system", map[string]interface{}{
				"state_from": evt.From,
				"state_to":   evt.To,
				"decision":   decision,
				"rationale":  evt.Reason,
			})
		}
	})

	// Listen for tool execution events
	go func() {
		for evt := range p.Events() {
			toolName, _ := evt["tool_name"].(string)
			decision, _ := evt["decision"].(string)
			if toolName != "" && decision != "" {
				s.metricsMu.Lock()
				if _, ok := s.totalToolCalls[toolName]; !ok {
					s.totalToolCalls[toolName] = make(map[string]int64)
				}
				s.totalToolCalls[toolName][decision]++
				s.metricsMu.Unlock()
			}
			evt["remaining_budget"] = p.Spend.GetRemaining()
			evt["current_spend"] = p.Spend.GetCurrentSpend()
			capAnalysis := lease.AnalyzeCapabilityGraph(p.GetRegisteredTools())
			evt["capability_score"] = capAnalysis.BlastRadiusScore
			evt["violates_rule_of_two"] = capAnalysis.ViolatesRuleOfTwo
			b, _ := json.Marshal(evt)
			s.Broadcast("tool_call", string(b))
			if l != nil {
				_, _ = l.LogEvent("TOOL_CALL", "active_lease", evt)
			}
		}
	}()

	return s
}

func (s *Server) checkAuth(r *http.Request) bool {
	token := r.Header.Get("Authorization")
	if len(token) > 7 && strings.EqualFold(token[:7], "Bearer ") {
		token = strings.TrimSpace(token[7:])
	}
	if token == "" {
		if cookie, err := r.Cookie("warden_operator"); err == nil {
			token = cookie.Value
		}
	}
	if token == "" {
		return false
	}
	matchOp := subtle.ConstantTimeCompare([]byte(token), []byte(s.OperatorToken)) == 1
	matchMaster := subtle.ConstantTimeCompare([]byte(token), []byte(s.Proxy.MasterSecret)) == 1
	return matchOp || matchMaster
}

func (s *Server) setCORS(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin != "" && (origin == "http://127.0.0.1" || origin == "http://localhost" || strings.HasPrefix(origin, "http://127.0.0.1:") || strings.HasPrefix(origin, "http://localhost:")) {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Vary", "Origin")
	}
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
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

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// 1. Dashboard UI (Inject ephemeral operator token, NEVER the root master secret)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/monitor" {
			http.NotFound(w, r)
			return
		}
		s.setCORS(w, r)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store, max-age=0")
		http.SetCookie(w, &http.Cookie{
			Name:     "warden_operator",
			Value:    s.OperatorToken,
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
		})

		injected := strings.Replace(
			DashboardHTML,
			"</head>",
			fmt.Sprintf("<script>window.__WARDEN_OPERATOR_TOKEN = %q; window.__WARDEN_SECRET = %q;</script></head>", s.OperatorToken, s.OperatorToken),
			1,
		)
		_, _ = w.Write([]byte(injected))
	})

	// 2. Server-Sent Events (SSE) Stream
	mux.HandleFunc("/api/stream", func(w http.ResponseWriter, r *http.Request) {
		s.setCORS(w, r)
		if !s.checkAuth(r) {
			http.Error(w, `{"error":"Unauthorized: valid operator token or session required"}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")

		ch := make(chan string, 16)
		s.clientsMu.Lock()
		s.clients[ch] = true
		s.clientsMu.Unlock()

		defer func() {
			s.clientsMu.Lock()
			delete(s.clients, ch)
			s.clientsMu.Unlock()
		}()

		// Send initial snapshot with tools list
		tools := s.Proxy.GetRegisteredTools()
		toolNames := make([]string, 0, len(tools))
		for _, t := range tools {
			toolNames = append(toolNames, t.Name)
		}

		capAnalysis := lease.AnalyzeCapabilityGraph(tools)
		snapshotData, _ := json.Marshal(map[string]interface{}{
			"state":                s.Proxy.StateMachine.GetState(),
			"budget_limit":         s.Proxy.Spend.GetLimit(),
			"current_spend":        s.Proxy.Spend.GetCurrentSpend(),
			"remaining_budget":     s.Proxy.Spend.GetRemaining(),
			"capability_score":     capAnalysis.BlastRadiusScore,
			"violates_rule_of_two": capAnalysis.ViolatesRuleOfTwo,
			"tools":                toolNames,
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

	// 3. Emergency Kill Switch API (Protected by Master Secret)
	mux.HandleFunc("/api/kill", func(w http.ResponseWriter, r *http.Request) {
		s.setCORS(w, r)
		w.Header().Set("Content-Type", "application/json")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}

		if !s.checkAuth(r) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"Unauthorized: valid master secret required"}`))
			return
		}

		var latency time.Duration
		var err error

		if s.Job != nil {
			latency, err = s.Job.Terminate()
		}

		// Also terminate any persisted out-of-process workers
		trackedKilled, trackedLatency := sandbox.TerminateAllTrackedWorkers()
		if s.Job == nil && trackedKilled > 0 {
			latency = trackedLatency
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

	// 4. Operator Resume API (Protected by Master Secret)
	mux.HandleFunc("/api/resume", func(w http.ResponseWriter, r *http.Request) {
		s.setCORS(w, r)
		w.Header().Set("Content-Type", "application/json")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}

		if !s.checkAuth(r) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"Unauthorized: valid master secret required"}`))
			return
		}

		s.Proxy.StateMachine.OwnerResume("Authorized owner resume via Monitor UI")
		resBytes, _ := json.Marshal(map[string]interface{}{
			"success": true,
			"state":   s.Proxy.StateMachine.GetState(),
		})
		_, _ = w.Write(resBytes)
	})

	// 5. Audit Log Export API
	mux.HandleFunc("/api/audit/export", func(w http.ResponseWriter, r *http.Request) {
		s.setCORS(w, r)
		if r.Method != http.MethodGet {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		if !s.checkAuth(r) {
			http.Error(w, `{"error":"Unauthorized: operator authorization required"}`, http.StatusUnauthorized)
			return
		}
		data, err := os.ReadFile("warden_audit.jsonl")
		if err != nil {
			http.Error(w, `{"error":"Audit log not found"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/x-jsonlines")
		w.Header().Set("Content-Disposition", `attachment; filename="warden_audit.jsonl"`)
		_, _ = w.Write(data)
	})

	// 6. JSON-RPC MCP Proxy Endpoint
	mux.HandleFunc("/rpc", func(w http.ResponseWriter, r *http.Request) {
		s.setCORS(w, r)
		w.Header().Set("Content-Type", "application/json")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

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
		if len(token) > 7 && strings.EqualFold(token[:7], "Bearer ") {
			token = strings.TrimSpace(token[7:])
		}
		if token == "" {
			token = r.URL.Query().Get("token")
		}

		resp, _ := s.Proxy.HandleJSONRPC(rpcReq, token)
		respBytes, _ := json.Marshal(resp)
		_, _ = w.Write(respBytes)
	})

	// 7. Standard MCP SSE Transport Endpoint
	mux.HandleFunc("/mcp/sse", func(w http.ResponseWriter, r *http.Request) {
		s.setCORS(w, r)
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")

		b := make([]byte, 16)
		_, _ = rand.Read(b)
		sessionID := hex.EncodeToString(b)

		fmt.Fprintf(w, "event: endpoint\ndata: /mcp/messages?sessionId=%s\n\n", sessionID)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}

		msgCh := make(chan string, 32)
		s.mcpSessionsMu.Lock()
		s.mcpSessions[sessionID] = msgCh
		s.mcpSessionsMu.Unlock()

		defer func() {
			s.mcpSessionsMu.Lock()
			delete(s.mcpSessions, sessionID)
			s.mcpSessionsMu.Unlock()
		}()

		ctx := r.Context()
		for {
			select {
			case <-ctx.Done():
				return
			case msg := <-msgCh:
				_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", msg)
				if flusher, ok := w.(http.Flusher); ok {
					flusher.Flush()
				}
			}
		}
	})

	// 8. Standard MCP Messages Endpoint
	mux.HandleFunc("/mcp/messages", func(w http.ResponseWriter, r *http.Request) {
		s.setCORS(w, r)
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")

		body, err := io.ReadAll(r.Body)
		if err != nil {
			resp, _ := json.Marshal(types.JSONRPCResponse{
				JSONRPC: "2.0",
				Error:   &types.JSONRPCError{Code: -32700, Message: "Parse error"},
			})
			_, _ = w.Write(resp)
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
		if len(token) > 7 && strings.EqualFold(token[:7], "Bearer ") {
			token = strings.TrimSpace(token[7:])
		}
		if token == "" {
			token = r.URL.Query().Get("token")
		}

		resp, _ := s.Proxy.HandleJSONRPC(rpcReq, token)
		if resp != nil {
			respBytes, _ := json.Marshal(resp)
			sessionID := r.URL.Query().Get("sessionId")
			if sessionID != "" {
				s.mcpSessionsMu.Lock()
				ch, ok := s.mcpSessions[sessionID]
				s.mcpSessionsMu.Unlock()
				if ok {
					select {
					case ch <- string(respBytes):
					default:
					}
				}
			}
			_, _ = w.Write(respBytes)
		} else {
			w.WriteHeader(http.StatusAccepted)
		}
	})

		// 9. Standard Prometheus Metrics Endpoint
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		s.setCORS(w, r)
		if r.Method != http.MethodGet {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")

		var b strings.Builder
		fmt.Fprintf(&b, "# HELP warden_active_state Current gateway state (1 if active, 0 otherwise)\n")
		fmt.Fprintf(&b, "# TYPE warden_active_state gauge\n")
		st := s.Proxy.StateMachine.GetState()
		for _, stateName := range []types.WardenState{types.StateActive, types.StateStale, types.StateLocked, types.StateKilled} {
			val := 0
			if st == stateName {
				val = 1
			}
			fmt.Fprintf(&b, "warden_active_state{state=\"%s\"} %d\n", stateName, val)
		}

		fmt.Fprintf(&b, "\n# HELP warden_budget_spent_cents_total Total budget spent in cents\n")
		fmt.Fprintf(&b, "# TYPE warden_budget_spent_cents_total counter\n")
		fmt.Fprintf(&b, "warden_budget_spent_cents_total %d\n", s.Proxy.Spend.GetCurrentSpend())

		fmt.Fprintf(&b, "\n# HELP warden_budget_remaining_cents Total budget remaining in cents\n")
		fmt.Fprintf(&b, "# TYPE warden_budget_remaining_cents gauge\n")
		fmt.Fprintf(&b, "warden_budget_remaining_cents %d\n", s.Proxy.Spend.GetRemaining())

		fmt.Fprintf(&b, "\n# HELP warden_active_sessions_total Active capability lease sessions\n")
		fmt.Fprintf(&b, "# TYPE warden_active_sessions_total gauge\n")
		fmt.Fprintf(&b, "warden_active_sessions_total %d\n", s.Proxy.GetActiveSessionsCount())

		s.metricsMu.Lock()
		fmt.Fprintf(&b, "\n# HELP warden_tool_calls_total Total tool calls intercepted by decision\n")
		fmt.Fprintf(&b, "# TYPE warden_tool_calls_total counter\n")
		for tool, decisions := range s.totalToolCalls {
			for decision, count := range decisions {
				fmt.Fprintf(&b, "warden_tool_calls_total{tool=\"%s\",decision=\"%s\"} %d\n", tool, decision, count)
			}
		}

		fmt.Fprintf(&b, "\n# HELP warden_breaker_trips_total Total circuit breaker trips\n")
		fmt.Fprintf(&b, "# TYPE warden_breaker_trips_total counter\n")
		for breaker, count := range s.totalBreakerTrips {
			fmt.Fprintf(&b, "warden_breaker_trips_total{breaker=\"%s\"} %d\n", breaker, count)
		}

		fmt.Fprintf(&b, "\n# HELP warden_kill_switch_executions_total Kill switch executions\n")
		fmt.Fprintf(&b, "# TYPE warden_kill_switch_executions_total counter\n")
		fmt.Fprintf(&b, "warden_kill_switch_executions_total %d\n", s.killSwitchExecuted)
		s.metricsMu.Unlock()

		_, _ = w.Write([]byte(b.String()))
	})

	return mux
}

func (s *Server) Start(port int) error {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	server := &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return server.ListenAndServe()
}

const DashboardHTML = `<!DOCTYPE html>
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
</html>`
