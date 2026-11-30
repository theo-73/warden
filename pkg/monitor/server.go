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
	"path/filepath"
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
	CSRFToken          string
	RunID              string
	RunsDir            string
	AuditPath          string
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

	c := make([]byte, 16)
	_, _ = rand.Read(c)
	csrfToken := hex.EncodeToString(c)

	r := make([]byte, 12)
	_, _ = rand.Read(r)
	runID := "run_" + hex.EncodeToString(r)

	s := &Server{
		Proxy:             p,
		Logger:            l,
		Job:               j,
		OperatorToken:     operatorToken,
		CSRFToken:         csrfToken,
		RunID:             runID,
		RunsDir:           "runs",
		AuditPath:         "warden_audit.jsonl",
		clients:           make(map[chan string]bool),
		mcpSessions:       make(map[string]chan string),
		totalToolCalls:    make(map[string]map[string]int64),
		totalBreakerTrips: make(map[string]int64),
	}

	// Listen for proxy state changes and broadcast to SSE
	p.StateMachine.OnChange(func(evt state.StateChangeEvent) {
		if evt.To == types.StateLocked && evt.Reason != "" {
			s.metricsMu.Lock()
			s.totalBreakerTrips[evt.Reason]++
			s.metricsMu.Unlock()
		}
		evtBytes, _ := json.Marshal(evt)
		s.Broadcast("state_change", string(evtBytes))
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
			evtBytes, _ := json.Marshal(evt)
			s.Broadcast("tool_call", string(evtBytes))
			if l != nil {
				_, _ = l.LogEvent("TOOL_CALL", "active_lease", evt)
			}
		}
	}()

	return s
}

func (s *Server) SetPaths(runsDir, auditPath string) {
	if runsDir != "" {
		s.RunsDir = runsDir
	}
	if auditPath != "" {
		s.AuditPath = auditPath
	}
}

// BroadcastInvestigationEvent pushes live v2 investigation events to connected Monitor UI clients.
func (s *Server) BroadcastInvestigationEvent(eventType string, payload map[string]interface{}) {
	out := make(map[string]interface{}, len(payload)+1)
	for k, v := range payload {
		out[k] = v
	}
	out["event_type"] = eventType
	b, err := json.Marshal(out)
	if err == nil {
		s.Broadcast("investigation_event", string(b))
	}
}

func (s *Server) isLocalOrigin(origin string) bool {
	if origin == "" {
		return false
	}
	return origin == "http://127.0.0.1" || origin == "http://localhost" ||
		strings.HasPrefix(origin, "http://127.0.0.1:") || strings.HasPrefix(origin, "http://localhost:")
}

func (s *Server) checkOriginAllowed(r *http.Request) bool {
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin != "" && !s.isLocalOrigin(origin) {
		return false
	}
	return true
}

func (s *Server) checkAuth(r *http.Request) bool {
	// Reject query-string tokens strictly
	if r.URL.Query().Get("token") != "" {
		return false
	}
	token := r.Header.Get("Authorization")
	if len(token) > 7 && strings.EqualFold(token[:7], "Bearer ") {
		token = strings.TrimSpace(token[7:])
		matchOp := subtle.ConstantTimeCompare([]byte(token), []byte(s.OperatorToken)) == 1
		matchMaster := subtle.ConstantTimeCompare([]byte(token), []byte(s.Proxy.MasterSecret)) == 1
		return matchOp || matchMaster
	}

	cookie, err := r.Cookie("warden_operator")
	if err != nil || cookie.Value == "" {
		return false
	}
	matchOp := subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(s.OperatorToken)) == 1
	if !matchOp {
		return false
	}
	// Require CSRF header on cookie-authenticated state-changing requests
	if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete {
		csrfHdr := r.Header.Get("X-Warden-CSRF")
		if csrfHdr == "" || subtle.ConstantTimeCompare([]byte(csrfHdr), []byte(s.CSRFToken)) != 1 {
			return false
		}
	}
	return true
}

func (s *Server) setCORS(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if s.isLocalOrigin(origin) {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Vary", "Origin")
	}
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Warden-CSRF, X-Warden-Lease, Mcp-Session-Id")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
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

	// Static dashboard assets (strict CSP: zero unsafe-inline)
	mux.HandleFunc("/assets/styles.css", func(w http.ResponseWriter, r *http.Request) {
		s.setCORS(w, r)
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store, max-age=0")
		_, _ = w.Write([]byte(dashboardStylesCSS))
	})

	mux.HandleFunc("/assets/app.js", func(w http.ResponseWriter, r *http.Request) {
		s.setCORS(w, r)
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store, max-age=0")
		_, _ = w.Write([]byte(dashboardAppJS))
	})

	// 1. Dashboard UI (HttpOnly session cookie + non-secret CSRF token; NEVER inject secrets into JS)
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
		http.SetCookie(w, &http.Cookie{
			Name:     "warden_csrf",
			Value:    s.CSRFToken,
			Path:     "/",
			HttpOnly: false,
			SameSite: http.SameSiteStrictMode,
		})

		_, _ = w.Write([]byte(dashboardIndexHTML))
	})

	// 2. Server-Sent Events (SSE) Stream with ResponseController deadline clearing & keepalive pings
	mux.HandleFunc("/api/stream", func(w http.ResponseWriter, r *http.Request) {
		s.setCORS(w, r)
		if !s.checkAuth(r) {
			http.Error(w, `{"error":"Unauthorized: valid operator token or session required"}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")

		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Time{})

		ch := make(chan string, 32)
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
		_ = rc.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := fmt.Fprintf(w, "event: snapshot\ndata: %s\n\n", snapshotData); err != nil {
			return
		}
		if err := rc.Flush(); err != nil {
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
		}

		heartbeat := time.NewTicker(15 * time.Second)
		defer heartbeat.Stop()

		ctx := r.Context()
		for {
			select {
			case <-ctx.Done():
				return
			case <-heartbeat.C:
				_ = rc.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if _, err := fmt.Fprint(w, ":ping\n\n"); err != nil {
					return
				}
				if err := rc.Flush(); err != nil {
					if flusher, ok := w.(http.Flusher); ok {
						flusher.Flush()
					}
				}
			case msg := <-ch:
				_ = rc.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if _, err := fmt.Fprint(w, msg); err != nil {
					return
				}
				if err := rc.Flush(); err != nil {
					if flusher, ok := w.(http.Flusher); ok {
						flusher.Flush()
					}
				}
			}
		}
	})

	// 3. Emergency Kill Switch API (Protected by operator token or master secret)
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
		if !s.checkOriginAllowed(r) {
			http.Error(w, `{"error":"Forbidden: cross-origin state change rejected"}`, http.StatusForbidden)
			return
		}
		if !s.checkAuth(r) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"Unauthorized: valid master secret required"}`))
			return
		}

		var latency time.Duration
		var err error
		confirmed := true

		if s.Job != nil {
			latency, confirmed, err = s.Job.TerminateVerified()
		}

		trackedKilled, trackedLatency := sandbox.TerminateAllTrackedWorkers()
		if s.Job == nil && trackedKilled > 0 {
			latency = trackedLatency
		}

		s.metricsMu.Lock()
		s.killSwitchExecuted++
		s.metricsMu.Unlock()

		s.Proxy.StateMachine.Kill("Manual emergency kill switch triggered")
		killStatus := "TERMINATION_CONFIRMED"
		if !confirmed || err != nil {
			killStatus = "TERMINATION_UNCONFIRMED"
		}
		resMap := map[string]interface{}{
			"status":                killStatus,
			"termination_confirmed": confirmed,
			"latency_ms":            float64(latency.Microseconds()) / 1000.0,
		}
		if err != nil {
			resMap["error"] = "process termination encountered an OS error"
		}
		resBytes, _ := json.Marshal(resMap)
		s.Broadcast("kill_executed", string(resBytes))

		if s.Logger != nil {
			_, _ = s.Logger.LogEvent("KILL_TRIGGERED", "system", map[string]interface{}{
				"decision":              "HALTED",
				"kill_status":           killStatus,
				"termination_confirmed": confirmed,
				"latency_ms":            float64(latency.Microseconds()) / 1000.0,
				"rationale":             "Physical kill switch executed",
			})
		}

		_, _ = w.Write(resBytes)
	})

	// 3b. Run Identity Endpoint (authenticated local process check)
	mux.HandleFunc("/api/identity", func(w http.ResponseWriter, r *http.Request) {
		s.setCORS(w, r)
		w.Header().Set("Content-Type", "application/json")
		if !s.checkAuth(r) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"Unauthorized"}`))
			return
		}
		b, _ := json.Marshal(map[string]interface{}{
			"service": "warden-go-authority",
			"run_id":  s.RunID,
		})
		_, _ = w.Write(b)
	})

	// 4. Operator Resume API (Rejects terminal KILLED state with 400 Bad Request)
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
		if !s.checkOriginAllowed(r) {
			http.Error(w, `{"error":"Forbidden: cross-origin state change rejected"}`, http.StatusForbidden)
			return
		}
		if !s.checkAuth(r) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"Unauthorized: valid master secret required"}`))
			return
		}

		if err := s.Proxy.StateMachine.OwnerResume("Authorized owner resume via Monitor UI"); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			resBytes, _ := json.Marshal(map[string]interface{}{
				"success": false,
				"state":   s.Proxy.StateMachine.GetState(),
				"error":   err.Error(),
			})
			_, _ = w.Write(resBytes)
			return
		}

		resBytes, _ := json.Marshal(map[string]interface{}{
			"success": true,
			"state":   s.Proxy.StateMachine.GetState(),
		})
		_, _ = w.Write(resBytes)
	})

	// 5. Audit Log Export API (Supports optional ?run_id=<id> or configured AuditPath)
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

		targetPath := s.AuditPath
		if targetPath == "" {
			targetPath = "warden_audit.jsonl"
		}
		dlName := "warden_audit.jsonl"
		if runID := r.URL.Query().Get("run_id"); runID != "" {
			if strings.Contains(runID, "..") || strings.Contains(runID, "/") || strings.Contains(runID, "\\") {
				http.Error(w, `{"error":"Invalid run_id"}`, http.StatusBadRequest)
				return
			}
			runsDir := s.RunsDir
			if runsDir == "" {
				runsDir = "runs"
			}
			targetPath = filepath.Join(runsDir, runID, "audit.jsonl")
			dlName = runID + "_audit.jsonl"
		}

		data, err := os.ReadFile(targetPath)
		if err != nil {
			http.Error(w, `{"error":"Audit log not found"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/x-jsonlines")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, dlName))
		_, _ = w.Write(data)
	})

	// 6. JSON-RPC MCP Proxy Endpoint
	mux.HandleFunc("/rpc", func(w http.ResponseWriter, r *http.Request) {
		s.handleMCPPost(w, r, false)
	})

	// 6b. Unified Streamable HTTP MCP Endpoint (POST + GET)
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			s.setCORS(w, r)
			http.Error(w, `{"error":"Use POST /mcp for Streamable HTTP MCP requests or /mcp/sse for legacy SSE"}`, http.StatusMethodNotAllowed)
			return
		}
		s.handleMCPPost(w, r, false)
	})

	// 7. Legacy MCP SSE Transport Endpoint
	mux.HandleFunc("/mcp/sse", func(w http.ResponseWriter, r *http.Request) {
		s.setCORS(w, r)
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")

		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Time{})

		b := make([]byte, 16)
		_, _ = rand.Read(b)
		sessionID := hex.EncodeToString(b)

		_ = rc.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := fmt.Fprintf(w, "event: endpoint\ndata: /mcp/messages?sessionId=%s\n\n", sessionID); err != nil {
			return
		}
		if err := rc.Flush(); err != nil {
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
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

		heartbeat := time.NewTicker(15 * time.Second)
		defer heartbeat.Stop()

		ctx := r.Context()
		for {
			select {
			case <-ctx.Done():
				return
			case <-heartbeat.C:
				_ = rc.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if _, err := fmt.Fprint(w, ":ping\n\n"); err != nil {
					return
				}
				if err := rc.Flush(); err != nil {
					if flusher, ok := w.(http.Flusher); ok {
						flusher.Flush()
					}
				}
			case msg := <-msgCh:
				_ = rc.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if _, err := fmt.Fprintf(w, "event: message\ndata: %s\n\n", msg); err != nil {
					return
				}
				if err := rc.Flush(); err != nil {
					if flusher, ok := w.(http.Flusher); ok {
						flusher.Flush()
					}
				}
			}
		}
	})

	// 8. Legacy MCP Messages Endpoint
	mux.HandleFunc("/mcp/messages", func(w http.ResponseWriter, r *http.Request) {
		s.handleMCPPost(w, r, true)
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

	// 10. Authenticated Investigation Runs & Evidence API
	mux.HandleFunc("/api/runs", func(w http.ResponseWriter, r *http.Request) {
		s.setCORS(w, r)
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		if !s.checkAuth(r) {
			http.Error(w, `{"error":"Unauthorized"}`, http.StatusUnauthorized)
			return
		}
		runsDir := s.RunsDir
		if runsDir == "" {
			runsDir = "runs"
		}
		entries, err := os.ReadDir(runsDir)
		if err != nil {
			_, _ = w.Write([]byte(`{"runs":[]}`))
			return
		}
		runs := make([]map[string]interface{}, 0)
		for _, ent := range entries {
			if !ent.IsDir() {
				continue
			}
			mBytes, mErr := os.ReadFile(filepath.Join(runsDir, ent.Name(), "manifest.json"))
			if mErr != nil {
				continue
			}
			var m map[string]interface{}
			if json.Unmarshal(mBytes, &m) == nil {
				runs = append(runs, m)
			}
		}
		out, _ := json.Marshal(map[string]interface{}{"runs": runs})
		_, _ = w.Write(out)
	})

	mux.HandleFunc("/api/runs/", func(w http.ResponseWriter, r *http.Request) {
		s.setCORS(w, r)
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		if !s.checkAuth(r) {
			http.Error(w, `{"error":"Unauthorized"}`, http.StatusUnauthorized)
			return
		}
		runID := strings.TrimPrefix(r.URL.Path, "/api/runs/")
		if runID == "" || strings.Contains(runID, "..") || strings.Contains(runID, "/") || strings.Contains(runID, "\\") {
			http.Error(w, `{"error":"Invalid run_id"}`, http.StatusBadRequest)
			return
		}
		runsDir := s.RunsDir
		if runsDir == "" {
			runsDir = "runs"
		}
		runDir := filepath.Join(runsDir, runID)
		if _, err := os.Stat(runDir); err != nil {
			http.Error(w, `{"error":"Run not found"}`, http.StatusNotFound)
			return
		}
		bundle := map[string]interface{}{"run_id": runID}
		for _, fname := range []string{"manifest.json", "report.json", "verification.json", "audit.checkpoint.json"} {
			if b, err := os.ReadFile(filepath.Join(runDir, fname)); err == nil {
				var obj interface{}
				if json.Unmarshal(b, &obj) == nil {
					key := strings.TrimSuffix(fname, ".json")
					bundle[key] = obj
				}
			}
		}
		if evFiles, err := filepath.Glob(filepath.Join(runDir, "evidence", "ev_*.json")); err == nil {
			evList := make([]interface{}, 0, len(evFiles))
			for _, f := range evFiles {
				if b, err := os.ReadFile(f); err == nil {
					var evObj interface{}
					if json.Unmarshal(b, &evObj) == nil {
						evList = append(evList, evObj)
					}
				}
			}
			bundle["evidence"] = evList
		}
		out, _ := json.Marshal(bundle)
		_, _ = w.Write(out)
	})

	return mux
}

func (s *Server) handleMCPPost(w http.ResponseWriter, r *http.Request, allowSSESession bool) {
	s.setCORS(w, r)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.checkOriginAllowed(r) {
		http.Error(w, `{"error":"Forbidden: cross-origin MCP request rejected"}`, http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		resp, _ := json.Marshal(types.JSONRPCResponse{
			JSONRPC: "2.0",
			Error:   &types.JSONRPCError{Code: -32700, Message: "Request body exceeds 1 MiB limit"},
		})
		_, _ = w.Write(resp)
		return
	}

	if err := lease.ValidateJSONSafety(body, 32); err != nil {
		resp, _ := json.Marshal(types.JSONRPCResponse{
			JSONRPC: "2.0",
			Error:   &types.JSONRPCError{Code: -32700, Message: "Invalid JSON payload"},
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

	if r.URL.Query().Get("token") != "" {
		w.WriteHeader(http.StatusUnauthorized)
		resp, _ := json.Marshal(types.JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      rpcReq.ID,
			Error:   &types.JSONRPCError{Code: -32002, Message: "Query-string tokens are prohibited"},
		})
		_, _ = w.Write(resp)
		return
	}

	token := r.Header.Get("X-Warden-Lease")
	if token == "" {
		authHdr := r.Header.Get("Authorization")
		if len(authHdr) > 7 && strings.EqualFold(authHdr[:7], "Bearer ") {
			token = strings.TrimSpace(authHdr[7:])
		}
	}

	resp, _ := s.Proxy.HandleJSONRPC(rpcReq, token)
	if resp == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	respBytes, _ := json.Marshal(resp)
	if allowSSESession {
		if sessionID := r.URL.Query().Get("sessionId"); sessionID != "" {
			s.mcpSessionsMu.Lock()
			ch, ok := s.mcpSessions[sessionID]
			s.mcpSessionsMu.Unlock()
			if ok {
				select {
				case ch <- string(respBytes):
				default:
				}
				w.WriteHeader(http.StatusAccepted)
				_, _ = w.Write(respBytes)
				return
			}
		}
	}
	_, _ = w.Write(respBytes)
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
