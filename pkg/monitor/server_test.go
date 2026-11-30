package monitor

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hackathon-raptors/warden/pkg/audit"
	"github.com/hackathon-raptors/warden/pkg/gateway"
	"github.com/hackathon-raptors/warden/pkg/types"
)

func setupTestServer(t *testing.T) (*Server, func()) {
	t.Helper()
	tmpDir, err := os.MkdirTemp("", "warden_monitor_test_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}

	logPath := filepath.Join(tmpDir, "test_audit.jsonl")
	logger, err := audit.NewAuditLogger(logPath)
	if err != nil {
		t.Fatalf("failed to create audit logger: %v", err)
	}

	secret := "test_master_secret_key_12345"
	proxy := gateway.NewGatekeeperProxy(secret, 1000, 300)
	server := NewServer(proxy, logger, nil)

	cleanup := func() {
		_ = os.RemoveAll(tmpDir)
	}

	return server, cleanup
}

func TestMonitorDashboardEndpoint(t *testing.T) {
	server, cleanup := setupTestServer(t)
	defer cleanup()

	handler := server.Handler()
	req := httptest.NewRequest(http.MethodGet, "/monitor", nil)
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", w.Code)
	}

	contentType := w.Header().Get("Content-Type")
	if !strings.Contains(contentType, "text/html") {
		t.Errorf("expected text/html content-type, got %s", contentType)
	}

	body := w.Body.String()
	if !strings.Contains(body, "Warden Monitor") {
		t.Errorf("expected dashboard to contain 'Warden Monitor'")
	}
	csp := w.Header().Get("Content-Security-Policy")
	if strings.Contains(csp, "'unsafe-inline'") {
		t.Errorf("expected strict CSP without 'unsafe-inline', got %q", csp)
	}

	jsReq := httptest.NewRequest(http.MethodGet, "/assets/app.js", nil)
	jsW := httptest.NewRecorder()
	handler.ServeHTTP(jsW, jsReq)
	if jsW.Code != http.StatusOK || !strings.Contains(jsW.Body.String(), "Live Connected") {
		t.Errorf("expected /assets/app.js 200 containing 'Live Connected', got %d", jsW.Code)
	}

	cssReq := httptest.NewRequest(http.MethodGet, "/assets/styles.css", nil)
	cssW := httptest.NewRecorder()
	handler.ServeHTTP(cssW, cssReq)
	if cssW.Code != http.StatusOK || !strings.Contains(cssW.Body.String(), "--bg") {
		t.Errorf("expected /assets/styles.css 200 with CSS tokens, got %d", cssW.Code)
	}
}

func TestKillAndResumeEndpoints(t *testing.T) {
	server, cleanup := setupTestServer(t)
	defer cleanup()

	handler := server.Handler()

	// 1. Unauthenticated kill attempt should fail
	unauthReq := httptest.NewRequest(http.MethodPost, "/api/kill", nil)
	unauthW := httptest.NewRecorder()
	handler.ServeHTTP(unauthW, unauthReq)

	if unauthW.Code != http.StatusUnauthorized {
		t.Errorf("expected status 401 for unauthenticated kill, got %d", unauthW.Code)
	}

	// 2. Lock session, then test authenticated resume
	server.Proxy.StateMachine.TripBreaker("REPETITION_LOOP", "Simulated loop lock")
	if server.Proxy.StateMachine.GetState() != types.StateLocked {
		t.Fatalf("expected LOCKED state before resume, got %v", server.Proxy.StateMachine.GetState())
	}

	resumeReq := httptest.NewRequest(http.MethodPost, "/api/resume", nil)
	resumeReq.Header.Set("Authorization", "Bearer "+server.OperatorToken)
	resumeW := httptest.NewRecorder()
	handler.ServeHTTP(resumeW, resumeReq)

	if resumeW.Code != http.StatusOK {
		t.Errorf("expected status 200 for authenticated resume, got %d: %s", resumeW.Code, resumeW.Body.String())
	}

	var resumeRes map[string]interface{}
	if err := json.Unmarshal(resumeW.Body.Bytes(), &resumeRes); err != nil {
		t.Fatalf("failed to parse resume response JSON: %v", err)
	}
	if resumeRes["state"] != "ACTIVE" && resumeRes["status"] != "ACTIVE" {
		t.Errorf("expected state ACTIVE, got %v", resumeRes)
	}

	// 3. Authenticated kill using OperatorToken (transitions to terminal KILLED state)
	killReq := httptest.NewRequest(http.MethodPost, "/api/kill", nil)
	killReq.Header.Set("Authorization", "Bearer "+server.OperatorToken)
	killW := httptest.NewRecorder()
	handler.ServeHTTP(killW, killReq)

	if killW.Code != http.StatusOK {
		t.Errorf("expected status 200 for authenticated kill, got %d: %s", killW.Code, killW.Body.String())
	}

	var killRes map[string]interface{}
	if err := json.Unmarshal(killW.Body.Bytes(), &killRes); err != nil {
		t.Fatalf("failed to parse kill response JSON: %v", err)
	}
	if killRes["status"] != "TERMINATION_CONFIRMED" {
		t.Errorf("expected status TERMINATION_CONFIRMED, got %v", killRes["status"])
	}
}

func TestRpcEndpoint(t *testing.T) {
	server, cleanup := setupTestServer(t)
	defer cleanup()

	handler := server.Handler()

	// Dispatch valid JSON-RPC request to /rpc
	reqBody := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mock_inbox","arguments":{"action":"list"}}}`
	rpcReq := httptest.NewRequest(http.MethodPost, "/rpc", bytes.NewBufferString(reqBody))
	rpcReq.Header.Set("Content-Type", "application/json")
	rpcW := httptest.NewRecorder()

	handler.ServeHTTP(rpcW, rpcReq)

	if rpcW.Code != http.StatusOK {
		t.Errorf("expected status 200 for /rpc, got %d: %s", rpcW.Code, rpcW.Body.String())
	}

	var rpcRes types.JSONRPCResponse
	if err := json.Unmarshal(rpcW.Body.Bytes(), &rpcRes); err != nil {
		t.Fatalf("failed to parse JSON-RPC response: %v", err)
	}

	if rpcRes.JSONRPC != "2.0" {
		t.Errorf("expected JSON-RPC 2.0, got %s", rpcRes.JSONRPC)
	}
}

func TestSseStreamEndpoint(t *testing.T) {
	server, cleanup := setupTestServer(t)
	defer cleanup()

	handler := server.Handler()

	streamReq := httptest.NewRequest(http.MethodGet, "/api/stream", nil)
	streamReq.Header.Set("Authorization", "Bearer "+server.OperatorToken)
	streamW := httptest.NewRecorder()

	// Run stream in a goroutine because it blocks waiting for events/context cancellation
	ctx, cancel := streamReq.Context(), func() {}
	_ = ctx
	_ = cancel

	done := make(chan bool)
	go func() {
		handler.ServeHTTP(streamW, streamReq)
		done <- true
	}()

	// Broadcast an event to trigger write
	time.Sleep(50 * time.Millisecond)
	server.Broadcast("test_event", `{"data":"ok"}`)
	time.Sleep(50 * time.Millisecond)

	contentType := streamW.Header().Get("Content-Type")
	if !strings.Contains(contentType, "text/event-stream") {
		t.Errorf("expected text/event-stream, got %s", contentType)
	}
}

func TestPrometheusMetricsEndpoint(t *testing.T) {
	server, cleanup := setupTestServer(t)
	defer cleanup()

	handler := server.Handler()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", w.Code)
	}

	body := w.Body.String()
	expectedMetrics := []string{
		"warden_active_state",
		"warden_budget_spent_cents_total",
		"warden_budget_remaining_cents",
		"warden_active_sessions_total",
		"warden_kill_switch_executions_total",
	}

	for _, metric := range expectedMetrics {
		if !strings.Contains(body, metric) {
			t.Errorf("expected metrics to contain %q, but got:\n%s", metric, body)
		}
	}
}
