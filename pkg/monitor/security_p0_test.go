package monitor

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDashboardP0SecurityControls(t *testing.T) {
	server, cleanup := setupTestServer(t)
	defer cleanup()

	handler := server.Handler()

	// 1. HTML must NEVER inject operator or master tokens into JS globals
	dashReq := httptest.NewRequest(http.MethodGet, "/monitor", nil)
	dashW := httptest.NewRecorder()
	handler.ServeHTTP(dashW, dashReq)

	body := dashW.Body.String()
	if strings.Contains(body, "__WARDEN_OPERATOR_TOKEN") || strings.Contains(body, "__WARDEN_SECRET") {
		t.Fatal("P0 regression: HTML leaked token variables into browser JS globals")
	}
	if strings.Contains(body, server.OperatorToken) || strings.Contains(body, server.Proxy.MasterSecret) {
		t.Fatal("P0 regression: OperatorToken or MasterSecret appeared in HTML body")
	}
	if !strings.Contains(dashW.Header().Get("Content-Security-Policy"), "object-src 'none'") {
		t.Fatal("Expected restrictive Content-Security-Policy header")
	}
	// Verify DOM XSS protection: tool badges must use textContent, not innerHTML concatenation
	if strings.Contains(body, "badge.innerHTML") {
		t.Fatal("P0 regression: badge.innerHTML XSS sink still present in DashboardHTML")
	}

	// 2. Query-string token must be rejected
	qReq := httptest.NewRequest(http.MethodPost, "/api/kill?token="+server.OperatorToken, nil)
	qW := httptest.NewRecorder()
	handler.ServeHTTP(qW, qReq)
	if qW.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when passing query-string token to /api/kill, got %d", qW.Code)
	}

	rpcQReq := httptest.NewRequest(http.MethodPost, "/rpc?token=fake", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	rpcQW := httptest.NewRecorder()
	handler.ServeHTTP(rpcQW, rpcQReq)
	if rpcQW.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when passing query-string token to /rpc, got %d", rpcQW.Code)
	}

	// 3. Cross-origin POST kill must be rejected with 403 Forbidden
	corsReq := httptest.NewRequest(http.MethodPost, "/api/kill", nil)
	corsReq.Header.Set("Origin", "https://evil.example.com")
	corsReq.Header.Set("Authorization", "Bearer "+server.OperatorToken)
	corsW := httptest.NewRecorder()
	handler.ServeHTTP(corsW, corsReq)
	if corsW.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin /api/kill, got %d", corsW.Code)
	}

	// 4. Cookie auth without X-Warden-CSRF header must fail
	csrfReq := httptest.NewRequest(http.MethodPost, "/api/kill", nil)
	csrfReq.AddCookie(&http.Cookie{Name: "warden_operator", Value: server.OperatorToken})
	csrfW := httptest.NewRecorder()
	handler.ServeHTTP(csrfW, csrfReq)
	if csrfW.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for cookie auth missing X-Warden-CSRF, got %d", csrfW.Code)
	}

	// 5. Cookie auth WITH valid X-Warden-CSRF succeeds
	okReq := httptest.NewRequest(http.MethodPost, "/api/resume", nil)
	okReq.AddCookie(&http.Cookie{Name: "warden_operator", Value: server.OperatorToken})
	okReq.Header.Set("X-Warden-CSRF", server.CSRFToken)
	okW := httptest.NewRecorder()
	handler.ServeHTTP(okW, okReq)
	if okW.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid cookie + CSRF, got %d: %s", okW.Code, okW.Body.String())
	}

	// 6. Oversized >1 MiB /rpc body must be rejected (413)
	bigPayload := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"pad":"` + strings.Repeat("a", 1100*1024) + `"}}`
	bigReq := httptest.NewRequest(http.MethodPost, "/rpc", bytes.NewBufferString(bigPayload))
	bigW := httptest.NewRecorder()
	handler.ServeHTTP(bigW, bigReq)
	if bigW.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized /rpc body, got %d", bigW.Code)
	}

	// 7. Duplicate JSON keys must be rejected (-32700)
	dupReq := httptest.NewRequest(http.MethodPost, "/rpc", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/list"}`))
	dupW := httptest.NewRecorder()
	handler.ServeHTTP(dupW, dupReq)
	if !strings.Contains(dupW.Body.String(), "-32700") {
		t.Fatalf("expected -32700 parse/safety error on duplicate JSON keys, got: %s", dupW.Body.String())
	}

	// 8. /api/runs requires authentication and blocks path traversal
	runsUnauth := httptest.NewRequest(http.MethodGet, "/api/runs", nil)
	runsUnauthW := httptest.NewRecorder()
	handler.ServeHTTP(runsUnauthW, runsUnauth)
	if runsUnauthW.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /api/runs, got %d", runsUnauthW.Code)
	}

	travReq := httptest.NewRequest(http.MethodGet, "/api/runs/..%2Fetc", nil)
	travReq.Header.Set("Authorization", "Bearer "+server.OperatorToken)
	travW := httptest.NewRecorder()
	handler.ServeHTTP(travW, travReq)
	if travW.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on /api/runs traversal attempt, got %d", travW.Code)
	}

	// 9. /mcp Streamable HTTP POST serves tools/list
	mcpReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":7,"method":"tools/list"}`))
	mcpW := httptest.NewRecorder()
	handler.ServeHTTP(mcpW, mcpReq)
	if mcpW.Code != http.StatusOK || !strings.Contains(mcpW.Body.String(), `"mock_billing"`) {
		t.Fatalf("expected 200 and tool definitions on POST /mcp, got %d: %s", mcpW.Code, mcpW.Body.String())
	}

	// 10. Killed state cannot be resumed via /api/resume (must return 400)
	killReq := httptest.NewRequest(http.MethodPost, "/api/kill", nil)
	killReq.Header.Set("Authorization", "Bearer "+server.OperatorToken)
	killW := httptest.NewRecorder()
	handler.ServeHTTP(killW, killReq)
	if killW.Code != http.StatusOK {
		t.Fatalf("expected 200 on authenticated /api/kill, got %d", killW.Code)
	}

	resAfterKill := httptest.NewRequest(http.MethodPost, "/api/resume", nil)
	resAfterKill.Header.Set("Authorization", "Bearer "+server.OperatorToken)
	resAfterKillW := httptest.NewRecorder()
	handler.ServeHTTP(resAfterKillW, resAfterKill)
	if resAfterKillW.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on /api/resume when state is KILLED, got %d: %s", resAfterKillW.Code, resAfterKillW.Body.String())
	}
}
