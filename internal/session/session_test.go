package session

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hackathon-raptors/warden/internal/config"
	"github.com/hackathon-raptors/warden/internal/connectors"
	"github.com/hackathon-raptors/warden/internal/evidence"
)

func TestRunSessionScopeEnforcedAndCrossRunReplayRejected(t *testing.T) {
	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"service_name":"checkout"},"values":[[1796040000,"3.25"]]}]}}`))
	}))
	defer promSrv.Close()

	cfgPath := filepath.Join("..", "..", "configs", "warden.example.yaml")
	bundle, err := config.LoadAndValidate(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	tmpRuns := t.TempDir()
	bundle.Config.Storage.RunsDirectory = tmpRuns
	bundle.Config.Connectors.Prometheus.BaseURL = promSrv.URL

	alert := AlertInput{
		IncidentID:  "inc_1",
		Environment: "demo",
		Service:     "checkout",
		Severity:    "high",
		Symptom:     "latency spike",
		StartedAt:   "2026-11-30T11:55:00Z",
		DetectedAt:  "2026-11-30T12:00:00Z",
	}

	sess, err := NewRunSession(bundle, alert, 30*time.Minute, "session_master_secret_123456", connectors.NewManager(bundle.Config, bundle.BaseDir))
	if err != nil {
		t.Fatal(err)
	}
	defer sess.CloseGateway()

	// 1. Out-of-scope service rejected
	code, _ := sess.ExecuteToolCall(t.Context(), sess.Lease.Raw, "c1", "get_service_metrics", map[string]interface{}{
		"service":    "unauthorized-payments-prod",
		"metric":     "request_duration_p95",
		"start_time": "2026-11-30T11:50:00Z",
		"end_time":   "2026-11-30T12:00:00Z",
		"step":       "1m",
	}, "test")
	if code != "SCOPE_DENIED" {
		t.Fatalf("expected SCOPE_DENIED for out-of-scope service, got %q", code)
	}

	// 2. Unknown tool rejected
	code, _ = sess.ExecuteToolCall(t.Context(), sess.Lease.Raw, "c2", "run_shell", map[string]interface{}{"cmd": "id"}, "test")
	if code != "TOOL_UNKNOWN" {
		t.Fatalf("expected TOOL_UNKNOWN, got %q", code)
	}

	// 3. Valid call succeeds and writes evidence + audit
	code, env := sess.ExecuteToolCall(t.Context(), sess.Lease.Raw, "c3", "get_service_metrics", map[string]interface{}{
		"service":    "checkout",
		"metric":     "request_duration_p95",
		"start_time": "2026-11-30T11:50:00Z",
		"end_time":   "2026-11-30T12:00:00Z",
		"step":       "1m",
	}, "check baseline symptom")
	if code != "" || env.Status != "ok" || len(env.EvidenceIDs) != 1 {
		t.Fatalf("expected valid call ok, got code=%s env=%+v", code, env)
	}

	// 4. Cross-run lease replay rejected by second session
	sess2, err := NewRunSession(bundle, alert, 30*time.Minute, "session_master_secret_123456", connectors.NewManager(bundle.Config, bundle.BaseDir))
	if err != nil {
		t.Fatal(err)
	}
	defer sess2.CloseGateway()
	codeReplay, _ := sess2.ExecuteToolCall(t.Context(), sess.Lease.Raw, "c4", "get_service_metrics", map[string]interface{}{
		"service":    "checkout",
		"metric":     "request_duration_p95",
		"start_time": "2026-11-30T11:50:00Z",
		"end_time":   "2026-11-30T12:00:00Z",
		"step":       "1m",
	}, "replay")
	if codeReplay != "LEASE_INVALID" {
		t.Fatalf("expected LEASE_INVALID on cross-run lease replay, got %q", codeReplay)
	}

	// 5. Gateway HTTP auth + report finalization
	url, err := sess.StartGateway()
	if err != nil {
		t.Fatal(err)
	}
	unauthRes, _ := http.Get(url + "/v1/tools")
	if unauthRes.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated gateway request, got %d", unauthRes.StatusCode)
	}

	rpt := evidence.InvestigationReport{
		ReportVersion: 1,
		Status:        "INCONCLUSIVE",
		Summary:       "Only metric signal queried; traces unavailable.",
		Observations: []evidence.ClaimRecord{
			{ClaimID: "o1", Text: "Checkout p95 reached 3.25s", Kind: "observation", EvidenceIDs: env.EvidenceIDs, ExpectedUnits: "s"},
		},
		MissingSignals: []string{"traces"},
	}
	b, _ := json.Marshal(rpt)
	req, _ := http.NewRequest(http.MethodPost, url+"/v1/report", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+sess.SessionAuth)
	req.Header.Set("X-Warden-Run-ID", sess.RunID)
	rptResp, err := http.DefaultClient.Do(req)
	if err != nil || rptResp.StatusCode != http.StatusOK {
		t.Fatalf("report submission failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sess.RunDir, "report.json")); err != nil {
		t.Fatalf("expected report.json in run bundle: %v", err)
	}
}
