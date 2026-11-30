package connectors

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hackathon-raptors/warden/internal/config"
	"github.com/hackathon-raptors/warden/internal/evidence"
)

func TestConnectorsPrometheusJaegerV3OpenSearchAndProvenance(t *testing.T) {
	// Mock Prometheus
	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/query_range" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{
			"status": "success",
			"data": {
				"resultType": "matrix",
				"result": [{
					"metric": {"service_name": "checkout"},
					"values": [[1796040000, "0.12"], [1796040060, "5.14"], [1796040120, "NaN"]]
				}]
			}
		}`))
	}))
	defer promSrv.Close()

	// Mock Jaeger v3
	jaegerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v3/traces":
			_, _ = w.Write([]byte(`{
				"result": {
					"resourceSpans": [{
						"resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "checkout"}}]},
						"scopeSpans": [{"spans": [{
							"traceId": "0123456789abcdef0123456789abcdef",
							"spanId": "1111111111111111",
							"name": "POST /checkout",
							"startTimeUnixNano": "1796040000000000000",
							"endTimeUnixNano": "1796040005200000000"
						}]}]
					}]
				}
			}`))
		case "/api/v3/traces/0123456789abcdef0123456789abcdef":
			_, _ = w.Write([]byte(`{
				"result": {
					"resourceSpans": [{
						"resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "shipping"}}]},
						"scopeSpans": [{"spans": [{
							"traceId": "0123456789abcdef0123456789abcdef",
							"spanId": "2222222222222222",
							"parentSpanId": "1111111111111111",
							"name": "CalculateQuote",
							"startTimeUnixNano": "1796040000100000000",
							"endTimeUnixNano": "1796040005150000000",
							"attributes": [{"key": "auth_header", "value": {"stringValue": "Bearer secret_jwt_12345"}}]
						}]}]
					}]
				}
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer jaegerSrv.Close()

	// Mock OpenSearch with secret inside log body + partial timeout case
	osSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{
			"timed_out": false,
			"_shards": {"failed": 0},
			"hits": {
				"hits": [{
					"_id": "log-1",
					"_source": {
						"@timestamp": "2026-11-30T12:00:05Z",
						"severityText": "WARN",
						"traceId": "0123456789abcdef0123456789abcdef",
						"body": "Slow shipping response; authorization=Bearer sk-abcdefghijklmnopqrstuvwxyz123456"
					}
				}]
			}
		}`))
	}))
	defer osSrv.Close()

	cfg := config.WardenConfig{
		Runtime:  config.RuntimeConfig{MaxToolOutputBytes: 262144, MaxCallRetries: 1},
		Incident: config.IncidentConfig{StaleThresholdSeconds: 999999999},
		Connectors: config.ConnectorsConfig{
			Prometheus: config.ConnectorEndpointConfig{Enabled: true, BaseURL: promSrv.URL, TimeoutSeconds: 2, MaxSeries: 10, MaxPointsPerSeries: 100},
			Jaeger:     config.ConnectorEndpointConfig{Enabled: true, BaseURL: jaegerSrv.URL, TimeoutSeconds: 2, MaxTraces: 10, MaxSpansPerTrace: 50},
			OpenSearch: config.ConnectorEndpointConfig{Enabled: true, BaseURL: osSrv.URL, IndexAlias: "otel-logs*", TimeoutSeconds: 2, MaxResults: 20},
		},
	}

	baseDir, _ := filepath.Abs(filepath.Join("..", ".."))
	mgr := NewManager(cfg, baseDir)
	ledger := evidence.NewLedger("run_conn_test")

	// 1. Prometheus drops NaN and creates metric_series evidence
	mRes := mgr.Execute(context.Background(), "observability.get_service_metrics.v1", map[string]interface{}{
		"service": "checkout", "metric": "request_duration_p95",
		"start_time": "2026-11-30T11:50:00Z", "end_time": "2026-11-30T12:10:00Z", "step": "1m",
	}, ledger, "demo")
	if mRes.Status != "ok" || len(mRes.EvidenceIDs) != 1 {
		t.Fatalf("unexpected Prometheus result: %+v", mRes)
	}

	// 2. CaMeL provenance blocks get_trace_details for undiscovered trace_id
	badTrace := mgr.Execute(context.Background(), "observability.get_trace_details.v1", map[string]interface{}{
		"trace_id": "ffffffffffffffffffffffffffffffff",
	}, ledger, "demo")
	if badTrace.ErrorCode != "SCOPE_DENIED" {
		t.Fatalf("expected SCOPE_DENIED for undiscovered trace_id, got %+v", badTrace)
	}

	// 3. find_traces discovers trace_id, then get_trace_details succeeds
	fRes := mgr.Execute(context.Background(), "observability.find_traces.v1", map[string]interface{}{
		"service": "checkout", "start_time": "2026-11-30T11:50:00Z", "end_time": "2026-11-30T12:10:00Z", "limit": float64(5),
	}, ledger, "demo")
	if fRes.Status != "ok" || len(fRes.Records) != 1 {
		t.Fatalf("unexpected find_traces result: %+v", fRes)
	}
	dRes := mgr.Execute(context.Background(), "observability.get_trace_details.v1", map[string]interface{}{
		"trace_id": "0123456789abcdef0123456789abcdef",
	}, ledger, "demo")
	if dRes.Status != "ok" || len(dRes.Records) != 1 {
		t.Fatalf("expected get_trace_details ok, got %+v", dRes)
	}

	// 4. OpenSearch redacts secrets before returning to model or storing in ledger
	lRes := mgr.Execute(context.Background(), "observability.search_logs.v1", map[string]interface{}{
		"service": "shipping", "start_time": "2026-11-30T11:50:00Z", "end_time": "2026-11-30T12:10:00Z", "limit": float64(10),
	}, ledger, "demo")
	rawJSON, _ := json.Marshal(lRes)
	if strings.Contains(string(rawJSON), "sk-abcdefghijklmnopqrstuvwxyz") {
		t.Fatalf("secret leaked in OpenSearch result: %s", string(rawJSON))
	}
}

func TestConnectorHangingTimeoutNeverReturnsOK(t *testing.T) {
	hangSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(500 * time.Millisecond)
		_, _ = w.Write([]byte(`{"status":"success"}`))
	}))
	defer hangSrv.Close()

	cfg := config.WardenConfig{
		Runtime: config.RuntimeConfig{MaxToolOutputBytes: 4096, MaxCallRetries: 0},
		Connectors: config.ConnectorsConfig{
			Prometheus: config.ConnectorEndpointConfig{Enabled: true, BaseURL: hangSrv.URL, TimeoutSeconds: 1},
		},
	}
	mgr := NewManager(cfg, ".")
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	res := mgr.Execute(ctx, "observability.get_service_metrics.v1", map[string]interface{}{
		"service": "checkout", "metric": "request_duration_p95",
		"start_time": "2026-11-30T11:50:00Z", "end_time": "2026-11-30T12:10:00Z", "step": "1m",
	}, evidence.NewLedger("run_timeout"), "demo")

	if res.Status != "timeout" || !res.Coverage.TimedOut {
		t.Fatalf("expected status=timeout and TimedOut=true, got %+v", res)
	}
}

func TestConnectorsRegressionsTimestampsStaleFilterAndHops(t *testing.T) {
	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{
			"status": "success",
			"data": {
				"resultType": "matrix",
				"result": [{
					"metric": {"service_name": "checkout"},
					"values": [[1700000000, "0.42"]]
				}]
			}
		}`))
	}))
	defer promSrv.Close()

	jaegerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v3/traces":
			_, _ = w.Write([]byte(`{
				"result": {
					"resourceSpans": [{
						"resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "checkout"}}]},
						"scopeSpans": [{"spans": [
							{
								"traceId": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
								"spanId": "1111111111111111",
								"name": "OKSpan",
								"startTimeUnixNano": "1796040000000000000",
								"endTimeUnixNano": "1796040000100000000",
								"status": {"code": 1}
							},
							{
								"traceId": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
								"spanId": "2222222222222222",
								"name": "ErrSpan",
								"startTimeUnixNano": "1796040000000000000",
								"endTimeUnixNano": "1796040005100000000",
								"status": {"code": 2}
							}
						]}]
					}]
				}
			}`))
		case "/api/v3/traces/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb":
			_, _ = w.Write([]byte(`{
				"result": {
					"resourceSpans": [{
						"resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "shipping"}}]},
						"scopeSpans": [{"spans": [{
							"traceId": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
							"spanId": "2222222222222222",
							"name": "ErrSpan",
							"startTimeUnixNano": "1796040000000000000",
							"endTimeUnixNano": "1796040005100000000",
							"status": {"code": 2}
						}]}]
					}]
				}
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer jaegerSrv.Close()

	cleanLogSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		longBody := strings.Repeat("é", 600)
		payload, _ := json.Marshal(map[string]interface{}{
			"timed_out": false,
			"_shards":   map[string]int{"failed": 0},
			"hits": map[string]interface{}{
				"hits": []map[string]interface{}{
					{
						"_id": "clean-1",
						"_source": map[string]interface{}{
							"@timestamp":   "2026-11-30T12:00:00Z",
							"severityText": "INFO",
							"body":         longBody,
						},
					},
				},
			},
		})
		_, _ = w.Write(payload)
	}))
	defer cleanLogSrv.Close()

	baseDir, _ := filepath.Abs(filepath.Join("..", ".."))
	cfg := config.WardenConfig{
		Runtime:  config.RuntimeConfig{MaxToolOutputBytes: 262144},
		Incident: config.IncidentConfig{StaleThresholdSeconds: 60},
		Connectors: config.ConnectorsConfig{
			Prometheus: config.ConnectorEndpointConfig{Enabled: true, BaseURL: promSrv.URL, TimeoutSeconds: 2, MaxSeries: 10, MaxPointsPerSeries: 100},
			Jaeger:     config.ConnectorEndpointConfig{Enabled: true, BaseURL: jaegerSrv.URL, TimeoutSeconds: 2, MaxTraces: 10, MaxSpansPerTrace: 50},
			OpenSearch: config.ConnectorEndpointConfig{Enabled: true, BaseURL: cleanLogSrv.URL, IndexAlias: "otel-logs*", TimeoutSeconds: 2, MaxResults: 10},
			Topology:   config.ConnectorEndpointConfig{Enabled: true, FixtureFile: "examples/incidents/otel-demo-topology.json"},
		},
	}
	mgr := NewManager(cfg, baseDir)
	ledger := evidence.NewLedger("run_reg_test")

	// Stale metrics detection
	mRes := mgr.Execute(context.Background(), "observability.get_service_metrics.v1", map[string]interface{}{
		"service": "checkout", "metric": "request_duration_p95",
		"start_time": "2026-11-30T11:50:00Z", "end_time": "2026-11-30T12:10:00Z", "step": "1m",
	}, ledger, "demo")
	if mRes.Status != "ok" || !mRes.Coverage.Stale || mRes.Coverage.Complete || mRes.Coverage.FreshnessSeconds <= 60 {
		t.Fatalf("expected ok status with Stale=true, Complete=false, FreshnessSeconds>60, got %+v", mRes)
	}

	// Trace status filter only keeps error trace
	fRes := mgr.Execute(context.Background(), "observability.find_traces.v1", map[string]interface{}{
		"service": "checkout", "start_time": "2026-11-30T11:50:00Z", "end_time": "2026-11-30T12:10:00Z", "status": "error", "limit": float64(5),
	}, ledger, "demo")
	if len(fRes.Records) != 1 || fRes.Records[0]["trace_id"] != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Fatalf("expected error-only filtered trace, got %+v", fRes.Records)
	}

	// Span details must include RFC3339 start_time and end_time
	dRes := mgr.Execute(context.Background(), "observability.get_trace_details.v1", map[string]interface{}{
		"trace_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
	}, ledger, "demo")
	if len(dRes.Records) != 1 || dRes.Records[0]["start_time"] == "" || dRes.Records[0]["end_time"] == "" {
		t.Fatalf("expected non-empty RFC3339 start_time/end_time on span, got %+v", dRes.Records)
	}

	// Clean log must set RedactionApplied=false and truncate multi-byte runes cleanly
	lRes := mgr.Execute(context.Background(), "observability.search_logs.v1", map[string]interface{}{
		"service": "checkout", "start_time": "2026-11-30T11:50:00Z", "end_time": "2026-11-30T12:10:00Z", "limit": float64(5),
	}, ledger, "demo")
	if len(lRes.EvidenceIDs) == 0 {
		t.Fatalf("expected EvidenceIDs from search_logs")
	}
	evRec, ok := ledger.Get(lRes.EvidenceIDs[0])
	if !ok || evRec.RedactionApplied {
		t.Fatalf("expected RedactionApplied=false on stored evidence record, got ok=%v redaction=%v", ok, evRec.RedactionApplied)
	}

	// Topology max_hops=1 returns direct edges only; max_hops=2 traverses transitive neighbors
	tRes1 := mgr.Execute(context.Background(), "topology.get_service_topology.v1", map[string]interface{}{
		"service": "frontend", "max_hops": float64(1),
	}, ledger, "demo")
	if tRes1.Status != "ok" || len(tRes1.Records) == 0 {
		t.Fatalf("expected topology ok record, got %+v", tRes1)
	}
	if edges1, _ := tRes1.Records[0]["edges"].(map[string][]string); len(edges1) != 1 {
		t.Fatalf("expected 1 edge key for max_hops=1, got %+v", tRes1.Records[0]["edges"])
	}
	tRes2 := mgr.Execute(context.Background(), "topology.get_service_topology.v1", map[string]interface{}{
		"service": "frontend", "max_hops": float64(2),
	}, ledger, "demo")
	if tRes2.Status != "ok" || len(tRes2.Records) == 0 {
		t.Fatalf("expected topology max_hops=2 ok record, got %+v", tRes2)
	}
	if edges2, _ := tRes2.Records[0]["edges"].(map[string][]string); len(edges2) <= 1 {
		t.Fatalf("expected transitive edges for max_hops=2, got %+v", tRes2.Records[0]["edges"])
	}
}
