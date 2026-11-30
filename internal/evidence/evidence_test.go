package evidence

import (
	"strings"
	"testing"
)

func TestRedactionScrubsNestedSecretsAndURLCredentials(t *testing.T) {
	input := map[string]interface{}{
		"authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.payload123456.sig123456",
		"message":       "Failed calling https://svc:topsecret@api.internal/v1?api_key=AIzaSyDummySecretKey12345678901234567",
		"nested": map[string]interface{}{
			"password": "hunter2",
			"safe":     "shipping latency spike",
		},
	}

	out, changed := RedactMap(input)
	if !changed {
		t.Fatal("expected redaction to trigger")
	}
	serialized := ComputeDigest(out)
	_ = serialized
	if out["authorization"] != "[REDACTED]" {
		t.Fatalf("authorization header was not redacted: %v", out["authorization"])
	}
	msg := out["message"].(string)
	if strings.Contains(msg, "topsecret") || strings.Contains(msg, "AIzaSyDummySecretKey") {
		t.Fatalf("URL credential or API key leaked after redaction: %s", msg)
	}
	nested := out["nested"].(map[string]interface{})
	if nested["password"] != "[REDACTED]" || nested["safe"] != "shipping latency spike" {
		t.Fatalf("unexpected nested redaction output: %v", nested)
	}
}

func TestLedgerProvenanceAndStableEvidenceIDs(t *testing.T) {
	ledger := NewLedger("run_abc")
	rec := ledger.Add(EvidenceRecord{
		Source:      "jaeger",
		RecordType:  "trace_summary",
		Environment: "demo",
		Resource:    map[string]interface{}{"service.name": "checkout"},
		RecordRef:   map[string]interface{}{"trace_id": "0123456789abcdef0123456789abcdef"},
		Time:        EvidenceTime{ObservedAt: "2026-11-30T12:00:00Z"},
		Summary:     "Trace took 5120ms",
		Coverage:    "complete",
	})
	if !strings.HasPrefix(rec.EvidenceID, "ev_") {
		t.Fatalf("expected ev_ prefix, got %s", rec.EvidenceID)
	}
	if _, ok := ledger.Get("ev_fabricated"); ok {
		t.Fatal("fabricated evidence ID must not resolve")
	}
	ledger.RegisterDiscoveredTraceID("0123456789ABCDEF0123456789ABCDEF")
	if !ledger.IsTraceIDDiscovered("0123456789abcdef0123456789abcdef") {
		t.Fatal("discovered trace ID check should be case-insensitive hex match")
	}
}
