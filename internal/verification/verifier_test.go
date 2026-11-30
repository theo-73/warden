package verification

import (
	"testing"
	"time"

	"github.com/hackathon-raptors/warden/internal/evidence"
)

func TestVerifierRejectsFabricatedIDsAndDowngradesToInconclusive(t *testing.T) {
	ledger := evidence.NewLedger("run_1")
	ev1 := ledger.Add(evidence.EvidenceRecord{
		Source:      "prometheus",
		RecordType:  "metric_series",
		Environment: "demo",
		Resource:    map[string]interface{}{"service.name": "checkout"},
		RecordRef:   map[string]interface{}{"metric": "request_duration_p95"},
		Time:        evidence.EvidenceTime{Start: "2026-11-30T12:00:00Z", End: "2026-11-30T12:15:00Z", ObservedAt: "2026-11-30T12:15:00Z"},
		Summary:     "p95 latency rose to 5.1s",
		Units:       "s",
		Coverage:    "complete",
	})

	proposal := evidence.InvestigationReport{
		ReportVersion: 1,
		RunID:         "run_1",
		Status:        "SUPPORTED_DIAGNOSIS",
		Summary:       "Shipping slowdown",
		PrimaryHypothesis: &evidence.PrimaryHypothesisSummary{
			ID:          "hyp_1",
			Statement:   "Shipping slowed checkout",
			Status:      "supported",
			Confidence:  "high",
			EvidenceIDs: []string{ev1.EvidenceID, "ev_fabricated_999"},
		},
		Observations: []evidence.ClaimRecord{
			{ClaimID: "c1", Text: "Latency spiked", Kind: "observation", EvidenceIDs: []string{ev1.EvidenceID}, ExpectedUnits: "ms"},
		},
		Safety: evidence.ReportSafety{PolicyProfile: "readonly-incident", ReadOnly: true, AuditVerified: true},
	}

	wStart, _ := time.Parse(time.RFC3339, "2026-11-30T12:00:00Z")
	wEnd, _ := time.Parse(time.RFC3339, "2026-11-30T12:30:00Z")

	out := VerifyReport(proposal, ledger, VerifyPolicy{
		AllowedEnvironment:      "demo",
		AllowedServices:         map[string]bool{"checkout": true, "shipping": true},
		WindowStart:             wStart,
		WindowEnd:               wEnd,
		ReadOnlyProfile:         true,
		RequireCrossSignal:      true,
		AllowedClockSkewSeconds: 60,
	})

	if out.Verification.Passed {
		t.Fatal("expected verifier to fail on fabricated evidence ID and unit mismatch")
	}
	if out.Status != "INCONCLUSIVE" {
		t.Fatalf("expected downgrade to INCONCLUSIVE, got %s", out.Status)
	}
}

func TestVerifierPassesValidCrossSignalDiagnosis(t *testing.T) {
	ledger := evidence.NewLedger("run_2")
	evM := ledger.Add(evidence.EvidenceRecord{
		Source:      "prometheus",
		RecordType:  "metric_series",
		Environment: "demo",
		Resource:    map[string]interface{}{"service.name": "checkout"},
		RecordRef:   map[string]interface{}{"metric": "request_duration_p95"},
		Time:        evidence.EvidenceTime{Start: "2026-11-30T12:00:00Z", End: "2026-11-30T12:15:00Z", ObservedAt: "2026-11-30T12:15:00Z"},
		Summary:     "p95 latency rose to 5.1s",
		Units:       "s",
		Coverage:    "complete",
	})
	evT := ledger.Add(evidence.EvidenceRecord{
		Source:      "jaeger",
		RecordType:  "span",
		Environment: "demo",
		Resource:    map[string]interface{}{"service.name": "shipping"},
		RecordRef:   map[string]interface{}{"trace_id": "0123456789abcdef0123456789abcdef", "span_id": "abc"},
		Time:        evidence.EvidenceTime{Start: "2026-11-30T12:05:00Z", End: "2026-11-30T12:05:05Z", ObservedAt: "2026-11-30T12:05:05Z"},
		Summary:     "shipping span took 5.01s",
		Units:       "s",
		Coverage:    "complete",
	})

	proposal := evidence.InvestigationReport{
		ReportVersion: 1,
		RunID:         "run_2",
		Status:        "SUPPORTED_DIAGNOSIS",
		Summary:       "Checkout latency regression aligns with slow downstream shipping spans.",
		PrimaryHypothesis: &evidence.PrimaryHypothesisSummary{
			ID:          "hyp_1",
			Statement:   "Shipping downstream latency slows checkout",
			Status:      "supported",
			Confidence:  "medium",
			EvidenceIDs: []string{evM.EvidenceID, evT.EvidenceID},
		},
		Observations: []evidence.ClaimRecord{
			{ClaimID: "c1", Text: "Checkout p95 is 5.1s", Kind: "observation", EvidenceIDs: []string{evM.EvidenceID}, ExpectedUnits: "s"},
			{ClaimID: "c2", Text: "Shipping span dominates trace", Kind: "observation", EvidenceIDs: []string{evT.EvidenceID}, ExpectedUnits: "s"},
		},
		Safety: evidence.ReportSafety{PolicyProfile: "readonly-incident", ReadOnly: true, AuditVerified: true},
	}

	wStart, _ := time.Parse(time.RFC3339, "2026-11-30T12:00:00Z")
	wEnd, _ := time.Parse(time.RFC3339, "2026-11-30T12:30:00Z")

	out := VerifyReport(proposal, ledger, VerifyPolicy{
		AllowedEnvironment:      "demo",
		AllowedServices:         map[string]bool{"checkout": true, "shipping": true},
		WindowStart:             wStart,
		WindowEnd:               wEnd,
		ReadOnlyProfile:         true,
		RequireCrossSignal:      true,
		AllowedClockSkewSeconds: 60,
	})

	if !out.Verification.Passed || out.Status != "SUPPORTED_DIAGNOSIS" {
		t.Fatalf("expected valid cross-signal diagnosis to pass, checks=%+v", out.Verification.Checks)
	}
}

func checkPassedByName(checks []evidence.VerificationCheck, name string) bool {
	for _, c := range checks {
		if c.Name == name {
			return c.Passed
		}
	}
	return false
}

func TestVerifierRejectsContradictionsFabricatedAltHypAndCounterOnlySignals(t *testing.T) {
	ledger := evidence.NewLedger("run_3")
	evM := ledger.Add(evidence.EvidenceRecord{
		Source:      "prometheus",
		RecordType:  "metric_series",
		Environment: "demo",
		Resource:    map[string]interface{}{"service.name": "checkout"},
		RecordRef:   map[string]interface{}{"metric": "request_duration_p95"},
		Time:        evidence.EvidenceTime{Start: "2026-11-30T12:00:00Z", End: "2026-11-30T12:15:00Z", ObservedAt: "2026-11-30T12:15:00Z"},
		Summary:     "p95 latency rose to 5.1s",
		Units:       "s",
		Coverage:    "complete",
	})
	evL := ledger.Add(evidence.EvidenceRecord{
		Source:      "opensearch",
		RecordType:  "log_cluster",
		Environment: "demo",
		Resource:    map[string]interface{}{"service.name": "payment"},
		RecordRef:   map[string]interface{}{"query": "payment"},
		Time:        evidence.EvidenceTime{Start: "2026-11-30T12:01:00Z", End: "2026-11-30T12:10:00Z", ObservedAt: "2026-11-30T12:10:00Z"},
		Summary:     "payment remained healthy",
		Coverage:    "complete",
	})

	wStart, _ := time.Parse(time.RFC3339, "2026-11-30T12:00:00Z")
	wEnd, _ := time.Parse(time.RFC3339, "2026-11-30T12:30:00Z")
	pol := VerifyPolicy{
		AllowedEnvironment:      "demo",
		AllowedServices:         map[string]bool{"checkout": true, "payment": true},
		WindowStart:             wStart,
		WindowEnd:               wEnd,
		ReadOnlyProfile:         true,
		RequireCrossSignal:      true,
		AllowedClockSkewSeconds: 60,
	}

	// 1. Counter evidence only provides 2nd signal -> cross_signal_sufficiency must fail
	counterOnly := evidence.InvestigationReport{
		ReportVersion: 1,
		RunID:         "run_3",
		Status:        "SUPPORTED_DIAGNOSIS",
		Summary:       "Checkout latency regression",
		PrimaryHypothesis: &evidence.PrimaryHypothesisSummary{
			ID:                 "hyp_1",
			Statement:          "Checkout latency increased",
			Status:             "supported",
			Confidence:         "medium",
			EvidenceIDs:        []string{evM.EvidenceID},
			CounterEvidenceIDs: []string{evL.EvidenceID},
		},
		Safety: evidence.ReportSafety{PolicyProfile: "readonly-incident", ReadOnly: true, AuditVerified: true},
	}
	res1 := VerifyReport(counterOnly, ledger, pol)
	if res1.Status != "INCONCLUSIVE" || checkPassedByName(res1.Verification.Checks, "cross_signal_sufficiency") {
		t.Fatalf("expected counter-only 2nd signal to fail cross_signal_sufficiency, checks=%+v", res1.Verification.Checks)
	}

	// 2. Fabricated alternative hypothesis citation + competing supported hypothesis must fail
	evT := ledger.Add(evidence.EvidenceRecord{
		Source:      "jaeger",
		RecordType:  "span",
		Environment: "demo",
		Resource:    map[string]interface{}{"service.name": "checkout"},
		RecordRef:   map[string]interface{}{"trace_id": "0123456789abcdef0123456789abcdef", "span_id": "abc"},
		Time:        evidence.EvidenceTime{Start: "2026-11-30T12:05:00Z", End: "2026-11-30T12:05:05Z", ObservedAt: "2026-11-30T12:05:05Z"},
		Summary:     "checkout span slow",
		Units:       "s",
		Coverage:    "complete",
	})
	competing := evidence.InvestigationReport{
		ReportVersion: 1,
		RunID:         "run_3",
		Status:        "SUPPORTED_DIAGNOSIS",
		Summary:       "Two supported competing hypotheses",
		PrimaryHypothesis: &evidence.PrimaryHypothesisSummary{
			ID:          "hyp_1",
			Statement:   "Primary cause",
			Status:      "supported",
			Confidence:  "medium",
			EvidenceIDs: []string{evM.EvidenceID, evT.EvidenceID},
		},
		AlternativeHypotheses: []evidence.HypothesisRecord{
			{HypothesisID: "alt_1", Statement: "Competing root cause", Status: "supported", SupportingEvidenceIDs: []string{"ev_fake_999"}},
		},
		Safety: evidence.ReportSafety{PolicyProfile: "readonly-incident", ReadOnly: true, AuditVerified: true},
	}
	res2 := VerifyReport(competing, ledger, pol)
	if res2.Status != "INCONCLUSIVE" || checkPassedByName(res2.Verification.Checks, "citation_existence") || checkPassedByName(res2.Verification.Checks, "contradictions_resolved") {
		t.Fatalf("expected fabricated alt evidence + competing supported hyp to fail, checks=%+v", res2.Verification.Checks)
	}
}
