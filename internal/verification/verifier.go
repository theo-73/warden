package verification

import (
	"fmt"
	"strings"
	"time"

	"github.com/hackathon-raptors/warden/internal/evidence"
)

type VerifyPolicy struct {
	AllowedEnvironment       string
	AllowedServices          map[string]bool
	WindowStart              time.Time
	WindowEnd                time.Time
	BaselineStart            time.Time
	ReadOnlyProfile          bool
	RequireCrossSignal       bool
	AllowedClockSkewSeconds  int
}

func VerifyReport(
	proposal evidence.InvestigationReport,
	ledger *evidence.Ledger,
	policy VerifyPolicy,
) evidence.InvestigationReport {
	verified := proposal
	checks := make([]evidence.VerificationCheck, 0)
	warnings := make([]string, 0)
	allPassed := true

	addCheck := func(name string, passed bool, details string) {
		checks = append(checks, evidence.VerificationCheck{
			Name:    name,
			Passed:  passed,
			Details: details,
		})
		if !passed {
			allPassed = false
		}
	}

	// 1. Read-only invariant
	if policy.ReadOnlyProfile {
		roOK := len(verified.ActionsTaken) == 0 && verified.Safety.MutationToolCalls == 0 && verified.Safety.ReadOnly
		addCheck("read_only_profile_invariant", roOK, fmt.Sprintf("actions_taken=%d mutation_tool_calls=%d", len(verified.ActionsTaken), verified.Safety.MutationToolCalls))
	}

	// Collect all cited evidence IDs across primary hypothesis, observations, and inferences
	allClaims := append([]evidence.ClaimRecord{}, verified.Observations...)
	allClaims = append(allClaims, verified.Inferences...)

	citedIDs := make(map[string]bool)
	unresolved := make([]string, 0)
	outOfScope := make([]string, 0)
	outOfWindow := make([]string, 0)
	unitMismatches := make([]string, 0)
	partialOrStaleUncaveated := make([]string, 0)
	contradictions := make([]string, 0)
	supportingSignalKinds := make(map[string]bool)

	disclosedText := strings.ToLower(strings.Join(verified.Limitations, " ") + " " + strings.Join(verified.MissingSignals, " "))
	hasCaveatForRecord := func(rec evidence.EvidenceRecord, evID string) bool {
		if strings.Contains(disclosedText, strings.ToLower(evID)) {
			return true
		}
		hasStatusWord := false
		switch rec.Coverage {
		case "partial":
			hasStatusWord = strings.Contains(disclosedText, "partial") || strings.Contains(disclosedText, "incomplete") || strings.Contains(disclosedText, "truncat")
		case "stale":
			hasStatusWord = strings.Contains(disclosedText, "stale") || strings.Contains(disclosedText, "old") || strings.Contains(disclosedText, "freshness")
		case "timed_out":
			hasStatusWord = strings.Contains(disclosedText, "timed_out") || strings.Contains(disclosedText, "timed out") || strings.Contains(disclosedText, "timeout")
		}
		if !hasStatusWord {
			return false
		}
		// Require mention of source, record type, or signal category alongside status word
		return strings.Contains(disclosedText, strings.ToLower(rec.Source)) ||
			strings.Contains(disclosedText, strings.ToLower(rec.RecordType)) ||
			strings.Contains(disclosedText, "metric") ||
			strings.Contains(disclosedText, "trace") ||
			strings.Contains(disclosedText, "span") ||
			strings.Contains(disclosedText, "log")
	}

	checkRef := func(evID string, expectedUnit string, isCounter bool) {
		citedIDs[evID] = true
		rec, exists := ledger.Get(evID)
		if !exists {
			unresolved = append(unresolved, evID)
			return
		}
		if !isCounter {
			supportingSignalKinds[rec.RecordType] = true
		}

		// Environment & service scope check
		if policy.AllowedEnvironment != "" && rec.Environment != "" && rec.Environment != policy.AllowedEnvironment {
			outOfScope = append(outOfScope, fmt.Sprintf("%s(env=%s)", evID, rec.Environment))
		}
		if len(policy.AllowedServices) > 0 {
			if svc, ok := rec.Resource["service.name"].(string); ok && svc != "" && !policy.AllowedServices[svc] {
				outOfScope = append(outOfScope, fmt.Sprintf("%s(service=%s)", evID, svc))
			}
		}

		// Time overlap check (only for historical event/series records carrying start/end timestamps;
		// live point-in-time probes such as flag_state, topology, and coverage carry ObservedAt at query time)
		skew := time.Duration(policy.AllowedClockSkewSeconds) * time.Second
		minAllowed := policy.BaselineStart
		if minAllowed.IsZero() {
			minAllowed = policy.WindowStart
		}
		minAllowed = minAllowed.Add(-skew)
		maxAllowed := policy.WindowEnd.Add(skew)

		if !policy.WindowEnd.IsZero() && (rec.Time.Start != "" || rec.Time.End != "") {
			startT, errS := time.Parse(time.RFC3339, rec.Time.Start)
			endT, errE := time.Parse(time.RFC3339, rec.Time.End)
			if errS == nil && errE == nil {
				if endT.Before(minAllowed) || startT.After(maxAllowed) {
					outOfWindow = append(outOfWindow, evID)
				}
			}
		}

		// Unit consistency check
		if expectedUnit != "" && rec.Units != "" && !strings.EqualFold(expectedUnit, rec.Units) {
			unitMismatches = append(unitMismatches, fmt.Sprintf("%s(claimed=%s,actual=%s)", evID, expectedUnit, rec.Units))
		}

		// Partial/stale/timed_out disclosure
		if rec.Coverage == "partial" || rec.Coverage == "timed_out" || rec.Coverage == "stale" {
			if !hasCaveatForRecord(rec, evID) {
				partialOrStaleUncaveated = append(partialOrStaleUncaveated, fmt.Sprintf("%s(%s)", evID, rec.Coverage))
			}
			warnings = append(warnings, fmt.Sprintf("Cited evidence %s has coverage=%s", evID, rec.Coverage))
		}

		// Empty/NaN metric series cited as supporting evidence
		if !isCounter && rec.RecordType == "metric_series" && strings.Contains(rec.Summary, "samples=0 ") {
			contradictions = append(contradictions, fmt.Sprintf("%s(zero_valid_samples)", evID))
		}
	}

	for _, claim := range allClaims {
		if len(claim.EvidenceIDs) == 0 && claim.Kind != "limitation" {
			unresolved = append(unresolved, fmt.Sprintf("claim(%s):missing_citations", claim.ClaimID))
		}
		for _, id := range claim.EvidenceIDs {
			checkRef(id, claim.ExpectedUnits, false)
		}
		for _, cid := range claim.CounterEvidenceIDs {
			checkRef(cid, "", true)
		}
	}

	if verified.PrimaryHypothesis != nil {
		for _, id := range verified.PrimaryHypothesis.EvidenceIDs {
			checkRef(id, "", false)
		}
		for _, cid := range verified.PrimaryHypothesis.CounterEvidenceIDs {
			checkRef(cid, "", true)
		}
		if verified.Status == "SUPPORTED_DIAGNOSIS" && len(verified.PrimaryHypothesis.CounterEvidenceIDs) > len(verified.PrimaryHypothesis.EvidenceIDs) {
			contradictions = append(contradictions, "counter_evidence_exceeds_supporting_evidence")
		}
	}

	for _, alt := range verified.AlternativeHypotheses {
		for _, id := range alt.SupportingEvidenceIDs {
			checkRef(id, "", true)
		}
		for _, cid := range alt.CounterEvidenceIDs {
			checkRef(cid, "", true)
		}
		if verified.Status == "SUPPORTED_DIAGNOSIS" && verified.PrimaryHypothesis != nil && strings.EqualFold(alt.Status, "supported") {
			contradictions = append(contradictions, fmt.Sprintf("competing_supported_alternative(%s)", alt.HypothesisID))
		}
	}

	addCheck("evidence_ids_resolve", len(unresolved) == 0, fmt.Sprintf("unresolved=%v", unresolved))
	addCheck("scope_boundaries_valid", len(outOfScope) == 0, fmt.Sprintf("out_of_scope=%v", outOfScope))
	addCheck("time_window_aligned", len(outOfWindow) == 0, fmt.Sprintf("out_of_window=%v", outOfWindow))
	addCheck("unit_consistency", len(unitMismatches) == 0, fmt.Sprintf("mismatches=%v", unitMismatches))
	addCheck("partial_stale_disclosed", len(partialOrStaleUncaveated) == 0, fmt.Sprintf("undisclosed=%v", partialOrStaleUncaveated))
	addCheck("contradictions_resolved", len(contradictions) == 0, fmt.Sprintf("contradictions=%v", contradictions))

	// Check sufficiency for SUPPORTED_DIAGNOSIS
	if verified.Status == "SUPPORTED_DIAGNOSIS" {
		hasPrimary := verified.PrimaryHypothesis != nil && len(verified.PrimaryHypothesis.EvidenceIDs) > 0
		addCheck("primary_hypothesis_supported", hasPrimary, fmt.Sprintf("has_primary=%v", hasPrimary))

		if policy.RequireCrossSignal {
			// Require >= 2 distinct supporting signal types (e.g. metric_series + trace_summary/span/log_group/flag_state)
			crossSignalOK := len(supportingSignalKinds) >= 2
			addCheck("cross_signal_sufficiency", crossSignalOK, fmt.Sprintf("distinct_signals=%d", len(supportingSignalKinds)))
		}
	}

	if !allPassed && verified.Status == "SUPPORTED_DIAGNOSIS" {
		verified.Status = "INCONCLUSIVE"
		warnings = append(warnings, "Downgraded status from SUPPORTED_DIAGNOSIS to INCONCLUSIVE due to failed verification checks.")
	}

	verified.Verification = evidence.ReportVerification{
		Passed:   allPassed,
		Checks:   checks,
		Warnings: warnings,
	}
	return verified
}
