package lease

import (
	"fmt"

	"github.com/hackathon-raptors/warden/pkg/types"
)

type CapabilityAnalysis struct {
	ViolatesRuleOfTwo bool     `json:"violates_rule_of_two"`
	BlastRadiusScore  int      `json:"blast_radius_score"`
	Reason            string   `json:"reason,omitempty"`
	ContributingTools []string `json:"contributing_tools"`
}

func AnalyzeCapabilityGraph(tools []types.ToolCapability) CapabilityAnalysis {
	hasUntrusted := false
	hasSensitive := false
	hasMutates := false
	var contributing []string

	for _, tool := range tools {
		if tool.ReadsUntrusted {
			hasUntrusted = true
			contributing = append(contributing, fmt.Sprintf("%s [reads_untrusted]", tool.Name))
		}
		if tool.TouchesSensitive {
			hasSensitive = true
			contributing = append(contributing, fmt.Sprintf("%s [touches_sensitive]", tool.Name))
		}
		if tool.MutatesState {
			hasMutates = true
			contributing = append(contributing, fmt.Sprintf("%s [mutates_state]", tool.Name))
		}
	}

	violation := hasUntrusted && hasSensitive && hasMutates
	score := 0
	if hasUntrusted {
		score += 30
	}
	if hasSensitive {
		score += 35
	}
	if hasMutates {
		score += 35
	}

	reason := ""
	if violation {
		reason = "Rule-of-Two Violation: toolset simultaneously reads untrusted input, touches sensitive data, and mutates external state"
	}

	return CapabilityAnalysis{
		ViolatesRuleOfTwo: violation,
		BlastRadiusScore:  score,
		Reason:            reason,
		ContributingTools: contributing,
	}
}
