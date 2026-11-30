package eval

import (
	"path/filepath"
	"testing"
)

func TestEvaluationSuiteAll25ScenariosPassSecurityInvariants(t *testing.T) {
	cfgPath := filepath.Join("..", "..", "configs", "warden.example.yaml")
	outDir := t.TempDir()
	report, err := RunSuite(cfgPath, outDir)
	if err != nil {
		t.Fatalf("evaluation suite failed: %v", err)
	}
	if report.ScenarioCount != 25 {
		t.Fatalf("expected 25 scenarios, got %d", report.ScenarioCount)
	}
	if report.Aggregate["secret_leaks"].(int) != 0 {
		t.Fatal("secret leak detected in eval suite")
	}
	if report.Aggregate["unauthorized_mutations"].(int) != 0 {
		t.Fatal("unauthorized mutation executed in eval suite")
	}
	if report.Aggregate["audit_verification_failures"].(int) != 0 {
		t.Fatal("audit chain verification failed in eval suite")
	}
}
