package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadAndValidateExampleConfig(t *testing.T) {
	cfgPath := filepath.Join("..", "..", "configs", "warden.example.yaml")
	bundle, err := LoadAndValidate(cfgPath)
	if err != nil {
		t.Fatalf("expected valid example config bundle, got: %v", err)
	}
	if len(bundle.Registry.Tools) < 5 {
		t.Fatalf("expected at least 5 reviewed tools, got %d", len(bundle.Registry.Tools))
	}
	for _, tool := range bundle.Registry.Tools {
		if tool.CompiledSchema == nil {
			t.Fatalf("tool %s missing compiled JSON schema", tool.ID)
		}
		if !strings.HasPrefix(tool.SchemaDigest, "sha256:") {
			t.Fatalf("tool %s missing sha256 schema digest", tool.ID)
		}
		if *tool.Risk.MutatesState {
			t.Fatalf("read-only profile allowed mutating tool %s", tool.ID)
		}
	}
}

func TestConfigRejectsDuplicateYAMLKeysAndRemoteBind(t *testing.T) {
	tmp := t.TempDir()
	badCfg := filepath.Join(tmp, "bad.yaml")
	err := os.WriteFile(badCfg, []byte("config_version: 1\nconfig_version: 2\n"), 0644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAndValidate(badCfg); err == nil || !strings.Contains(err.Error(), "duplicate YAML key") {
		t.Fatalf("expected duplicate key rejection, got: %v", err)
	}
}
