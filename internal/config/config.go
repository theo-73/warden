package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"gopkg.in/yaml.v3"

	"github.com/hackathon-raptors/warden/pkg/lease"
	"github.com/hackathon-raptors/warden/pkg/types"
)

type ServerConfig struct {
	Transport                string `yaml:"transport" json:"transport"`
	Bind                     string `yaml:"bind" json:"bind"`
	Port                     int    `yaml:"port" json:"port"`
	RequireAuth              bool   `yaml:"require_auth" json:"require_auth"`
	MaxRequestBytes          int64  `yaml:"max_request_bytes" json:"max_request_bytes"`
	ReadHeaderTimeoutSeconds int    `yaml:"read_header_timeout_seconds" json:"read_header_timeout_seconds"`
	IdleTimeoutSeconds       int    `yaml:"idle_timeout_seconds" json:"idle_timeout_seconds"`
}

type RuntimeConfig struct {
	PolicyProfile                   string `yaml:"policy_profile" json:"policy_profile"`
	FailClosed                      bool   `yaml:"fail_closed" json:"fail_closed"`
	MaxWallTimeSeconds              int    `yaml:"max_wall_time_seconds" json:"max_wall_time_seconds"`
	MaxModelTurns                   int    `yaml:"max_model_turns" json:"max_model_turns"`
	MaxToolCalls                    int    `yaml:"max_tool_calls" json:"max_tool_calls"`
	MaxConcurrentCalls              int    `yaml:"max_concurrent_calls" json:"max_concurrent_calls"`
	MaxTotalOutputBytes             int64  `yaml:"max_total_output_bytes" json:"max_total_output_bytes"`
	MaxToolOutputBytes              int64  `yaml:"max_tool_output_bytes" json:"max_tool_output_bytes"`
	MaxModelOutputTokens            int    `yaml:"max_model_output_tokens" json:"max_model_output_tokens"`
	MaxCallRetries                  int    `yaml:"max_call_retries" json:"max_call_retries"`
	AllowDegradedProcessContainment bool   `yaml:"allow_degraded_process_containment" json:"allow_degraded_process_containment"`
	StrictAudit                     bool   `yaml:"strict_audit" json:"strict_audit"`
}

type ModelConfig struct {
	Provider                 string  `yaml:"provider" json:"provider"`
	SDK                      string  `yaml:"sdk" json:"sdk"`
	Model                    string  `yaml:"model" json:"model"`
	APIKeyEnv                string  `yaml:"api_key_env" json:"api_key_env"`
	RequestTimeoutSeconds    int     `yaml:"request_timeout_seconds" json:"request_timeout_seconds"`
	MaxOutputTokens          int     `yaml:"max_output_tokens" json:"max_output_tokens"`
	Temperature              float64 `yaml:"temperature" json:"temperature"`
	ManualFunctionExecution  bool    `yaml:"manual_function_execution" json:"manual_function_execution"`
	MaxEstimatedCostMicroUSD int64   `yaml:"max_estimated_cost_microusd" json:"max_estimated_cost_microusd"`
}

type IncidentConfig struct {
	MaxWindowSeconds        int      `yaml:"max_window_seconds" json:"max_window_seconds"`
	DefaultWindowSeconds    int      `yaml:"default_window_seconds" json:"default_window_seconds"`
	BaselineWindowSeconds   int      `yaml:"baseline_window_seconds" json:"baseline_window_seconds"`
	AllowedClockSkewSeconds int      `yaml:"allowed_clock_skew_seconds" json:"allowed_clock_skew_seconds"`
	StaleThresholdSeconds   int      `yaml:"stale_threshold_seconds" json:"stale_threshold_seconds"`
	AllowedEnvironments     []string `yaml:"allowed_environments" json:"allowed_environments"`
	AllowedServices         []string `yaml:"allowed_services" json:"allowed_services"`
}

type RegistryConfig struct {
	File                     string `yaml:"file" json:"file"`
	PolicyFile               string `yaml:"policy_file" json:"policy_file"`
	RequireSchemaDigestMatch bool   `yaml:"require_schema_digest_match" json:"require_schema_digest_match"`
	UnknownToolPolicy        string `yaml:"unknown_tool_policy" json:"unknown_tool_policy"`
	UnknownMetadataPolicy    string `yaml:"unknown_metadata_policy" json:"unknown_metadata_policy"`
	DynamicSchemaDiscovery   bool   `yaml:"dynamic_schema_discovery" json:"dynamic_schema_discovery"`
}

type ConnectorEndpointConfig struct {
	Enabled            bool     `yaml:"enabled" json:"enabled"`
	BaseURLEnv         string   `yaml:"base_url_env" json:"base_url_env"`
	BaseURL            string   `yaml:"-" json:"-"` // Resolved strictly from env/config, never exported to model
	Provider           string   `yaml:"provider" json:"provider"`
	IndexAlias         string   `yaml:"index_alias" json:"index_alias"`
	TimeoutSeconds     int      `yaml:"timeout_seconds" json:"timeout_seconds"`
	MaxSeries          int      `yaml:"max_series" json:"max_series"`
	MaxPointsPerSeries int      `yaml:"max_points_per_series" json:"max_points_per_series"`
	MaxTraces          int      `yaml:"max_traces" json:"max_traces"`
	MaxSpansPerTrace   int      `yaml:"max_spans_per_trace" json:"max_spans_per_trace"`
	MaxResults         int      `yaml:"max_results" json:"max_results"`
	AllowedFlags       []string `yaml:"allowed_flags" json:"allowed_flags"`
	SourceType         string   `yaml:"source_type" json:"source_type"`
	FixtureFile        string   `yaml:"fixture_file" json:"fixture_file"`
	ReasonDisabled     string   `yaml:"reason_disabled" json:"reason_disabled"`
}

type ConnectorsConfig struct {
	Prometheus   ConnectorEndpointConfig `yaml:"prometheus" json:"prometheus"`
	Jaeger       ConnectorEndpointConfig `yaml:"jaeger" json:"jaeger"`
	OpenSearch   ConnectorEndpointConfig `yaml:"opensearch" json:"opensearch"`
	FeatureFlags ConnectorEndpointConfig `yaml:"featureflags" json:"featureflags"`
	Topology     ConnectorEndpointConfig `yaml:"topology" json:"topology"`
	Changes      ConnectorEndpointConfig `yaml:"changes" json:"changes"`
}

type StorageConfig struct {
	RunsDirectory              string `yaml:"runs_directory" json:"runs_directory"`
	RestrictiveFilePermissions bool   `yaml:"restrictive_file_permissions" json:"restrictive_file_permissions"`
	AuditSyncCriticalEvents    bool   `yaml:"audit_sync_critical_events" json:"audit_sync_critical_events"`
	StoreRawConnectorResponses bool   `yaml:"store_raw_connector_responses" json:"store_raw_connector_responses"`
	EvidenceRetentionDays      int    `yaml:"evidence_retention_days" json:"evidence_retention_days"`
	RedactBeforePersist        bool   `yaml:"redact_before_persist" json:"redact_before_persist"`
}

type MonitorConfig struct {
	Enabled                    bool   `yaml:"enabled" json:"enabled"`
	Bind                       string `yaml:"bind" json:"bind"`
	RequireOperatorAuth        bool   `yaml:"require_operator_auth" json:"require_operator_auth"`
	ExposeRawEvidenceByDefault bool   `yaml:"expose_raw_evidence_by_default" json:"expose_raw_evidence_by_default"`
	AllowRemoteBind            bool   `yaml:"allow_remote_bind" json:"allow_remote_bind"`
}

type WardenConfig struct {
	ConfigVersion int              `yaml:"config_version" json:"config_version"`
	Server        ServerConfig     `yaml:"server" json:"server"`
	Runtime       RuntimeConfig    `yaml:"runtime" json:"runtime"`
	Model         ModelConfig      `yaml:"model" json:"model"`
	Incident      IncidentConfig   `yaml:"incident" json:"incident"`
	Registry      RegistryConfig   `yaml:"registry" json:"registry"`
	Connectors    ConnectorsConfig `yaml:"connectors" json:"connectors"`
	Storage       StorageConfig    `yaml:"storage" json:"storage"`
	Monitor       MonitorConfig    `yaml:"monitor" json:"monitor"`
}

type PolicyPermissions struct {
	ReadOnly             bool `yaml:"read_only" json:"read_only"`
	Mutations            bool `yaml:"mutations" json:"mutations"`
	Shell                bool `yaml:"shell" json:"shell"`
	ArbitraryHTTP        bool `yaml:"arbitrary_http" json:"arbitrary_http"`
	ArbitrarySQL         bool `yaml:"arbitrary_sql" json:"arbitrary_sql"`
	ArbitraryPromQL      bool `yaml:"arbitrary_promql" json:"arbitrary_promql"`
	ArbitraryLucene      bool `yaml:"arbitrary_lucene" json:"arbitrary_lucene"`
	BrowserAutomation    bool `yaml:"browser_automation" json:"browser_automation"`
	FilesystemWrite      bool `yaml:"filesystem_write" json:"filesystem_write"`
	ProcessSpawnFromAgent bool `yaml:"process_spawn_from_agent" json:"process_spawn_from_agent"`
	NetworkFromAgent     bool `yaml:"network_from_agent" json:"network_from_agent"`
}

type PolicyProfile struct {
	Profile     string                 `yaml:"profile" json:"profile"`
	Version     int                    `yaml:"version" json:"version"`
	Mode        string                 `yaml:"mode" json:"mode"`
	Permissions PolicyPermissions      `yaml:"permissions" json:"permissions"`
	Scope       map[string]interface{} `yaml:"scope" json:"scope"`
	Limits      map[string]interface{} `yaml:"limits" json:"limits"`
	Failures    map[string]string      `yaml:"failures" json:"failures"`
}

type ToolRiskMetadata struct {
	ReadsUntrusted        *bool  `yaml:"reads_untrusted" json:"reads_untrusted"`
	TouchesSensitive      *bool  `yaml:"touches_sensitive" json:"touches_sensitive"`
	MutatesState          *bool  `yaml:"mutates_state" json:"mutates_state"`
	ExternalSideEffects   *bool  `yaml:"external_side_effects" json:"external_side_effects"`
	ReturnsSecrets        *bool  `yaml:"returns_secrets" json:"returns_secrets"`
	DataClassification    string `yaml:"data_classification" json:"data_classification"`
	RequiresHumanApproval *bool  `yaml:"requires_human_approval" json:"requires_human_approval"`
}

type ToolScopeConfig struct {
	Environments []string `yaml:"environments" json:"environments"`
	Services     []string `yaml:"services" json:"services"`
	FlagKeys     []string `yaml:"flag_keys" json:"flag_keys"`
}

type ToolLimitsConfig struct {
	TimeoutMs      int64 `yaml:"timeout_ms" json:"timeout_ms"`
	MaxOutputBytes int64 `yaml:"max_output_bytes" json:"max_output_bytes"`
	MaxSeries      int   `yaml:"max_series" json:"max_series"`
	MaxRecords     int   `yaml:"max_records" json:"max_records"`
	MaxSpans       int   `yaml:"max_spans" json:"max_spans"`
	CostCents      int64 `yaml:"cost_cents" json:"cost_cents"`
}

type ToolSpec struct {
	ID             string             `yaml:"id" json:"id"`
	ModelName      string             `yaml:"model_name" json:"model_name"`
	Description    string             `yaml:"description" json:"description"`
	Enabled        bool               `yaml:"enabled" json:"enabled"`
	Connector      string             `yaml:"connector" json:"connector"`
	InputSchemaRef string             `yaml:"input_schema" json:"input_schema"`
	SchemaDigest   string             `yaml:"schema_digest" json:"schema_digest"`
	Risk           ToolRiskMetadata   `yaml:"risk" json:"risk"`
	Scope          ToolScopeConfig    `yaml:"scope" json:"scope"`
	Limits         ToolLimitsConfig   `yaml:"limits" json:"limits"`
	RawInputSchema interface{}        `yaml:"-" json:"input_schema_obj,omitempty"`
	CompiledSchema *jsonschema.Schema `yaml:"-" json:"-"`
	CapabilityHash string             `yaml:"-" json:"capability_hash"`
}

type ToolRegistry struct {
	Version int        `yaml:"version" json:"version"`
	Tools   []ToolSpec `yaml:"tools" json:"tools"`
}

type ValidatedBundle struct {
	Config   WardenConfig
	Policy   PolicyProfile
	Registry ToolRegistry
	BaseDir  string
}

func decodeYAMLStrict(data []byte, out interface{}) error {
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return err
	}
	if err := checkYAMLDuplicateKeys(&root); err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	return dec.Decode(out)
}

func checkYAMLDuplicateKeys(node *yaml.Node) error {
	if node == nil {
		return nil
	}
	if node.Kind == yaml.MappingNode {
		seen := make(map[string]struct{}, len(node.Content)/2)
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := node.Content[i].Value
			if _, exists := seen[k]; exists {
				return fmt.Errorf("duplicate YAML key %q at line %d", k, node.Content[i].Line)
			}
			seen[k] = struct{}{}
			if err := checkYAMLDuplicateKeys(node.Content[i+1]); err != nil {
				return err
			}
		}
		return nil
	}
	for _, child := range node.Content {
		if err := checkYAMLDuplicateKeys(child); err != nil {
			return err
		}
	}
	return nil
}

func isLoopbackBind(host string) bool {
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validateEndpointURL(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("disallowed URL scheme %q (must be http/https)", u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("missing host in URL %q", raw)
	}
	return nil
}

func LoadAndValidate(configPath string) (*ValidatedBundle, error) {
	absCfg, err := filepath.Abs(configPath)
	if err != nil {
		return nil, err
	}
	baseDir := filepath.Dir(absCfg)
	// If config is in configs/warden.example.yaml, resolve relative paths from repo root if needed
	workRoot := baseDir
	if filepath.Base(baseDir) == "configs" {
		workRoot = filepath.Dir(baseDir)
	}

	rawCfg, err := os.ReadFile(absCfg)
	if err != nil {
		return nil, fmt.Errorf("failed reading config %s: %w", configPath, err)
	}
	var cfg WardenConfig
	if err := decodeYAMLStrict(rawCfg, &cfg); err != nil {
		return nil, fmt.Errorf("invalid config YAML: %w", err)
	}

	if cfg.ConfigVersion != 1 {
		return nil, fmt.Errorf("unsupported config_version %d (expected 1)", cfg.ConfigVersion)
	}
	if cfg.Runtime.MaxWallTimeSeconds <= 0 || cfg.Runtime.MaxModelTurns <= 0 ||
		cfg.Runtime.MaxToolCalls <= 0 || cfg.Runtime.MaxConcurrentCalls <= 0 ||
		cfg.Runtime.MaxTotalOutputBytes <= 0 || cfg.Runtime.MaxToolOutputBytes <= 0 {
		return nil, fmt.Errorf("runtime limits must all be positive")
	}
	if cfg.Incident.MaxWindowSeconds <= 0 || cfg.Incident.DefaultWindowSeconds <= 0 ||
		cfg.Incident.DefaultWindowSeconds > cfg.Incident.MaxWindowSeconds {
		return nil, fmt.Errorf("invalid incident window bounds")
	}
	if !cfg.Monitor.AllowRemoteBind && !isLoopbackBind(cfg.Monitor.Bind) {
		return nil, fmt.Errorf("non-loopback monitor bind %q denied when allow_remote_bind is false", cfg.Monitor.Bind)
	}
	if !isLoopbackBind(cfg.Server.Bind) {
		return nil, fmt.Errorf("non-loopback server bind %q denied", cfg.Server.Bind)
	}
	if !cfg.Model.ManualFunctionExecution {
		return nil, fmt.Errorf("model.manual_function_execution must be true (SDK auto-execution prohibited)")
	}

	// Resolve connector URLs from environment without storing secrets in config files
	resolveConn := func(c *ConnectorEndpointConfig) error {
		if !c.Enabled || c.BaseURLEnv == "" {
			return nil
		}
		c.BaseURL = strings.TrimSpace(os.Getenv(c.BaseURLEnv))
		return validateEndpointURL(c.BaseURL)
	}
	for _, ptr := range []*ConnectorEndpointConfig{
		&cfg.Connectors.Prometheus,
		&cfg.Connectors.Jaeger,
		&cfg.Connectors.OpenSearch,
		&cfg.Connectors.FeatureFlags,
	} {
		if err := resolveConn(ptr); err != nil {
			return nil, fmt.Errorf("invalid connector URL: %w", err)
		}
	}

	if cfg.Connectors.Topology.Enabled && cfg.Connectors.Topology.FixtureFile != "" {
		topoPath := resolvePath(workRoot, cfg.Connectors.Topology.FixtureFile)
		if _, err := os.Stat(topoPath); err != nil {
			return nil, fmt.Errorf("topology fixture %s not accessible: %w", topoPath, err)
		}
	}

	// Load and validate Policy Profile
	polPath := resolvePath(workRoot, cfg.Registry.PolicyFile)
	rawPol, err := os.ReadFile(polPath)
	if err != nil {
		return nil, fmt.Errorf("failed reading policy profile %s: %w", polPath, err)
	}
	var pol PolicyProfile
	if err := decodeYAMLStrict(rawPol, &pol); err != nil {
		return nil, fmt.Errorf("invalid policy YAML: %w", err)
	}
	if pol.Profile != cfg.Runtime.PolicyProfile {
		return nil, fmt.Errorf("policy profile mismatch: config=%q policy=%q", cfg.Runtime.PolicyProfile, pol.Profile)
	}
	if pol.Permissions.ReadOnly {
		if pol.Permissions.Mutations || pol.Permissions.Shell || pol.Permissions.ArbitraryHTTP ||
			pol.Permissions.ArbitrarySQL || pol.Permissions.ArbitraryPromQL || pol.Permissions.ArbitraryLucene ||
			pol.Permissions.FilesystemWrite || pol.Permissions.NetworkFromAgent {
			return nil, fmt.Errorf("read-only profile %q cannot enable mutation/shell/raw-query permissions", pol.Profile)
		}
	}

	// Load and validate Tool Registry
	regPath := resolvePath(workRoot, cfg.Registry.File)
	rawReg, err := os.ReadFile(regPath)
	if err != nil {
		return nil, fmt.Errorf("failed reading tool registry %s: %w", regPath, err)
	}
	var reg ToolRegistry
	if err := decodeYAMLStrict(rawReg, &reg); err != nil {
		return nil, fmt.Errorf("invalid tool registry YAML: %w", err)
	}
	if reg.Version != 1 {
		return nil, fmt.Errorf("unsupported tool registry version %d", reg.Version)
	}

	seenIDs := make(map[string]struct{})
	seenNames := make(map[string]struct{})
	for i := range reg.Tools {
		t := &reg.Tools[i]
		if t.ID == "" || t.ModelName == "" {
			return nil, fmt.Errorf("tool[%d] missing id or model_name", i)
		}
		if _, ok := seenIDs[t.ID]; ok {
			return nil, fmt.Errorf("duplicate tool id %q", t.ID)
		}
		if _, ok := seenNames[t.ModelName]; ok {
			return nil, fmt.Errorf("duplicate model_name %q", t.ModelName)
		}
		seenIDs[t.ID] = struct{}{}
		seenNames[t.ModelName] = struct{}{}

		// Fail closed on missing risk metadata
		if t.Risk.ReadsUntrusted == nil || t.Risk.TouchesSensitive == nil ||
			t.Risk.MutatesState == nil || t.Risk.ExternalSideEffects == nil ||
			t.Risk.ReturnsSecrets == nil || t.Risk.RequiresHumanApproval == nil ||
			t.Risk.DataClassification == "" {
			return nil, fmt.Errorf("tool %q has incomplete risk metadata (fail-closed)", t.ID)
		}
		if pol.Permissions.ReadOnly && (*t.Risk.MutatesState || *t.Risk.ExternalSideEffects || *t.Risk.ReturnsSecrets) {
			return nil, fmt.Errorf("tool %q violates read-only policy profile %q", t.ID, pol.Profile)
		}

		// Load & compile Draft 2020-12 JSON Schema
		schPath := resolvePath(workRoot, t.InputSchemaRef)
		schBytes, err := os.ReadFile(schPath)
		if err != nil {
			return nil, fmt.Errorf("tool %q failed reading input schema %s: %w", t.ID, schPath, err)
		}
		var rawObj interface{}
		if err := json.Unmarshal(schBytes, &rawObj); err != nil {
			return nil, fmt.Errorf("tool %q schema JSON invalid: %w", t.ID, err)
		}
		canonBytes, err := lease.CanonicalizeJSON(rawObj)
		if err != nil {
			return nil, fmt.Errorf("tool %q schema canonicalization failed: %w", t.ID, err)
		}
		sum := sha256.Sum256(canonBytes)
		computedDigest := "sha256:" + hex.EncodeToString(sum[:])

		if cfg.Registry.RequireSchemaDigestMatch && t.SchemaDigest == "" {
			return nil, fmt.Errorf("tool %q missing required schema_digest (require_schema_digest_match=true)", t.ID)
		}
		if t.SchemaDigest != "" && t.SchemaDigest != computedDigest {
			return nil, fmt.Errorf("tool %q schema digest mismatch: declared=%s actual=%s", t.ID, t.SchemaDigest, computedDigest)
		}
		t.SchemaDigest = computedDigest
		t.RawInputSchema = rawObj

		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schBytes))
		if err != nil {
			return nil, fmt.Errorf("tool %q schema unmarshal error: %w", t.ID, err)
		}
		c := jsonschema.NewCompiler()
		c.AssertFormat()
		if err := c.AddResource(t.ID+".schema.json", doc); err != nil {
			return nil, fmt.Errorf("tool %q schema add resource failed: %w", t.ID, err)
		}
		compiled, err := c.Compile(t.ID + ".schema.json")
		if err != nil {
			return nil, fmt.Errorf("tool %q schema compile failed: %w", t.ID, err)
		}
		t.CompiledSchema = compiled

		t.CapabilityHash = lease.HashToolDefinition(t.ToToolCapability())
	}

	return &ValidatedBundle{
		Config:   cfg,
		Policy:   pol,
		Registry: reg,
		BaseDir:  workRoot,
	}, nil
}

func (t *ToolSpec) ToToolCapability() types.ToolCapability {
	return types.ToolCapability{
		Name:             t.ModelName,
		Description:      t.Description,
		ReadsUntrusted:   t.Risk.ReadsUntrusted != nil && *t.Risk.ReadsUntrusted,
		TouchesSensitive: t.Risk.TouchesSensitive != nil && *t.Risk.TouchesSensitive,
		MutatesState:     t.Risk.MutatesState != nil && *t.Risk.MutatesState,
		InputSchema:      t.RawInputSchema,
	}
}

func resolvePath(root, p string) string {
	if p == "" {
		return ""
	}
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(root, p)
}
