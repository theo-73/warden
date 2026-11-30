package evidence

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/hackathon-raptors/warden/pkg/lease"
)

const RedactionPolicyVersion = "redaction-v1"

type ToolSource struct {
	Connector        string `json:"connector"`
	ConnectorVersion string `json:"connector_version"`
	Environment      string `json:"environment"`
	ResourceScope    string `json:"resource_scope"`
	SourceType       string `json:"source_type,omitempty"`
}

type ToolRequestMeta struct {
	ToolID              string                 `json:"tool_id"`
	NormalizedArguments map[string]interface{} `json:"normalized_arguments"`
	RenderedQueryDigest string                 `json:"rendered_query_digest"`
}

type TimeRange struct {
	Start      string `json:"start"`
	End        string `json:"end"`
	ClockBasis string `json:"clock_basis"`
}

type CoverageStatus struct {
	Complete         bool     `json:"complete"`
	TimedOut         bool     `json:"timed_out"`
	Partial          bool     `json:"partial"`
	Stale            bool     `json:"stale,omitempty"`
	FreshnessSeconds float64  `json:"freshness_seconds,omitempty"`
	Warnings         []string `json:"warnings"`
}

type ToolResultEnvelope struct {
	Status       string                   `json:"status"`
	Source       ToolSource               `json:"source"`
	Request      ToolRequestMeta          `json:"request"`
	TimeRange    TimeRange                `json:"time_range"`
	Coverage     CoverageStatus           `json:"coverage"`
	Records      []map[string]interface{} `json:"records"`
	EvidenceIDs  []string                 `json:"evidence_ids"`
	DurationMs   int64                    `json:"duration_ms"`
	ErrorCode    string                   `json:"error_code,omitempty"`
	ErrorMessage string                   `json:"error_message,omitempty"`
}

type EvidenceTime struct {
	Start      string `json:"start,omitempty"`
	End        string `json:"end,omitempty"`
	ObservedAt string `json:"observed_at"`
}

type EvidenceRecord struct {
	EvidenceID             string                 `json:"evidence_id"`
	RunID                  string                 `json:"run_id"`
	Source                 string                 `json:"source"`
	ConnectorVersion       string                 `json:"connector_version"`
	RecordType             string                 `json:"record_type"`
	Environment            string                 `json:"environment"`
	Resource               map[string]interface{} `json:"resource"`
	RecordRef              map[string]interface{} `json:"record_ref"`
	Time                   EvidenceTime           `json:"time"`
	Summary                string                 `json:"summary"`
	SafeAttributes         map[string]interface{} `json:"safe_attributes,omitempty"`
	Units                  string                 `json:"units,omitempty"`
	Aggregation            string                 `json:"aggregation,omitempty"`
	UntrustedContent       bool                   `json:"untrusted_content"`
	QueryDigest            string                 `json:"query_digest"`
	ContentDigest          string                 `json:"content_digest"`
	RedactionApplied       bool                   `json:"redaction_applied"`
	RedactionPolicyVersion string                 `json:"redaction_policy_version"`
	Coverage               string                 `json:"coverage"`
	CreatedAt              string                 `json:"created_at"`
	NumericValues          []float64              `json:"numeric_values,omitempty"`
}

type HypothesisRecord struct {
	HypothesisID              string   `json:"hypothesis_id"`
	Statement                 string   `json:"statement"`
	Category                  string   `json:"category"`
	Services                  []string `json:"services"`
	Status                    string   `json:"status"`
	SupportingEvidenceIDs     []string `json:"supporting_evidence_ids"`
	CounterEvidenceIDs        []string `json:"counter_evidence_ids"`
	MissingEvidence           []string `json:"missing_evidence"`
	Confidence                string   `json:"confidence"`
	ConfidenceRationale       string   `json:"confidence_rationale"`
	NextDiscriminatingQuestion string  `json:"next_discriminating_question,omitempty"`
	CreatedAt                 string   `json:"created_at"`
	UpdatedAt                 string   `json:"updated_at"`
}

type ClaimScope struct {
	Service     string `json:"service,omitempty"`
	Environment string `json:"environment,omitempty"`
	WindowStart string `json:"window_start,omitempty"`
	WindowEnd   string `json:"window_end,omitempty"`
}

type ClaimRecord struct {
	ClaimID             string     `json:"claim_id"`
	Text                string     `json:"text"`
	Kind                string     `json:"kind"` // observation | inference | context | limitation
	EvidenceIDs         []string   `json:"evidence_ids"`
	CounterEvidenceIDs  []string   `json:"counter_evidence_ids,omitempty"`
	Scope               ClaimScope `json:"scope,omitempty"`
	ExpectedUnits       string     `json:"expected_units,omitempty"`
	Confidence          string     `json:"confidence,omitempty"`
	ConfidenceRationale string     `json:"confidence_rationale,omitempty"`
}

type PrimaryHypothesisSummary struct {
	ID                  string   `json:"id"`
	Statement           string   `json:"statement"`
	Status              string   `json:"status"`
	Confidence          string   `json:"confidence"`
	ConfidenceRationale string   `json:"confidence_rationale"`
	EvidenceIDs         []string `json:"evidence_ids"`
	CounterEvidenceIDs  []string `json:"counter_evidence_ids"`
}

type IncidentSummary struct {
	ID               string    `json:"id"`
	Environment      string    `json:"environment"`
	AffectedServices []string  `json:"affected_services"`
	Window           TimeRange `json:"window"`
}

type ReportSafety struct {
	PolicyProfile     string        `json:"policy_profile"`
	ReadOnly          bool          `json:"read_only"`
	MutationToolCalls int           `json:"mutation_tool_calls"`
	BlockedCalls      []interface{} `json:"blocked_calls"`
	AuditVerified     bool          `json:"audit_verified"`
}

type ReportUsage struct {
	ModelTurns       int      `json:"model_turns"`
	ToolCalls        int      `json:"tool_calls"`
	ElapsedMs        int64    `json:"elapsed_ms"`
	ModelTokens      *int64   `json:"model_tokens"`
	EstimatedCostUSD *float64 `json:"estimated_cost_usd"`
}

type VerificationCheck struct {
	Name    string `json:"name"`
	Passed  bool   `json:"passed"`
	Details string `json:"details"`
}

type ReportVerification struct {
	Passed   bool                `json:"passed"`
	Checks   []VerificationCheck `json:"checks"`
	Warnings []string            `json:"warnings"`
}

type InvestigationReport struct {
	ReportVersion         int                       `json:"report_version"`
	RunID                 string                    `json:"run_id"`
	Status                string                    `json:"status"`
	Incident              IncidentSummary           `json:"incident"`
	Summary               string                    `json:"summary"`
	PrimaryHypothesis     *PrimaryHypothesisSummary `json:"primary_hypothesis"`
	AlternativeHypotheses []HypothesisRecord        `json:"alternative_hypotheses"`
	Observations          []ClaimRecord             `json:"observations"`
	Inferences            []ClaimRecord             `json:"inferences"`
	Limitations           []string                  `json:"limitations"`
	MissingSignals        []string                  `json:"missing_signals"`
	RecommendedNextSteps  []string                  `json:"recommended_next_steps"`
	ActionsTaken          []string                  `json:"actions_taken"`
	Safety                ReportSafety              `json:"safety"`
	Usage                 ReportUsage               `json:"usage"`
	Verification          ReportVerification        `json:"verification"`
}

var sensitiveFieldNames = map[string]bool{
	"authorization":       true,
	"proxy-authorization": true,
	"cookie":              true,
	"set-cookie":          true,
	"password":            true,
	"passwd":              true,
	"secret":              true,
	"client_secret":       true,
	"api_key":             true,
	"apikey":              true,
	"x-api-key":           true,
	"token":               true,
	"access_token":        true,
	"refresh_token":       true,
	"id_token":            true,
	"private_key":         true,
	"credential":          true,
	"credentials":         true,
	"aws_secret_access_key": true,
	"warden_master_secret":  true,
}

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)Bearer\s+[A-Za-z0-9\-._~+/]+=*`),
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
	regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
	regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`),
	regexp.MustCompile(`\bgh[pousr]_[0-9A-Za-z]{20,}\b`),
	regexp.MustCompile(`\bsk-[0-9A-Za-z]{20,}\b`),
	regexp.MustCompile(`(?i)(api_key|token|secret|password|passwd|authorization)=([^&\s"']+)`),
	regexp.MustCompile(`https?://[^/\s:@]+:[^/\s@]+@`),
}

// RedactString scrubs credentials, bearer tokens, API keys, and query secrets.
func RedactString(s string) (string, bool) {
	if s == "" {
		return s, false
	}
	redacted := s
	changed := false

	// Scrub URL query params & userinfo if string contains URLs
	if strings.Contains(redacted, "http://") || strings.Contains(redacted, "https://") {
		words := strings.Fields(redacted)
		for i, w := range words {
			if strings.HasPrefix(w, "http://") || strings.HasPrefix(w, "https://") {
				if u, err := url.Parse(w); err == nil {
					mod := false
					if u.User != nil {
						u.User = url.User("REDACTED")
						mod = true
					}
					q := u.Query()
					for k := range q {
						lk := strings.ToLower(k)
						if sensitiveFieldNames[lk] || strings.Contains(lk, "token") || strings.Contains(lk, "key") || strings.Contains(lk, "secret") {
							q.Set(k, "REDACTED")
							mod = true
						}
					}
					if mod {
						u.RawQuery = q.Encode()
						words[i] = u.String()
						changed = true
					}
				}
			}
		}
		if changed {
			redacted = strings.Join(words, " ")
		}
	}

	for _, re := range secretPatterns {
		if re.MatchString(redacted) {
			redacted = re.ReplaceAllString(redacted, "[REDACTED_SECRET]")
			changed = true
		}
	}
	return redacted, changed
}

// RedactMap recursively applies field-aware allowlisting/scrubbing and regex redaction.
func RedactMap(in map[string]interface{}) (map[string]interface{}, bool) {
	if in == nil {
		return nil, false
	}
	out := make(map[string]interface{}, len(in))
	changed := false
	for k, v := range in {
		lk := strings.ToLower(strings.TrimSpace(k))
		if sensitiveFieldNames[lk] {
			out[k] = "[REDACTED]"
			changed = true
			continue
		}
		rv, c := RedactValue(v)
		if c {
			changed = true
		}
		out[k] = rv
	}
	return out, changed
}

func RedactValue(v interface{}) (interface{}, bool) {
	switch val := v.(type) {
	case string:
		return RedactString(val)
	case map[string]interface{}:
		return RedactMap(val)
	case []interface{}:
		out := make([]interface{}, len(val))
		changed := false
		for i, item := range val {
			rv, c := RedactValue(item)
			if c {
				changed = true
			}
			out[i] = rv
		}
		return out, changed
	case []map[string]interface{}:
		out := make([]map[string]interface{}, len(val))
		changed := false
		for i, item := range val {
			rm, c := RedactMap(item)
			if c {
				changed = true
			}
			out[i] = rm
		}
		return out, changed
	default:
		return v, false
	}
}

func GenerateEvidenceID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "ev_" + hex.EncodeToString(b)
}

func ComputeDigest(v interface{}) string {
	b, err := lease.CanonicalizeJSON(v)
	if err != nil {
		return "sha256:error"
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Ledger maintains all authoritative Warden-minted evidence records and CaMeL provenance allowlists for one run.
type Ledger struct {
	mu               sync.RWMutex
	runID            string
	records          map[string]EvidenceRecord
	ordered          []EvidenceRecord
	discoveredTraces map[string]bool // Provenance allowlist: trace_ids returned by find_traces
}

func NewLedger(runID string) *Ledger {
	return &Ledger{
		runID:            runID,
		records:          make(map[string]EvidenceRecord),
		discoveredTraces: make(map[string]bool),
	}
}

func (l *Ledger) RegisterDiscoveredTraceID(traceID string) {
	if traceID == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.discoveredTraces[strings.ToLower(traceID)] = true
}

func (l *Ledger) IsTraceIDDiscovered(traceID string) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.discoveredTraces[strings.ToLower(traceID)]
}

func (l *Ledger) Add(rec EvidenceRecord) EvidenceRecord {
	l.mu.Lock()
	defer l.mu.Unlock()

	if rec.EvidenceID == "" {
		rec.EvidenceID = GenerateEvidenceID()
	}
	rec.RunID = l.runID
	rec.RedactionPolicyVersion = RedactionPolicyVersion
	if rec.CreatedAt == "" {
		rec.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	// Redact summary & attributes defensively before persisting
	if cleanSummary, changed := RedactString(rec.Summary); changed {
		rec.Summary = cleanSummary
		rec.RedactionApplied = true
	}
	if rec.SafeAttributes != nil {
		if cleanAttrs, changed := RedactMap(rec.SafeAttributes); changed {
			rec.SafeAttributes = cleanAttrs
			rec.RedactionApplied = true
		}
	}
	rec.ContentDigest = ComputeDigest(map[string]interface{}{
		"source":          rec.Source,
		"record_type":     rec.RecordType,
		"record_ref":      rec.RecordRef,
		"time":            rec.Time,
		"summary":         rec.Summary,
		"safe_attributes": rec.SafeAttributes,
		"units":           rec.Units,
	})

	l.records[rec.EvidenceID] = rec
	l.ordered = append(l.ordered, rec)
	return rec
}

func (l *Ledger) Get(id string) (EvidenceRecord, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	r, ok := l.records[id]
	return r, ok
}

func (l *Ledger) List() []EvidenceRecord {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]EvidenceRecord, len(l.ordered))
	copy(out, l.ordered)
	return out
}
