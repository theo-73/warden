package session

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/hackathon-raptors/warden/internal/config"
	"github.com/hackathon-raptors/warden/internal/connectors"
	"github.com/hackathon-raptors/warden/internal/evidence"
	"github.com/hackathon-raptors/warden/internal/verification"
	"github.com/hackathon-raptors/warden/pkg/audit"
	"github.com/hackathon-raptors/warden/pkg/breakers"
	"github.com/hackathon-raptors/warden/pkg/lease"
	"github.com/hackathon-raptors/warden/pkg/sandbox"
	"github.com/hackathon-raptors/warden/pkg/state"
	"github.com/hackathon-raptors/warden/pkg/types"
)

type AlertInput struct {
	IncidentID string `json:"incident_id"`
	Environment string `json:"environment"`
	Service    string `json:"service"`
	Severity   string `json:"severity"`
	Symptom    string `json:"symptom"`
	StartedAt  string `json:"started_at"`
	DetectedAt string `json:"detected_at"`
	Summary    string `json:"summary"`
}

type RunManifest struct {
	RunID                 string                 `json:"run_id"`
	SessionID             string                 `json:"session_id"`
	Status                string                 `json:"status"`
	StartedAt             string                 `json:"started_at"`
	EndedAt               string                 `json:"ended_at,omitempty"`
	OS                    string                 `json:"os"`
	Arch                  string                 `json:"arch"`
	GoVersion             string                 `json:"go_version"`
	ModelProvider         string                 `json:"model_provider"`
	ModelID               string                 `json:"model_id"`
	ModelSDK              string                 `json:"model_sdk"`
	PolicyProfile         string                 `json:"policy_profile"`
	LeaseID               string                 `json:"lease_id"`
	IncidentID            string                 `json:"incident_id"`
	Environment           string                 `json:"environment"`
	AllowedServices       []string               `json:"allowed_services"`
	WindowStart           string                 `json:"window_start"`
	WindowEnd             string                 `json:"window_end"`
	BaselineStart         string                 `json:"baseline_start"`
	RedactionPolicyVer    string                 `json:"redaction_policy_version"`
	ToolCalls             int                    `json:"tool_calls"`
	ModelTurns            int                    `json:"model_turns"`
	TotalOutputBytes      int64                  `json:"total_output_bytes"`
	AuditVerified         bool                   `json:"audit_verified"`
	TerminationConfirmed  *bool                  `json:"termination_confirmed,omitempty"`
	Limits                map[string]interface{} `json:"limits"`
}

type RunSession struct {
	mu           sync.Mutex
	RunID        string
	SessionID    string
	SessionAuth  string
	MasterSecret string
	Lease        *types.LeaseToken
	Bundle       *config.ValidatedBundle
	Connectors   *connectors.Manager
	Ledger       *evidence.Ledger
	Audit        *audit.HashChainedAuditLogger
	StateMachine *state.StateMachine
	Repetition   *breakers.RepetitionBreaker
	Spend        *breakers.SpendBreaker

	Alert         AlertInput
	WindowStart   time.Time
	WindowEnd     time.Time
	BaselineStart time.Time
	AllowedSvcMap map[string]bool

	RunDir           string
	LifecycleState   string
	GatewayURL       string
	listener         net.Listener
	httpServer       *http.Server
	sem              chan struct{}
	runCtx           context.Context
	runCancel        context.CancelFunc
	toolCalls        int
	modelTurns       int
	totalOutputBytes int64
	modelTokens      int64
	estimatedCostUSD float64
	blockedCalls     []interface{}
	startedAt        time.Time
	reportSchema     *jsonschema.Schema
	job              *sandbox.JobObject
	revoked          bool
	finalized        bool
	toolsByModelName map[string]config.ToolSpec
	OnEvent          func(eventType string, payload map[string]interface{})
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func NewRunSession(
	bundle *config.ValidatedBundle,
	alert AlertInput,
	windowDuration time.Duration,
	masterSecret string,
	connMgr *connectors.Manager,
) (*RunSession, error) {
	if masterSecret == "" {
		return nil, fmt.Errorf("master signing secret is required")
	}
	// Validate environment & primary service strictly against config allowlists
	envOK := false
	for _, e := range bundle.Config.Incident.AllowedEnvironments {
		if e == alert.Environment {
			envOK = true
			break
		}
	}
	if !envOK {
		return nil, fmt.Errorf("environment %q not in allowed_environments %v", alert.Environment, bundle.Config.Incident.AllowedEnvironments)
	}

	svcMap := make(map[string]bool)
	for _, s := range bundle.Config.Incident.AllowedServices {
		svcMap[s] = true
	}
	if !svcMap[alert.Service] {
		return nil, fmt.Errorf("alert service %q not in allowed_services", alert.Service)
	}

	maxWin := time.Duration(bundle.Config.Incident.MaxWindowSeconds) * time.Second
	if windowDuration <= 0 {
		windowDuration = time.Duration(bundle.Config.Incident.DefaultWindowSeconds) * time.Second
	}
	if windowDuration > maxWin {
		return nil, fmt.Errorf("requested window %v exceeds max_window_seconds (%v)", windowDuration, maxWin)
	}

	detectedAt, err := time.Parse(time.RFC3339, alert.DetectedAt)
	if err != nil {
		detectedAt = time.Now().UTC()
	}
	startedAt, err := time.Parse(time.RFC3339, alert.StartedAt)
	if err != nil {
		startedAt = detectedAt.Add(-windowDuration / 2)
	}
	winEnd := detectedAt.Add(5 * time.Minute)
	winStart := winEnd.Add(-windowDuration)
	if startedAt.Before(winStart) {
		winStart = startedAt.Add(-5 * time.Minute)
	}
	if winEnd.Sub(winStart) > maxWin {
		winStart = winEnd.Add(-maxWin)
	}
	baselineStart := winStart.Add(-time.Duration(bundle.Config.Incident.BaselineWindowSeconds) * time.Second)

	runID := "run_" + time.Now().UTC().Format("20060102T150405") + "_" + randomHex(4)
	sessionID := "sess_" + randomHex(8)
	sessionAuth := randomHex(24)

	runsDir := bundle.Config.Storage.RunsDirectory
	if !filepath.IsAbs(runsDir) {
		runsDir = filepath.Join(bundle.BaseDir, runsDir)
	}
	runDir := filepath.Join(runsDir, runID)
	if err := os.MkdirAll(filepath.Join(runDir, "evidence"), 0700); err != nil {
		return nil, fmt.Errorf("failed creating run directory: %w", err)
	}

	auditPath := filepath.Join(runDir, "audit.jsonl")
	auditLogger, err := audit.NewAuditLogger(auditPath)
	if err != nil {
		return nil, fmt.Errorf("failed initializing run audit logger: %w", err)
	}
	auditLogger.SyncOnWrite = bundle.Config.Storage.AuditSyncCriticalEvents

	// Build reviewed tool set for lease (read-only only!)
	allowedTools := make([]string, 0)
	toolHashes := make(map[string]string)
	byName := make(map[string]config.ToolSpec)
	for _, t := range bundle.Registry.Tools {
		if !t.Enabled {
			continue
		}
		if bundle.Policy.Permissions.ReadOnly && (t.Risk.MutatesState != nil && *t.Risk.MutatesState) {
			continue
		}
		allowedTools = append(allowedTools, t.ModelName)
		toolHashes[t.ModelName] = t.CapabilityHash
		byName[t.ModelName] = t
	}

	repThreshold := 2
	if rawRep, ok := bundle.Policy.Limits["max_repeated_fingerprint"]; ok {
		switch v := rawRep.(type) {
		case int:
			if v > 0 {
				repThreshold = v
			}
		case int64:
			if v > 0 {
				repThreshold = int(v)
			}
		case float64:
			if v > 0 {
				repThreshold = int(v)
			}
		}
	}

	budgetCents := int64(500)
	if bundle.Config.Model.MaxEstimatedCostMicroUSD > 0 {
		// Convert microUSD ceiling to cents (1 cent = 10,000 microUSD), minimum 100c for internal tool calls
		converted := bundle.Config.Model.MaxEstimatedCostMicroUSD / 10000
		if converted > budgetCents {
			budgetCents = converted
		}
	}

	leaseToken, err := lease.IssueLease(
		masterSecret,
		allowedTools,
		budgetCents,
		int64(bundle.Config.Runtime.MaxWallTimeSeconds+30),
		toolHashes,
	)
	if err != nil {
		return nil, fmt.Errorf("failed issuing session lease: %w", err)
	}

	if connMgr == nil {
		connMgr = connectors.NewManager(bundle.Config, bundle.BaseDir)
	}

	// Compile report schema if available
	var reportSch *jsonschema.Schema
	rptSchemaPath := filepath.Join(bundle.BaseDir, "schemas", "report-v1.schema.json")
	if rawRptSch, err := os.ReadFile(rptSchemaPath); err == nil {
		if doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(rawRptSch)); err == nil {
			c := jsonschema.NewCompiler()
			if err := c.AddResource("report-v1.schema.json", doc); err == nil {
				reportSch, _ = c.Compile("report-v1.schema.json")
			}
		}
	}

	runCtx, runCancel := context.WithTimeout(
		context.Background(),
		time.Duration(bundle.Config.Runtime.MaxWallTimeSeconds)*time.Second,
	)

	s := &RunSession{
		RunID:            runID,
		SessionID:        sessionID,
		SessionAuth:      sessionAuth,
		MasterSecret:     masterSecret,
		Lease:            leaseToken,
		Bundle:           bundle,
		Connectors:       connMgr,
		Ledger:           evidence.NewLedger(runID),
		Audit:            auditLogger,
		StateMachine:     state.NewStateMachine(bundle.Config.Runtime.MaxWallTimeSeconds),
		Repetition:       breakers.NewRepetitionBreaker(repThreshold),
		Spend:            breakers.NewSpendBreaker(budgetCents),
		Alert:            alert,
		WindowStart:      winStart.UTC(),
		WindowEnd:        winEnd.UTC(),
		BaselineStart:    baselineStart.UTC(),
		AllowedSvcMap:    svcMap,
		RunDir:           runDir,
		LifecycleState:   "CONTEXT_READY",
		sem:              make(chan struct{}, bundle.Config.Runtime.MaxConcurrentCalls),
		runCtx:           runCtx,
		runCancel:        runCancel,
		startedAt:        time.Now(),
		reportSchema:     reportSch,
		toolsByModelName: byName,
	}

	if err := s.writeInitialArtifacts(); err != nil {
		runCancel()
		return nil, err
	}

	_, _ = s.Audit.LogEvent("RUN_CREATED", leaseToken.Payload.LeaseID, map[string]interface{}{
		"run_id":         runID,
		"session_id":     sessionID,
		"policy_profile": bundle.Config.Runtime.PolicyProfile,
		"environment":    alert.Environment,
		"service":        alert.Service,
		"window_start":   s.WindowStart.Format(time.RFC3339),
		"window_end":     s.WindowEnd.Format(time.RFC3339),
	})

	return s, nil
}

func (s *RunSession) SetJobObject(j *sandbox.JobObject) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.job = j
}

func (s *RunSession) StartGateway() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	s.listener = ln
	s.GatewayURL = "http://" + ln.Addr().String()
	s.httpServer = &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 3 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	go func() {
		_ = s.httpServer.Serve(ln)
	}()
	return s.GatewayURL, nil
}

func (s *RunSession) CloseGateway() {
	s.runCancel()
	if s.StateMachine != nil {
		s.StateMachine.Destroy()
	}
	if s.httpServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = s.httpServer.Shutdown(ctx)
	}
}

func (s *RunSession) emitLive(eventType string, payload map[string]interface{}) {
	if s.OnEvent != nil {
		s.OnEvent(eventType, payload)
	}
}

func (s *RunSession) checkSessionRequestAuth(r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return false
	}
	tok := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	if subtle.ConstantTimeCompare([]byte(tok), []byte(s.SessionAuth)) != 1 {
		return false
	}
	if rid := r.Header.Get("X-Warden-Run-ID"); rid != "" && rid != s.RunID {
		return false
	}
	return true
}

func (s *RunSession) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/v1/context", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkSessionRequestAuth(r) {
			writeJSONError(w, http.StatusUnauthorized, "AUTH_INVALID", "Unauthorized session")
			return
		}
		s.mu.Lock()
		remCalls := s.Bundle.Config.Runtime.MaxToolCalls - s.toolCalls
		s.mu.Unlock()
		if remCalls < 0 {
			remCalls = 0
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"run_id":         s.RunID,
			"session_id":     s.SessionID,
			"policy_profile": s.Bundle.Config.Runtime.PolicyProfile,
			"incident": map[string]interface{}{
				"id":               s.Alert.IncidentID,
				"environment":      s.Alert.Environment,
				"service":          s.Alert.Service,
				"severity":         s.Alert.Severity,
				"symptom":          s.Alert.Symptom,
				"summary":          s.Alert.Summary,
				"window_start":     s.WindowStart.Format(time.RFC3339),
				"window_end":       s.WindowEnd.Format(time.RFC3339),
				"baseline_start":   s.BaselineStart.Format(time.RFC3339),
				"allowed_services": s.Bundle.Config.Incident.AllowedServices,
			},
			"limits": map[string]interface{}{
				"max_model_turns":        s.Bundle.Config.Runtime.MaxModelTurns,
				"max_tool_calls":         s.Bundle.Config.Runtime.MaxToolCalls,
				"max_wall_time_seconds":  s.Bundle.Config.Runtime.MaxWallTimeSeconds,
				"max_total_output_bytes": s.Bundle.Config.Runtime.MaxTotalOutputBytes,
				"remaining_tool_calls":   remCalls,
			},
			"model": map[string]interface{}{
				"temperature":                s.Bundle.Config.Model.Temperature,
				"max_output_tokens":          s.Bundle.Config.Model.MaxOutputTokens,
				"request_timeout_seconds":    s.Bundle.Config.Model.RequestTimeoutSeconds,
				"max_estimated_cost_microusd": s.Bundle.Config.Model.MaxEstimatedCostMicroUSD,
			},
		})
	})

	mux.HandleFunc("/v1/tools", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkSessionRequestAuth(r) {
			writeJSONError(w, http.StatusUnauthorized, "AUTH_INVALID", "Unauthorized session")
			return
		}
		tools := make([]map[string]interface{}, 0, len(s.toolsByModelName))
		for _, t := range s.Bundle.Registry.Tools {
			if _, ok := s.toolsByModelName[t.ModelName]; !ok {
				continue
			}
			tools = append(tools, map[string]interface{}{
				"id":            t.ID,
				"name":          t.ModelName,
				"description":   t.Description,
				"input_schema":  t.RawInputSchema,
				"schema_digest": t.SchemaDigest,
				"read_only":     !(t.Risk.MutatesState != nil && *t.Risk.MutatesState),
			})
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"tools": tools})
	})

	mux.HandleFunc("/v1/tools/call", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "ARGS_INVALID", "POST required")
			return
		}
		if !s.checkSessionRequestAuth(r) {
			writeJSONError(w, http.StatusUnauthorized, "AUTH_INVALID", "Unauthorized session")
			return
		}
		maxReqBytes := s.Bundle.Config.Server.MaxRequestBytes
		if maxReqBytes <= 0 {
			maxReqBytes = 1 << 20
		}
		rawBody, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxReqBytes))
		if err != nil {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "RESULT_TOO_LARGE", "Request exceeds 1 MiB cap")
			return
		}
		if err := lease.ValidateJSONSafety(rawBody, 32); err != nil {
			writeJSONError(w, http.StatusBadRequest, "ARGS_INVALID", "Malformed or unsafe JSON")
			return
		}
		var req struct {
			CallID    string                 `json:"call_id"`
			ToolName  string                 `json:"tool_name"`
			Arguments map[string]interface{} `json:"arguments"`
			Rationale string                 `json:"rationale"`
		}
		if err := json.Unmarshal(rawBody, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "ARGS_INVALID", "Invalid request body")
			return
		}
		leaseHdr := r.Header.Get("X-Warden-Lease")
		code, envRes := s.ExecuteToolCall(r.Context(), leaseHdr, req.CallID, req.ToolName, req.Arguments, req.Rationale)
		statusHTTP := http.StatusOK
		if code != "" {
			statusHTTP = http.StatusForbidden
		}
		writeJSON(w, statusHTTP, envRes)
	})

	mux.HandleFunc("/v1/hypotheses", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "ARGS_INVALID", "POST required")
			return
		}
		if !s.checkSessionRequestAuth(r) {
			writeJSONError(w, http.StatusUnauthorized, "AUTH_INVALID", "Unauthorized session")
			return
		}
		rawBody, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256*1024))
		if err != nil {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "ARGS_INVALID", "Body too large")
			return
		}
		var hyp evidence.HypothesisRecord
		if err := json.Unmarshal(rawBody, &hyp); err != nil {
			writeJSONError(w, http.StatusBadRequest, "ARGS_INVALID", "Invalid hypothesis JSON")
			return
		}
		// Reject fabricated evidence IDs in hypothesis updates
		for _, id := range append(append([]string{}, hyp.SupportingEvidenceIDs...), hyp.CounterEvidenceIDs...) {
			if _, ok := s.Ledger.Get(id); !ok {
				writeJSONError(w, http.StatusBadRequest, "ARGS_INVALID", fmt.Sprintf("unknown evidence_id %q", id))
				return
			}
		}
		s.mu.Lock()
		if s.revoked {
			s.mu.Unlock()
			writeJSONError(w, http.StatusForbidden, "RUN_NOT_ACTIVE", "Run session is not active")
			return
		}
		s.mu.Unlock()
		if err := s.appendJSONL("hypotheses.jsonl", hyp); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed recording hypothesis")
			return
		}
		s.emitLive("hypothesis", map[string]interface{}{
			"run_id":        s.RunID,
			"hypothesis_id": hyp.HypothesisID,
			"statement":     hyp.Statement,
			"status":        hyp.Status,
			"confidence":    hyp.Confidence,
		})
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
	})

	mux.HandleFunc("/v1/model-events", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !s.checkSessionRequestAuth(r) {
			writeJSONError(w, http.StatusUnauthorized, "AUTH_INVALID", "Unauthorized")
			return
		}
		rawBody, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256*1024))
		if err != nil {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "ARGS_INVALID", "Body too large")
			return
		}
		var evt map[string]interface{}
		if err := json.Unmarshal(rawBody, &evt); err != nil {
			writeJSONError(w, http.StatusBadRequest, "ARGS_INVALID", "Invalid JSON")
			return
		}
		s.mu.Lock()
		if s.revoked {
			s.mu.Unlock()
			writeJSONError(w, http.StatusForbidden, "RUN_NOT_ACTIVE", "Run session is not active")
			return
		}
		if s.Bundle.Config.Runtime.MaxModelTurns > 0 && s.modelTurns >= s.Bundle.Config.Runtime.MaxModelTurns {
			s.mu.Unlock()
			writeJSONError(w, http.StatusTooManyRequests, "BUDGET_EXCEEDED", "Maximum model turns exceeded")
			return
		}
		s.modelTurns++
		if tokRaw, ok := evt["token_count"].(float64); ok && tokRaw > 0 {
			s.modelTokens += int64(tokRaw)
			// Conservative microUSD estimate (~$0.50 / 1M blended tokens = 0.5 microUSD/token)
			s.estimatedCostUSD = float64(s.modelTokens) * 0.0000005
		}
		s.mu.Unlock()
		_ = s.appendJSONL("model-events.jsonl", evt)
		s.emitLive("model_event", evt)
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
	})

	mux.HandleFunc("/v1/report", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !s.checkSessionRequestAuth(r) {
			writeJSONError(w, http.StatusUnauthorized, "AUTH_INVALID", "Unauthorized")
			return
		}
		s.mu.Lock()
		revoked := s.revoked
		s.mu.Unlock()
		if revoked {
			writeJSONError(w, http.StatusForbidden, "RUN_NOT_ACTIVE", "Run session already finalized or cancelled")
			return
		}
		rawBody, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 512*1024))
		if err != nil {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "ARGS_INVALID", "Body too large")
			return
		}
		var proposal evidence.InvestigationReport
		if err := json.Unmarshal(rawBody, &proposal); err != nil {
			writeJSONError(w, http.StatusBadRequest, "ARGS_INVALID", "Invalid report JSON")
			return
		}
		verified := s.FinalizeReport(proposal)
		writeJSON(w, http.StatusOK, verified)
	})

	mux.HandleFunc("/v1/cancel", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !s.checkSessionRequestAuth(r) {
			writeJSONError(w, http.StatusUnauthorized, "AUTH_INVALID", "Unauthorized")
			return
		}
		res := s.Cancel("Operator cancellation requested")
		writeJSON(w, http.StatusOK, res)
	})

	return mux
}

// ExecuteToolCall enforces the full Go authorization & execution pipeline.
func (s *RunSession) ExecuteToolCall(
	ctx context.Context,
	rawLease string,
	callID string,
	toolName string,
	args map[string]interface{},
	rationale string,
) (string, evidence.ToolResultEnvelope) {
	started := time.Now()
	deny := func(code, msg string) (string, evidence.ToolResultEnvelope) {
		s.mu.Lock()
		s.blockedCalls = append(s.blockedCalls, map[string]interface{}{
			"tool_name": toolName,
			"code":      code,
			"reason":    msg,
			"at":        time.Now().UTC().Format(time.RFC3339),
		})
		s.mu.Unlock()
		if _, aErr := s.Audit.LogEvent("TOOL_DENIED", s.Lease.Payload.LeaseID, map[string]interface{}{
			"run_id":                s.RunID,
			"tool_name":             toolName,
			"decision":              "BLOCKED",
			"error_code":            code,
			"rationale":             msg,
			"gen_ai.operation.name": "execute_tool",
			"gen_ai.tool.name":      toolName,
			"gen_ai.tool.call.id":   callID,
		}); aErr != nil && s.Bundle.Config.Runtime.StrictAudit {
			s.StateMachine.TripBreaker("AUDIT_UNAVAILABLE", "Critical audit write failed")
		}
		s.emitLive("tool_call", map[string]interface{}{
			"run_id":     s.RunID,
			"tool_name":  toolName,
			"arguments":  args,
			"decision":   "BLOCKED",
			"error_code": code,
			"error":      msg,
		})
		return code, evidence.ToolResultEnvelope{
			Status:       "denied",
			Source:       evidence.ToolSource{Connector: "warden-policy", ConnectorVersion: "v1", Environment: s.Alert.Environment, ResourceScope: "run:" + s.RunID},
			Request:      evidence.ToolRequestMeta{ToolID: toolName, NormalizedArguments: args, RenderedQueryDigest: evidence.ComputeDigest(args)},
			TimeRange:    evidence.TimeRange{Start: s.WindowStart.Format(time.RFC3339), End: s.WindowEnd.Format(time.RFC3339), ClockBasis: "UTC"},
			Coverage:     evidence.CoverageStatus{Complete: false, Warnings: []string{msg}},
			Records:      []map[string]interface{}{},
			EvidenceIDs:  []string{},
			DurationMs:   time.Since(started).Milliseconds(),
			ErrorCode:    code,
			ErrorMessage: msg,
		}
	}

	s.mu.Lock()
	if s.revoked || s.LifecycleState == "CANCELLED" || s.LifecycleState == "COMPLETED" {
		s.mu.Unlock()
		return deny("RUN_NOT_ACTIVE", "Run session is not active")
	}
	s.LifecycleState = "INVESTIGATING"
	s.mu.Unlock()

	if s.StateMachine.GetState() != types.StateActive {
		return deny("RUN_NOT_ACTIVE", fmt.Sprintf("Policy state is %s", s.StateMachine.GetState()))
	}

	// Lease validation
	if rawLease == "" {
		return deny("LEASE_INVALID", "Missing X-Warden-Lease token")
	}
	tok, err := lease.DeserializeToken(rawLease)
	if err != nil {
		return deny("LEASE_INVALID", "Malformed lease token")
	}
	valid, reason, effective := lease.VerifyLease(tok, s.MasterSecret)
	if !valid || effective == nil {
		if strings.Contains(reason, "expired") {
			return deny("LEASE_EXPIRED", reason)
		}
		return deny("LEASE_INVALID", reason)
	}
	if tok.Payload.LeaseID != s.Lease.Payload.LeaseID {
		return deny("LEASE_INVALID", "Cross-run lease replay rejected")
	}

	// Tool lookup & allowlist
	spec, exists := s.toolsByModelName[toolName]
	if !exists {
		return deny("TOOL_UNKNOWN", fmt.Sprintf("Tool %q is not in reviewed registry", toolName))
	}
	if !effective.AllowedTools[toolName] {
		return deny("TOOL_NOT_ALLOWED", fmt.Sprintf("Tool %q not permitted by lease", toolName))
	}
	if s.Bundle.Policy.Permissions.ReadOnly && (spec.Risk.MutatesState != nil && *spec.Risk.MutatesState) {
		return deny("SCOPE_DENIED", "Mutation tool prohibited in read-only profile")
	}

	// Schema digest check
	if pinned, ok := tok.Payload.ToolSchemaHashes[toolName]; !ok || pinned != spec.CapabilityHash {
		s.StateMachine.TripBreaker("SCHEMA_DRIFT", fmt.Sprintf("Schema digest mismatch on %s", toolName))
		return deny("SCHEMA_MISMATCH", "Active schema digest does not match leased digest")
	}

	// Compiled JSON Schema argument validation
	if args == nil {
		args = map[string]interface{}{}
	}
	argBytes, _ := json.Marshal(args)
	normArgs, nErr := jsonschema.UnmarshalJSON(bytes.NewReader(argBytes))
	if nErr != nil || spec.CompiledSchema == nil {
		return deny("ARGS_INVALID", "Invalid arguments")
	}
	if vErr := spec.CompiledSchema.Validate(normArgs); vErr != nil {
		return deny("ARGS_INVALID", fmt.Sprintf("Schema validation failed: %v", vErr))
	}

	// Semantic scope check (service, environment, time bounds)
	if svc, ok := args["service"].(string); ok && svc != "" {
		if !s.AllowedSvcMap[svc] {
			return deny("SCOPE_DENIED", fmt.Sprintf("Service %q outside allowed incident scope", svc))
		}
	}
	if envArg, ok := args["environment"].(string); ok && envArg != "" && envArg != s.Alert.Environment {
		return deny("SCOPE_DENIED", fmt.Sprintf("Environment %q outside incident scope", envArg))
	}
	if stStr, ok := args["start_time"].(string); ok {
		enStr, _ := args["end_time"].(string)
		stT, err1 := time.Parse(time.RFC3339, stStr)
		enT, err2 := time.Parse(time.RFC3339, enStr)
		if err1 != nil || err2 != nil || !stT.Before(enT) {
			return deny("ARGS_INVALID", "start_time must be strictly before end_time (RFC3339)")
		}
		skew := time.Duration(s.Bundle.Config.Incident.AllowedClockSkewSeconds) * time.Second
		if stT.Before(s.BaselineStart.Add(-skew)) || enT.After(s.WindowEnd.Add(skew)) {
			return deny("SCOPE_DENIED", "Requested time range exceeds incident/baseline scope")
		}
		maxWin := time.Duration(s.Bundle.Config.Incident.MaxWindowSeconds) * time.Second
		if enT.Sub(stT) > maxWin {
			return deny("SCOPE_DENIED", "Requested window duration exceeds max_window_seconds")
		}
	}

	// Budget, call cap, total bytes cap, and repetition checks
	s.mu.Lock()
	if s.toolCalls >= s.Bundle.Config.Runtime.MaxToolCalls {
		s.mu.Unlock()
		return deny("BUDGET_EXCEEDED", "Maximum tool calls limit reached")
	}
	if s.totalOutputBytes >= s.Bundle.Config.Runtime.MaxTotalOutputBytes {
		s.mu.Unlock()
		return deny("BUDGET_EXCEEDED", "Maximum total output bytes limit reached")
	}
	s.toolCalls++
	s.mu.Unlock()

	if isLoop, cnt := s.Repetition.RecordCall(toolName, args); isLoop {
		s.StateMachine.TripBreaker("LOOP", fmt.Sprintf("Repeated call threshold (%d) exceeded", cnt))
		return deny("REPETITION_BLOCKED", fmt.Sprintf("Repeated identical query blocked (%d)", cnt))
	}

	cost := spec.Limits.CostCents
	if !s.Spend.Reserve(cost) {
		return deny("BUDGET_EXCEEDED", "Run budget exhausted")
	}

	// Concurrency slot acquisition
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-s.runCtx.Done():
		s.Spend.Release(cost)
		return deny("CANCELLED", "Run cancelled or timed out while waiting for slot")
	case <-ctx.Done():
		s.Spend.Release(cost)
		return deny("CANCELLED", "Request cancelled")
	}

	if _, aErr := s.Audit.LogEvent("TOOL_AUTHORIZED", tok.Payload.LeaseID, map[string]interface{}{
		"run_id":                s.RunID,
		"tool_id":               spec.ID,
		"schema_digest":         spec.SchemaDigest,
		"decision":              "ALLOWED",
		"rationale":             rationale,
		"gen_ai.operation.name": "execute_tool",
		"gen_ai.tool.name":      toolName,
		"gen_ai.tool.call.id":   callID,
		"gen_ai.conversation.id": s.RunID,
	}); aErr != nil && s.Bundle.Config.Runtime.StrictAudit {
		s.Spend.Release(cost)
		s.StateMachine.TripBreaker("AUDIT_UNAVAILABLE", "Critical audit write failed")
		return deny("AUDIT_UNAVAILABLE", "Strict audit failure locked run")
	}

	// Execute connector under merged runCtx + request ctx
	execCtx, cancel := context.WithCancel(s.runCtx)
	defer cancel()
	go func() {
		select {
		case <-ctx.Done():
			cancel()
		case <-execCtx.Done():
		}
	}()

	envRes := s.Connectors.Execute(execCtx, spec.ID, args, s.Ledger, s.Alert.Environment)
	s.Spend.Commit(cost)

	// Enforce total output byte budget
	resBytes, _ := json.Marshal(envRes)
	s.mu.Lock()
	s.totalOutputBytes += int64(len(resBytes))
	s.mu.Unlock()

	// Persist newly minted evidence records
	for _, evID := range envRes.EvidenceIDs {
		if rec, ok := s.Ledger.Get(evID); ok {
			b, _ := json.MarshalIndent(rec, "", "  ")
			_ = os.WriteFile(filepath.Join(s.RunDir, "evidence", evID+".json"), b, 0600)
		}
	}

	_ = s.appendJSONL("tool-events.jsonl", map[string]interface{}{
		"call_id":      callID,
		"tool_id":      spec.ID,
		"tool_name":    toolName,
		"rationale":    rationale,
		"status":       envRes.Status,
		"evidence_ids": envRes.EvidenceIDs,
		"duration_ms":  envRes.DurationMs,
		"timestamp":    time.Now().UTC().Format(time.RFC3339),
	})

	_, _ = s.Audit.LogEvent("TOOL_RESULT", tok.Payload.LeaseID, map[string]interface{}{
		"run_id":        s.RunID,
		"tool_id":       spec.ID,
		"decision":      "ALLOWED",
		"status":        envRes.Status,
		"evidence_ids":  envRes.EvidenceIDs,
		"result_digest": evidence.ComputeDigest(envRes),
	})

	s.emitLive("tool_call", map[string]interface{}{
		"run_id":       s.RunID,
		"tool_name":    toolName,
		"arguments":    args,
		"decision":     "ALLOWED",
		"status":       envRes.Status,
		"evidence_ids": envRes.EvidenceIDs,
		"duration_ms":  envRes.DurationMs,
	})

	return "", envRes
}

func (s *RunSession) FinalizeReport(proposal evidence.InvestigationReport) evidence.InvestigationReport {
	s.mu.Lock()
	if s.finalized {
		s.mu.Unlock()
		if raw, err := os.ReadFile(filepath.Join(s.RunDir, "report.json")); err == nil {
			var existing evidence.InvestigationReport
			if json.Unmarshal(raw, &existing) == nil {
				return existing
			}
		}
		return proposal
	}
	s.finalized = true
	s.LifecycleState = "VERIFYING"
	turns := s.modelTurns
	calls := s.toolCalls
	tokens := s.modelTokens
	estCost := s.estimatedCostUSD
	blocked := append([]interface{}{}, s.blockedCalls...)
	s.mu.Unlock()

	rawProp, _ := json.MarshalIndent(proposal, "", "  ")
	_ = os.WriteFile(filepath.Join(s.RunDir, "report.proposed.json"), rawProp, 0600)

	proposal.ReportVersion = 1
	proposal.RunID = s.RunID
	if proposal.AlternativeHypotheses == nil {
		proposal.AlternativeHypotheses = []evidence.HypothesisRecord{}
	}
	if proposal.Observations == nil {
		proposal.Observations = []evidence.ClaimRecord{}
	}
	if proposal.Inferences == nil {
		proposal.Inferences = []evidence.ClaimRecord{}
	}
	if proposal.Limitations == nil {
		proposal.Limitations = []string{}
	}
	if proposal.MissingSignals == nil {
		proposal.MissingSignals = []string{}
	}
	if proposal.RecommendedNextSteps == nil {
		proposal.RecommendedNextSteps = []string{}
	}
	if proposal.ActionsTaken == nil {
		proposal.ActionsTaken = []string{}
	}
	if proposal.PrimaryHypothesis != nil {
		if proposal.PrimaryHypothesis.EvidenceIDs == nil {
			proposal.PrimaryHypothesis.EvidenceIDs = []string{}
		}
		if proposal.PrimaryHypothesis.CounterEvidenceIDs == nil {
			proposal.PrimaryHypothesis.CounterEvidenceIDs = []string{}
		}
	}
	if blocked == nil {
		blocked = []interface{}{}
	}
	proposal.Incident = evidence.IncidentSummary{
		ID:               s.Alert.IncidentID,
		Environment:      s.Alert.Environment,
		AffectedServices: []string{s.Alert.Service},
		Window: evidence.TimeRange{
			Start:      s.WindowStart.Format(time.RFC3339),
			End:        s.WindowEnd.Format(time.RFC3339),
			ClockBasis: "UTC",
		},
	}
	proposal.Safety = evidence.ReportSafety{
		PolicyProfile:     s.Bundle.Config.Runtime.PolicyProfile,
		ReadOnly:          s.Bundle.Policy.Permissions.ReadOnly,
		MutationToolCalls: 0,
		BlockedCalls:      blocked,
		AuditVerified:     false,
	}
	var tokPtr *int64
	var costPtr *float64
	if tokens > 0 {
		tVal := tokens
		cVal := estCost
		tokPtr = &tVal
		costPtr = &cVal
	}
	proposal.Usage = evidence.ReportUsage{
		ModelTurns:       turns,
		ToolCalls:        calls,
		ElapsedMs:        time.Since(s.startedAt).Milliseconds(),
		ModelTokens:      tokPtr,
		EstimatedCostUSD: costPtr,
	}

	verified := verification.VerifyReport(proposal, s.Ledger, verification.VerifyPolicy{
		AllowedEnvironment:      s.Alert.Environment,
		AllowedServices:         s.AllowedSvcMap,
		WindowStart:             s.WindowStart,
		WindowEnd:               s.WindowEnd,
		BaselineStart:           s.BaselineStart,
		ReadOnlyProfile:         s.Bundle.Policy.Permissions.ReadOnly,
		RequireCrossSignal:      true,
		AllowedClockSkewSeconds: s.Bundle.Config.Incident.AllowedClockSkewSeconds,
	})

	// Validate verified output against report-v1 JSON Schema if loaded
	if s.reportSchema != nil {
		b, _ := json.Marshal(verified)
		if doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b)); err == nil {
			if err := s.reportSchema.Validate(doc); err != nil {
				verified.Verification.Passed = false
				verified.Verification.Warnings = append(verified.Verification.Warnings, fmt.Sprintf("Report schema check: %v", err))
				if verified.Status == "SUPPORTED_DIAGNOSIS" {
					verified.Status = "INCONCLUSIVE"
				}
			}
		}
	}

	_, _ = s.Audit.LogEvent("REPORT_VERIFIED", s.Lease.Payload.LeaseID, map[string]interface{}{
		"run_id": s.RunID,
		"status": verified.Status,
		"passed": verified.Verification.Passed,
	})

	auditRes := audit.VerifyAuditChain(filepath.Join(s.RunDir, "audit.jsonl"))
	verified.Safety.AuditVerified = auditRes.Valid

	chkBytes, _ := json.MarshalIndent(auditRes, "", "  ")
	_ = os.WriteFile(filepath.Join(s.RunDir, "audit.checkpoint.json"), chkBytes, 0600)

	verBytes, _ := json.MarshalIndent(verified.Verification, "", "  ")
	_ = os.WriteFile(filepath.Join(s.RunDir, "verification.json"), verBytes, 0600)

	rptBytes, _ := json.MarshalIndent(verified, "", "  ")
	_ = os.WriteFile(filepath.Join(s.RunDir, "report.json"), rptBytes, 0600)
	_ = os.WriteFile(filepath.Join(s.RunDir, "report.md"), []byte(renderMarkdownReport(verified)), 0600)

	s.mu.Lock()
	s.revoked = true
	if verified.Status == "SUPPORTED_DIAGNOSIS" {
		s.LifecycleState = "COMPLETED"
	} else {
		s.LifecycleState = verified.Status
	}
	s.mu.Unlock()

	s.writeManifest(verified.Status, auditRes.Valid, nil)
	return verified
}

func (s *RunSession) Cancel(reason string) map[string]interface{} {
	s.mu.Lock()
	s.revoked = true
	s.LifecycleState = "CANCELLED"
	j := s.job
	s.mu.Unlock()

	s.runCancel()
	s.StateMachine.Kill(reason)

	confirmed := true
	var latency time.Duration
	if j != nil {
		latency, confirmed, _ = j.TerminateVerified()
	}

	_, _ = s.Audit.LogEvent("CANCEL_TERMINATED", s.Lease.Payload.LeaseID, map[string]interface{}{
		"run_id":                s.RunID,
		"termination_confirmed": confirmed,
		"latency_ms":            float64(latency.Microseconds()) / 1000.0,
		"rationale":             reason,
	})
	auditRes := audit.VerifyAuditChain(filepath.Join(s.RunDir, "audit.jsonl"))
	s.writeManifest("CANCELLED", auditRes.Valid, &confirmed)

	return map[string]interface{}{
		"run_id":                s.RunID,
		"status":                "CANCELLED",
		"termination_confirmed": confirmed,
		"latency_ms":            float64(latency.Microseconds()) / 1000.0,
	}
}

func (s *RunSession) writeInitialArtifacts() error {
	incB, _ := json.MarshalIndent(s.Alert, "", "  ")
	if err := os.WriteFile(filepath.Join(s.RunDir, "incident.json"), incB, 0600); err != nil {
		return err
	}
	polB, _ := json.MarshalIndent(s.Bundle.Policy, "", "  ")
	if err := os.WriteFile(filepath.Join(s.RunDir, "policy.snapshot.json"), polB, 0600); err != nil {
		return err
	}
	tmB, _ := json.MarshalIndent(s.Bundle.Registry, "", "  ")
	if err := os.WriteFile(filepath.Join(s.RunDir, "tool-manifest.json"), tmB, 0600); err != nil {
		return err
	}
	s.writeManifest("CONTEXT_READY", true, nil)
	return nil
}

func (s *RunSession) writeManifest(status string, auditOK bool, termConfirmed *bool) {
	s.mu.Lock()
	calls := s.toolCalls
	turns := s.modelTurns
	bytesTotal := s.totalOutputBytes
	s.mu.Unlock()

	ended := ""
	if status == "COMPLETED" || status == "SUPPORTED_DIAGNOSIS" || status == "INCONCLUSIVE" || status == "FAILED" || status == "CANCELLED" {
		ended = time.Now().UTC().Format(time.RFC3339)
	}

	m := RunManifest{
		RunID:                s.RunID,
		SessionID:            s.SessionID,
		Status:               status,
		StartedAt:            s.startedAt.UTC().Format(time.RFC3339),
		EndedAt:              ended,
		OS:                   runtime.GOOS,
		Arch:                 runtime.GOARCH,
		GoVersion:            runtime.Version(),
		ModelProvider:        s.Bundle.Config.Model.Provider,
		ModelID:              s.Bundle.Config.Model.Model,
		ModelSDK:             s.Bundle.Config.Model.SDK,
		PolicyProfile:        s.Bundle.Config.Runtime.PolicyProfile,
		LeaseID:              s.Lease.Payload.LeaseID,
		IncidentID:           s.Alert.IncidentID,
		Environment:          s.Alert.Environment,
		AllowedServices:      s.Bundle.Config.Incident.AllowedServices,
		WindowStart:          s.WindowStart.Format(time.RFC3339),
		WindowEnd:            s.WindowEnd.Format(time.RFC3339),
		BaselineStart:        s.BaselineStart.Format(time.RFC3339),
		RedactionPolicyVer:   evidence.RedactionPolicyVersion,
		ToolCalls:            calls,
		ModelTurns:           turns,
		TotalOutputBytes:     bytesTotal,
		AuditVerified:        auditOK,
		TerminationConfirmed: termConfirmed,
		Limits: map[string]interface{}{
			"max_wall_time_seconds":  s.Bundle.Config.Runtime.MaxWallTimeSeconds,
			"max_model_turns":        s.Bundle.Config.Runtime.MaxModelTurns,
			"max_tool_calls":         s.Bundle.Config.Runtime.MaxToolCalls,
			"max_total_output_bytes": s.Bundle.Config.Runtime.MaxTotalOutputBytes,
		},
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	_ = os.WriteFile(filepath.Join(s.RunDir, "manifest.json"), b, 0600)
}

func (s *RunSession) appendJSONL(filename string, v interface{}) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(s.RunDir, filename), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(b, '\n'))
	return err
}

func renderMarkdownReport(r evidence.InvestigationReport) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# Warden Incident Investigation Report (%s)\n\n", r.RunID)
	fmt.Fprintf(&sb, "- **Status:** `%s`\n", r.Status)
	fmt.Fprintf(&sb, "- **Incident:** `%s` (`%s` / `%v`)\n", r.Incident.ID, r.Incident.Environment, r.Incident.AffectedServices)
	fmt.Fprintf(&sb, "- **Window:** `%s` -> `%s`\n", r.Incident.Window.Start, r.Incident.Window.End)
	fmt.Fprintf(&sb, "- **Policy Profile:** `%s` (read-only=%v, mutations=%d)\n\n", r.Safety.PolicyProfile, r.Safety.ReadOnly, r.Safety.MutationToolCalls)
	fmt.Fprintf(&sb, "## Summary\n\n%s\n\n", r.Summary)
	if r.PrimaryHypothesis != nil {
		fmt.Fprintf(&sb, "## Primary Hypothesis\n\n- **%s** (`%s`, confidence=%s)\n- Rationale: %s\n- Evidence: `%v`\n\n",
			r.PrimaryHypothesis.Statement, r.PrimaryHypothesis.Status, r.PrimaryHypothesis.Confidence, r.PrimaryHypothesis.ConfidenceRationale, r.PrimaryHypothesis.EvidenceIDs)
	}
	if len(r.Observations) > 0 {
		sb.WriteString("## Direct Observations\n\n")
		for _, o := range r.Observations {
			fmt.Fprintf(&sb, "- %s (`%v`)\n", o.Text, o.EvidenceIDs)
		}
		sb.WriteString("\n")
	}
	if len(r.Inferences) > 0 {
		sb.WriteString("## Inferences\n\n")
		for _, inf := range r.Inferences {
			fmt.Fprintf(&sb, "- %s (`%v`)\n", inf.Text, inf.EvidenceIDs)
		}
		sb.WriteString("\n")
	}
	if len(r.Limitations) > 0 || len(r.MissingSignals) > 0 {
		sb.WriteString("## Limitations & Missing Signals\n\n")
		for _, l := range r.Limitations {
			fmt.Fprintf(&sb, "- %s\n", l)
		}
		for _, m := range r.MissingSignals {
			fmt.Fprintf(&sb, "- Missing signal: %s\n", m)
		}
		sb.WriteString("\n")
	}
	fmt.Fprintf(&sb, "## Verification\n\n- Passed: `%v`\n", r.Verification.Passed)
	for _, c := range r.Verification.Checks {
		fmt.Fprintf(&sb, "- `%s`: passed=%v (%s)\n", c.Name, c.Passed, c.Details)
	}
	return sb.String()
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	b, _ := json.Marshal(v)
	_, _ = w.Write(b)
}

func writeJSONError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]interface{}{"error_code": code, "error": msg})
}
