package connectors

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hackathon-raptors/warden/internal/config"
	"github.com/hackathon-raptors/warden/internal/evidence"
)

const connectorVersion = "warden-connectors-v1"

// readBounded executes an HTTP request with retry/jitter for idempotent reads and a streaming byte cap.
func readBounded(
	ctx context.Context,
	client *http.Client,
	method string,
	targetURL string,
	body []byte,
	maxBytes int64,
	maxRetries int,
) ([]byte, int, bool, error) {
	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if ctx.Err() != nil {
			return nil, 0, false, ctx.Err()
		}
		var reqBody io.Reader
		if body != nil {
			reqBody = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, targetURL, reqBody)
		if err != nil {
			return nil, 0, false, err
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Accept", "application/json")

		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil || attempt == maxRetries {
				return nil, 0, false, err
			}
			jitter := time.Duration(50+rand.Intn(100)) * time.Millisecond
			select {
			case <-time.After(time.Duration(attempt+1)*100*time.Millisecond + jitter):
			case <-ctx.Done():
				return nil, 0, false, ctx.Err()
			}
			continue
		}

		// Streaming bounded read: read up to maxBytes + 1 to detect truncation without unbounded allocation
		lr := io.LimitReader(resp.Body, maxBytes+1)
		data, readErr := io.ReadAll(lr)
		_ = resp.Body.Close()

		if readErr != nil {
			return nil, resp.StatusCode, false, readErr
		}
		truncated := int64(len(data)) > maxBytes
		if truncated {
			data = data[:maxBytes]
		}
		if resp.StatusCode >= 500 && attempt < maxRetries {
			lastErr = fmt.Errorf("upstream HTTP %d", resp.StatusCode)
			jitter := time.Duration(50+rand.Intn(100)) * time.Millisecond
			select {
			case <-time.After(time.Duration(attempt+1)*100*time.Millisecond + jitter):
			case <-ctx.Done():
				return nil, resp.StatusCode, truncated, ctx.Err()
			}
			continue
		}
		return data, resp.StatusCode, truncated, nil
	}
	return nil, 0, false, lastErr
}

type Manager struct {
	Config  config.WardenConfig
	BaseDir string
	Client  *http.Client
}

func NewManager(cfg config.WardenConfig, baseDir string) *Manager {
	return &Manager{
		Config:  cfg,
		BaseDir: baseDir,
		Client:  &http.Client{},
	}
}

func (m *Manager) Execute(
	ctx context.Context,
	toolID string,
	args map[string]interface{},
	ledger *evidence.Ledger,
	env string,
) evidence.ToolResultEnvelope {
	start := time.Now()
	switch toolID {
	case "observability.get_service_metrics.v1":
		return m.getServiceMetrics(ctx, args, ledger, env, start)
	case "observability.find_traces.v1":
		return m.findTraces(ctx, args, ledger, env, start)
	case "observability.get_trace_details.v1":
		return m.getTraceDetails(ctx, args, ledger, env, start)
	case "observability.search_logs.v1":
		return m.searchLogs(ctx, args, ledger, env, start)
	case "featureflags.get_flag_state.v1":
		return m.getFlagState(ctx, args, ledger, env, start)
	case "topology.get_service_topology.v1":
		return m.getServiceTopology(ctx, args, ledger, env, start)
	case "observability.get_signal_coverage.v1":
		return m.getSignalCoverage(ctx, args, ledger, env, start)
	default:
		return errorEnvelope(toolID, "TOOL_UNKNOWN", fmt.Sprintf("unsupported tool %s", toolID), args, env, start)
	}
}

// curatedPromQL renders deterministic PromQL strictly from curated metric keys & sanitized label enums.
func curatedPromQL(metric, service, regionGroup string) (string, string, error) {
	// Service name is strictly alphanumeric/hyphen from enum allowlist
	for _, r := range service {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return "", "", fmt.Errorf("invalid service identifier %q", service)
		}
	}
	labelFilter := fmt.Sprintf(`service_name="%s"`, service)
	if regionGroup == "us" {
		labelFilter += `,region_group="us"`
	} else if regionGroup == "non_us" {
		labelFilter += `,region_group="non_us"`
	}

	switch metric {
	case "request_duration_p95":
		return fmt.Sprintf(`histogram_quantile(0.95, sum(rate(traces_span_metrics_duration_seconds_bucket{%s}[1m])) by (le))`, labelFilter), "s", nil
	case "request_rate":
		return fmt.Sprintf(`sum(rate(traces_span_metrics_calls_total{%s}[1m]))`, labelFilter), "requests_per_second", nil
	case "error_ratio":
		return fmt.Sprintf(`(sum(rate(traces_span_metrics_calls_total{%s,status_code="STATUS_CODE_ERROR"}[1m])) / sum(rate(traces_span_metrics_calls_total{%s}[1m]))) or (sum(rate(traces_span_metrics_calls_total{%s}[1m])) * 0)`, labelFilter, labelFilter, labelFilter), "ratio", nil
	case "active_requests":
		return fmt.Sprintf(`sum(http_server_active_requests{%s})`, labelFilter), "count", nil
	case "cpu_utilization":
		return fmt.Sprintf(`sum(rate(process_cpu_seconds_total{%s}[1m]))`, labelFilter), "ratio", nil
	default:
		return "", "", fmt.Errorf("unsupported curated metric %q", metric)
	}
}

func (m *Manager) getServiceMetrics(
	ctx context.Context,
	args map[string]interface{},
	ledger *evidence.Ledger,
	env string,
	started time.Time,
) evidence.ToolResultEnvelope {
	service, _ := args["service"].(string)
	metric, _ := args["metric"].(string)
	startStr, _ := args["start_time"].(string)
	endStr, _ := args["end_time"].(string)
	step, _ := args["step"].(string)
	regionGroup, _ := args["region_group"].(string)

	promQL, unit, err := curatedPromQL(metric, service, regionGroup)
	if err != nil {
		return errorEnvelope("observability.get_service_metrics.v1", "ARGS_INVALID", err.Error(), args, env, started)
	}
	queryDigest := evidence.ComputeDigest(map[string]string{"promql": promQL, "step": step})

	cfg := m.Config.Connectors.Prometheus
	if !cfg.Enabled || cfg.BaseURL == "" {
		return unavailableEnvelope("observability.get_service_metrics.v1", "prometheus", env, "service:"+service, args, queryDigest, startStr, endStr, "Prometheus connector disabled or unconfigured", started)
	}

	tCtx, cancel := context.WithTimeout(ctx, time.Duration(cfg.TimeoutSeconds)*time.Second)
	defer cancel()

	u, parseErr := url.Parse(strings.TrimRight(cfg.BaseURL, "/") + "/api/v1/query_range")
	if parseErr != nil {
		return errorEnvelope("observability.get_service_metrics.v1", "CONFIG_INVALID", "Invalid Prometheus base URL", args, env, started)
	}
	q := u.Query()
	q.Set("query", promQL)
	q.Set("start", startStr)
	q.Set("end", endStr)
	q.Set("step", step)
	u.RawQuery = q.Encode()

	maxBytes := m.Config.Runtime.MaxToolOutputBytes
	if maxBytes <= 0 {
		maxBytes = 262144
	}
	raw, statusCode, truncated, reqErr := readBounded(tCtx, m.Client, http.MethodGet, u.String(), nil, maxBytes, m.Config.Runtime.MaxCallRetries)
	if reqErr != nil {
		if errors.Is(reqErr, context.DeadlineExceeded) || errors.Is(tCtx.Err(), context.DeadlineExceeded) {
			return timeoutEnvelope("observability.get_service_metrics.v1", "prometheus", env, "service:"+service, args, queryDigest, startStr, endStr, started)
		}
		return unavailableEnvelope("observability.get_service_metrics.v1", "prometheus", env, "service:"+service, args, queryDigest, startStr, endStr, "Prometheus query failed", started)
	}
	if statusCode != http.StatusOK {
		return errorEnvelope("observability.get_service_metrics.v1", "UPSTREAM_UNAVAILABLE", fmt.Sprintf("Prometheus returned HTTP %d", statusCode), args, env, started)
	}

	var promResp struct {
		Status string `json:"status"`
		Data   struct {
			ResultType string `json:"resultType"`
			Result     []struct {
				Metric map[string]string `json:"metric"`
				Values [][]interface{}   `json:"values"`
			} `json:"result"`
		} `json:"data"`
		Warnings []string `json:"warnings"`
	}
	if err := json.Unmarshal(raw, &promResp); err != nil || promResp.Status != "success" {
		return errorEnvelope("observability.get_service_metrics.v1", "UPSTREAM_UNAVAILABLE", "Invalid Prometheus response payload", args, env, started)
	}

	maxSeries := cfg.MaxSeries
	if maxSeries <= 0 {
		maxSeries = 20
	}
	maxPoints := cfg.MaxPointsPerSeries
	if maxPoints <= 0 {
		maxPoints = 240
	}

	partial := truncated || len(promResp.Data.Result) > maxSeries
	warnings := append([]string{}, promResp.Warnings...)
	if truncated {
		warnings = append(warnings, "Response truncated to max_tool_output_bytes")
	}

	records := make([]map[string]interface{}, 0)
	evIDs := make([]string, 0)
	anyStale := false
	var maxFreshnessSec float64

	limitSeries := len(promResp.Data.Result)
	if limitSeries > maxSeries {
		limitSeries = maxSeries
	}
	for i := 0; i < limitSeries; i++ {
		series := promResp.Data.Result[i]
		var sum, maxVal, latestSampleUnix float64
		minVal := math.Inf(1)
		validPts := 0
		nanDropped := 0
		pts := series.Values
		if len(pts) > maxPoints {
			pts = pts[len(pts)-maxPoints:]
			partial = true
		}
		for _, pair := range pts {
			if len(pair) != 2 {
				continue
			}
			tsFloat, _ := pair[0].(float64)
			if tsFloat > latestSampleUnix {
				latestSampleUnix = tsFloat
			}
			valStr, _ := pair[1].(string)
			v, pErr := strconv.ParseFloat(valStr, 64)
			if pErr != nil || math.IsNaN(v) || math.IsInf(v, 0) {
				nanDropped++
				continue
			}
			sum += v
			if v > maxVal {
				maxVal = v
			}
			if v < minVal {
				minVal = v
			}
			validPts++
		}
		if nanDropped > 0 {
			warnings = append(warnings, fmt.Sprintf("Dropped %d NaN/Inf samples in series", nanDropped))
		}
		avg := 0.0
		if validPts > 0 {
			avg = sum / float64(validPts)
		} else {
			minVal = 0
		}

		cov := "complete"
		if partial {
			cov = "partial"
		}
		// Check staleness against end_time per series
		stale := false
		if endT, eErr := time.Parse(time.RFC3339, endStr); eErr == nil && latestSampleUnix > 0 {
			freshness := float64(endT.Unix()) - latestSampleUnix
			if freshness > maxFreshnessSec {
				maxFreshnessSec = freshness
			}
			staleThreshold := float64(m.Config.Incident.StaleThresholdSeconds)
			if staleThreshold <= 0 {
				staleThreshold = 120
			}
			if freshness > staleThreshold {
				stale = true
				anyStale = true
				cov = "stale"
				warnings = append(warnings, "Latest metric sample is older than stale_threshold_seconds")
			}
		}

		recSummary := fmt.Sprintf("service=%s metric=%s samples=%d avg=%.4f min=%.4f max=%.4f units=%s", service, metric, validPts, avg, minVal, maxVal, unit)
		ev := ledger.Add(evidence.EvidenceRecord{
			Source:           "prometheus",
			ConnectorVersion: connectorVersion,
			RecordType:       "metric_series",
			Environment:      env,
			Resource:         map[string]interface{}{"service.name": service},
			RecordRef:        map[string]interface{}{"metric": metric, "labels": series.Metric},
			Time:             evidence.EvidenceTime{Start: startStr, End: endStr, ObservedAt: time.Now().UTC().Format(time.RFC3339)},
			Summary:          recSummary,
			Units:            unit,
			Aggregation:      "summary(avg/min/max)",
			UntrustedContent: false,
			QueryDigest:      queryDigest,
			Coverage:         cov,
			NumericValues:    []float64{avg, minVal, maxVal},
		})
		evIDs = append(evIDs, ev.EvidenceID)
		records = append(records, map[string]interface{}{
			"evidence_id": ev.EvidenceID,
			"metric":      metric,
			"service":     service,
			"unit":        unit,
			"samples":     validPts,
			"avg":         avg,
			"min":         minVal,
			"max":         maxVal,
			"stale":       stale,
		})
	}

	status := "ok"
	if partial {
		status = "partial"
	}
	return evidence.ToolResultEnvelope{
		Status: status,
		Source: evidence.ToolSource{
			Connector:        "prometheus",
			ConnectorVersion: connectorVersion,
			Environment:      env,
			ResourceScope:    "service:" + service,
		},
		Request: evidence.ToolRequestMeta{
			ToolID:              "observability.get_service_metrics.v1",
			NormalizedArguments: args,
			RenderedQueryDigest: queryDigest,
		},
		TimeRange:   evidence.TimeRange{Start: startStr, End: endStr, ClockBasis: "UTC"},
		Coverage:    evidence.CoverageStatus{Complete: !partial && !anyStale, Partial: partial, Stale: anyStale, FreshnessSeconds: maxFreshnessSec, Warnings: warnings},
		Records:     records,
		EvidenceIDs: evIDs,
		DurationMs:  time.Since(started).Milliseconds(),
	}
}

func (m *Manager) findTraces(
	ctx context.Context,
	args map[string]interface{},
	ledger *evidence.Ledger,
	env string,
	started time.Time,
) evidence.ToolResultEnvelope {
	service, _ := args["service"].(string)
	startStr, _ := args["start_time"].(string)
	endStr, _ := args["end_time"].(string)
	operation, _ := args["operation"].(string)
	statusFilter, _ := args["status"].(string)
	limitFloat, _ := args["limit"].(float64)
	limit := int(limitFloat)
	if limit <= 0 {
		limit = 10
	}
	if m.Config.Connectors.Jaeger.MaxTraces > 0 && limit > m.Config.Connectors.Jaeger.MaxTraces {
		limit = m.Config.Connectors.Jaeger.MaxTraces
	}

	queryDigest := evidence.ComputeDigest(args)
	cfg := m.Config.Connectors.Jaeger
	if !cfg.Enabled || cfg.BaseURL == "" {
		return unavailableEnvelope("observability.find_traces.v1", "jaeger", env, "service:"+service, args, queryDigest, startStr, endStr, "Jaeger connector disabled or unconfigured", started)
	}

	tCtx, cancel := context.WithTimeout(ctx, time.Duration(cfg.TimeoutSeconds)*time.Second)
	defer cancel()

	// Try Jaeger v3 HTTP OTLP endpoint first, fall back to v2 HTTP query endpoint
	u, parseErr := url.Parse(strings.TrimRight(cfg.BaseURL, "/") + "/api/v3/traces")
	if parseErr != nil {
		return errorEnvelope("observability.find_traces.v1", "CONFIG_INVALID", "Invalid Jaeger base URL", args, env, started)
	}
	q := u.Query()
	q.Set("query.service_name", service)
	if operation != "" {
		q.Set("query.operation_name", operation)
	}
	q.Set("query.start_time_min", startStr)
	q.Set("query.start_time_max", endStr)
	q.Set("query.num_traces", strconv.Itoa(limit))
	if minDur, ok := args["min_duration_ms"].(float64); ok && minDur > 0 {
		q.Set("query.duration_min", fmt.Sprintf("%dms", int64(minDur)))
	}
	u.RawQuery = q.Encode()

	maxBytes := m.Config.Runtime.MaxToolOutputBytes
	if maxBytes <= 0 {
		maxBytes = 262144
	}
	raw, statusCode, truncated, reqErr := readBounded(tCtx, m.Client, http.MethodGet, u.String(), nil, maxBytes, m.Config.Runtime.MaxCallRetries)
	if reqErr != nil {
		if errors.Is(reqErr, context.DeadlineExceeded) || errors.Is(tCtx.Err(), context.DeadlineExceeded) {
			return timeoutEnvelope("observability.find_traces.v1", "jaeger", env, "service:"+service, args, queryDigest, startStr, endStr, started)
		}
		return unavailableEnvelope("observability.find_traces.v1", "jaeger", env, "service:"+service, args, queryDigest, startStr, endStr, "Jaeger findTraces failed", started)
	}
	if statusCode == http.StatusNotFound {
		// Try Jaeger v2 /api/traces fallback for older containers
		startT, _ := time.Parse(time.RFC3339, startStr)
		endT, _ := time.Parse(time.RFC3339, endStr)
		u2, _ := url.Parse(strings.TrimRight(cfg.BaseURL, "/") + "/api/traces")
		q2 := u2.Query()
		q2.Set("service", service)
		if !startT.IsZero() {
			q2.Set("start", strconv.FormatInt(startT.UnixMicro(), 10))
		}
		if !endT.IsZero() {
			q2.Set("end", strconv.FormatInt(endT.UnixMicro(), 10))
		}
		q2.Set("limit", strconv.Itoa(limit))
		u2.RawQuery = q2.Encode()
		raw, statusCode, truncated, reqErr = readBounded(tCtx, m.Client, http.MethodGet, u2.String(), nil, maxBytes, 0)
		if reqErr != nil || statusCode != http.StatusOK {
			return errorEnvelope("observability.find_traces.v1", "UPSTREAM_UNAVAILABLE", "Jaeger query failed on v3 and v2 endpoints", args, env, started)
		}
	} else if statusCode != http.StatusOK {
		return errorEnvelope("observability.find_traces.v1", "UPSTREAM_UNAVAILABLE", fmt.Sprintf("Jaeger returned HTTP %d", statusCode), args, env, started)
	}

	summaries := parseTraceListPayload(raw, service, statusFilter, limit)
	records := make([]map[string]interface{}, 0, len(summaries))
	evIDs := make([]string, 0, len(summaries))
	warnings := []string{"Traces may reflect collector head/tail sampling"}
	if truncated {
		warnings = append(warnings, "Jaeger response truncated at max_tool_output_bytes")
	}

	cov := "complete"
	if truncated {
		cov = "partial"
	}
	for _, s := range summaries {
		traceID, _ := s["trace_id"].(string)
		if traceID != "" {
			ledger.RegisterDiscoveredTraceID(traceID)
		}
		ev := ledger.Add(evidence.EvidenceRecord{
			Source:           "jaeger",
			ConnectorVersion: connectorVersion,
			RecordType:       "trace_summary",
			Environment:      env,
			Resource:         map[string]interface{}{"service.name": service},
			RecordRef:        map[string]interface{}{"trace_id": traceID},
			Time:             evidence.EvidenceTime{Start: startStr, End: endStr, ObservedAt: time.Now().UTC().Format(time.RFC3339)},
			Summary:          fmt.Sprintf("trace_id=%s root_op=%v duration_ms=%v spans=%v", traceID, s["operation"], s["duration_ms"], s["span_count"]),
			Units:            "ms",
			UntrustedContent: false,
			QueryDigest:      queryDigest,
			Coverage:         cov,
		})
		s["evidence_id"] = ev.EvidenceID
		evIDs = append(evIDs, ev.EvidenceID)
		records = append(records, s)
	}

	status := "ok"
	if truncated {
		status = "partial"
	}
	return evidence.ToolResultEnvelope{
		Status: status,
		Source: evidence.ToolSource{Connector: "jaeger", ConnectorVersion: connectorVersion, Environment: env, ResourceScope: "service:" + service},
		Request: evidence.ToolRequestMeta{ToolID: "observability.find_traces.v1", NormalizedArguments: args, RenderedQueryDigest: queryDigest},
		TimeRange: evidence.TimeRange{Start: startStr, End: endStr, ClockBasis: "UTC"},
		Coverage: evidence.CoverageStatus{Complete: !truncated, Partial: truncated, Warnings: warnings},
		Records: records,
		EvidenceIDs: evIDs,
		DurationMs: time.Since(started).Milliseconds(),
	}
}

func (m *Manager) getTraceDetails(
	ctx context.Context,
	args map[string]interface{},
	ledger *evidence.Ledger,
	env string,
	started time.Time,
) evidence.ToolResultEnvelope {
	traceID, _ := args["trace_id"].(string)
	// CaMeL provenance check: trace_id must come from find_traces in this run!
	if !ledger.IsTraceIDDiscovered(traceID) {
		return errorEnvelope("observability.get_trace_details.v1", "SCOPE_DENIED", fmt.Sprintf("trace_id %q was not discovered via find_traces in this run", traceID), args, env, started)
	}

	maxSpans := m.Config.Connectors.Jaeger.MaxSpansPerTrace
	if maxSpans <= 0 {
		maxSpans = 200
	}
	if ms, ok := args["max_spans"].(float64); ok && int(ms) > 0 && int(ms) < maxSpans {
		maxSpans = int(ms)
	}

	queryDigest := evidence.ComputeDigest(args)
	cfg := m.Config.Connectors.Jaeger
	if !cfg.Enabled || cfg.BaseURL == "" {
		return unavailableEnvelope("observability.get_trace_details.v1", "jaeger", env, "trace:"+traceID, args, queryDigest, "", "", "Jaeger connector disabled", started)
	}

	tCtx, cancel := context.WithTimeout(ctx, time.Duration(cfg.TimeoutSeconds)*time.Second)
	defer cancel()

	target := strings.TrimRight(cfg.BaseURL, "/") + "/api/v3/traces/" + url.PathEscape(traceID)
	maxBytes := m.Config.Runtime.MaxToolOutputBytes
	if maxBytes <= 0 {
		maxBytes = 262144
	}
	raw, statusCode, truncated, reqErr := readBounded(tCtx, m.Client, http.MethodGet, target, nil, maxBytes, m.Config.Runtime.MaxCallRetries)
	if reqErr != nil {
		if errors.Is(reqErr, context.DeadlineExceeded) || errors.Is(tCtx.Err(), context.DeadlineExceeded) {
			return timeoutEnvelope("observability.get_trace_details.v1", "jaeger", env, "trace:"+traceID, args, queryDigest, "", "", started)
		}
		return unavailableEnvelope("observability.get_trace_details.v1", "jaeger", env, "trace:"+traceID, args, queryDigest, "", "", "Jaeger trace lookup failed", started)
	}
	if statusCode == http.StatusNotFound {
		targetV2 := strings.TrimRight(cfg.BaseURL, "/") + "/api/traces/" + url.PathEscape(traceID)
		raw, statusCode, truncated, reqErr = readBounded(tCtx, m.Client, http.MethodGet, targetV2, nil, maxBytes, 0)
	}
	if reqErr != nil || statusCode != http.StatusOK {
		return errorEnvelope("observability.get_trace_details.v1", "UPSTREAM_UNAVAILABLE", fmt.Sprintf("Jaeger getTraceDetails HTTP %d", statusCode), args, env, started)
	}

	spans, spansTruncated, parseErr := parseTraceSpansPayload(raw, maxSpans)
	if parseErr != nil {
		return errorEnvelope("observability.get_trace_details.v1", "UPSTREAM_UNAVAILABLE", "Invalid Jaeger trace span JSON payload", args, env, started)
	}
	partial := truncated || spansTruncated
	warnings := []string{}
	if partial {
		warnings = append(warnings, "Span tree truncated to configured cap")
	}

	records := make([]map[string]interface{}, 0, len(spans))
	evIDs := make([]string, 0, len(spans))
	cov := "complete"
	if partial {
		cov = "partial"
	}
	for _, sp := range spans {
		cleanAttrs, _ := evidence.RedactMap(sp.Attributes)
		ev := ledger.Add(evidence.EvidenceRecord{
			Source:           "jaeger",
			ConnectorVersion: connectorVersion,
			RecordType:       "span",
			Environment:      env,
			Resource:         map[string]interface{}{"service.name": sp.Service},
			RecordRef:        map[string]interface{}{"trace_id": traceID, "span_id": sp.SpanID, "parent_span_id": sp.ParentSpanID},
			Time:             evidence.EvidenceTime{Start: sp.StartTime, End: sp.EndTime, ObservedAt: time.Now().UTC().Format(time.RFC3339)},
			Summary:          fmt.Sprintf("service=%s op=%s duration_ms=%.2f status=%s", sp.Service, sp.Operation, sp.DurationMs, sp.Status),
			SafeAttributes:   cleanAttrs,
			Units:            "ms",
			UntrustedContent: true,
			QueryDigest:      queryDigest,
			Coverage:         cov,
			NumericValues:    []float64{sp.DurationMs},
		})
		evIDs = append(evIDs, ev.EvidenceID)
		records = append(records, map[string]interface{}{
			"evidence_id":    ev.EvidenceID,
			"trace_id":       traceID,
			"span_id":        sp.SpanID,
			"parent_span_id": sp.ParentSpanID,
			"service":        sp.Service,
			"operation":      sp.Operation,
			"duration_ms":    sp.DurationMs,
			"status":         sp.Status,
			"attributes":     cleanAttrs,
		})
	}

	status := "ok"
	if partial {
		status = "partial"
	}
	return evidence.ToolResultEnvelope{
		Status:      status,
		Source:      evidence.ToolSource{Connector: "jaeger", ConnectorVersion: connectorVersion, Environment: env, ResourceScope: "trace:" + traceID},
		Request:     evidence.ToolRequestMeta{ToolID: "observability.get_trace_details.v1", NormalizedArguments: args, RenderedQueryDigest: queryDigest},
		TimeRange:   evidence.TimeRange{Start: "", End: "", ClockBasis: "UTC"},
		Coverage:    evidence.CoverageStatus{Complete: !partial, Partial: partial, Warnings: warnings},
		Records:     records,
		EvidenceIDs: evIDs,
		DurationMs:  time.Since(started).Milliseconds(),
	}
}

func (m *Manager) searchLogs(
	ctx context.Context,
	args map[string]interface{},
	ledger *evidence.Ledger,
	env string,
	started time.Time,
) evidence.ToolResultEnvelope {
	service, _ := args["service"].(string)
	startStr, _ := args["start_time"].(string)
	endStr, _ := args["end_time"].(string)
	severity, _ := args["severity"].(string)
	traceID, _ := args["trace_id"].(string)
	keyword, _ := args["contains_keyword"].(string)
	limitFloat, _ := args["limit"].(float64)
	limit := int(limitFloat)
	if limit <= 0 {
		limit = 25
	}
	if m.Config.Connectors.OpenSearch.MaxResults > 0 && limit > m.Config.Connectors.OpenSearch.MaxResults {
		limit = m.Config.Connectors.OpenSearch.MaxResults
	}

	cfg := m.Config.Connectors.OpenSearch
	// Construct strict typed DSL body (never raw Lucene from model)
	filters := []map[string]interface{}{
		{"range": map[string]interface{}{"@timestamp": map[string]interface{}{"gte": startStr, "lte": endStr}}},
		{"term": map[string]interface{}{"resource.service.name.keyword": service}},
	}
	if severity != "" && severity != "any" {
		filters = append(filters, map[string]interface{}{"term": map[string]interface{}{"severityText.keyword": strings.ToUpper(severity)}})
	}
	if traceID != "" {
		filters = append(filters, map[string]interface{}{"term": map[string]interface{}{"traceId.keyword": traceID}})
	}
	if keyword != "" {
		filters = append(filters, map[string]interface{}{"match_phrase": map[string]interface{}{"body": keyword}})
	}

	dslBody := map[string]interface{}{
		"size":    limit,
		"timeout": fmt.Sprintf("%ds", maxInt(1, cfg.TimeoutSeconds)),
		"_source": []string{"@timestamp", "severityText", "body", "traceId", "spanId", "resource.service.name"},
		"sort":    []map[string]interface{}{{"@timestamp": map[string]string{"order": "desc"}}},
		"query":   map[string]interface{}{"bool": map[string]interface{}{"filter": filters}},
	}
	dslBytes, _ := json.Marshal(dslBody)
	queryDigest := evidence.ComputeDigest(dslBody)

	if !cfg.Enabled || cfg.BaseURL == "" {
		return unavailableEnvelope("observability.search_logs.v1", "opensearch", env, "service:"+service, args, queryDigest, startStr, endStr, "OpenSearch connector disabled or unconfigured", started)
	}

	tCtx, cancel := context.WithTimeout(ctx, time.Duration(cfg.TimeoutSeconds)*time.Second)
	defer cancel()

	indexAlias := cfg.IndexAlias
	if indexAlias == "" {
		indexAlias = "otel-logs*"
	}
	target := strings.TrimRight(cfg.BaseURL, "/") + "/" + url.PathEscape(indexAlias) + "/_search"
	maxBytes := m.Config.Runtime.MaxToolOutputBytes
	if maxBytes <= 0 {
		maxBytes = 262144
	}
	raw, statusCode, truncated, reqErr := readBounded(tCtx, m.Client, http.MethodPost, target, dslBytes, maxBytes, m.Config.Runtime.MaxCallRetries)
	if reqErr != nil {
		if errors.Is(reqErr, context.DeadlineExceeded) || errors.Is(tCtx.Err(), context.DeadlineExceeded) {
			return timeoutEnvelope("observability.search_logs.v1", "opensearch", env, "service:"+service, args, queryDigest, startStr, endStr, started)
		}
		return unavailableEnvelope("observability.search_logs.v1", "opensearch", env, "service:"+service, args, queryDigest, startStr, endStr, "OpenSearch request failed", started)
	}
	if statusCode != http.StatusOK {
		return errorEnvelope("observability.search_logs.v1", "UPSTREAM_UNAVAILABLE", fmt.Sprintf("OpenSearch returned HTTP %d", statusCode), args, env, started)
	}

	var osResp struct {
		TimedOut bool `json:"timed_out"`
		Shards   struct {
			Failed int `json:"failed"`
		} `json:"_shards"`
		Hits struct {
			Hits []struct {
				ID     string                 `json:"_id"`
				Source map[string]interface{} `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(raw, &osResp); err != nil {
		return errorEnvelope("observability.search_logs.v1", "UPSTREAM_UNAVAILABLE", "Invalid OpenSearch JSON response", args, env, started)
	}

	partial := truncated || osResp.TimedOut || osResp.Shards.Failed > 0
	warnings := []string{}
	if osResp.TimedOut {
		warnings = append(warnings, "OpenSearch reported timed_out=true")
	}
	if osResp.Shards.Failed > 0 {
		warnings = append(warnings, fmt.Sprintf("OpenSearch reported %d shard failures", osResp.Shards.Failed))
	}
	if truncated {
		warnings = append(warnings, "OpenSearch response truncated at max_tool_output_bytes")
	}

	records := make([]map[string]interface{}, 0, len(osResp.Hits.Hits))
	evIDs := make([]string, 0, len(osResp.Hits.Hits))
	cov := "complete"
	if osResp.TimedOut {
		cov = "timed_out"
	} else if partial {
		cov = "partial"
	}

	for _, hit := range osResp.Hits.Hits {
		redactedSrc, changed := evidence.RedactMap(hit.Source)
		ts, _ := redactedSrc["@timestamp"].(string)
		sev, _ := redactedSrc["severityText"].(string)
		bodyText, _ := redactedSrc["body"].(string)
		if utf8.RuneCountInString(bodyText) > 512 {
			runes := []rune(bodyText)
			bodyText = string(runes[:512]) + "...[truncated]"
		}
		ev := ledger.Add(evidence.EvidenceRecord{
			Source:           "opensearch",
			ConnectorVersion: connectorVersion,
			RecordType:       "log_group",
			Environment:      env,
			Resource:         map[string]interface{}{"service.name": service},
			RecordRef:        map[string]interface{}{"doc_id": hit.ID, "trace_id": redactedSrc["traceId"]},
			Time:             evidence.EvidenceTime{Start: ts, End: ts, ObservedAt: time.Now().UTC().Format(time.RFC3339)},
			Summary:          fmt.Sprintf("[%s] %s", sev, bodyText),
			SafeAttributes:   redactedSrc,
			UntrustedContent: true,
			QueryDigest:      queryDigest,
			RedactionApplied: changed,
			Coverage:         cov,
		})
		evIDs = append(evIDs, ev.EvidenceID)
		records = append(records, map[string]interface{}{
			"evidence_id": ev.EvidenceID,
			"doc_id":      hit.ID,
			"timestamp":   ts,
			"severity":    sev,
			"trace_id":    redactedSrc["traceId"],
			"body":        bodyText,
		})
	}

	status := "ok"
	if osResp.TimedOut {
		status = "timeout"
	} else if partial {
		status = "partial"
	}
	return evidence.ToolResultEnvelope{
		Status:      status,
		Source:      evidence.ToolSource{Connector: "opensearch", ConnectorVersion: connectorVersion, Environment: env, ResourceScope: "service:" + service},
		Request:     evidence.ToolRequestMeta{ToolID: "observability.search_logs.v1", NormalizedArguments: args, RenderedQueryDigest: queryDigest},
		TimeRange:   evidence.TimeRange{Start: startStr, End: endStr, ClockBasis: "UTC"},
		Coverage:    evidence.CoverageStatus{Complete: !partial && !osResp.TimedOut, TimedOut: osResp.TimedOut, Partial: partial, Warnings: warnings},
		Records:     records,
		EvidenceIDs: evIDs,
		DurationMs:  time.Since(started).Milliseconds(),
	}
}

func (m *Manager) getFlagState(
	ctx context.Context,
	args map[string]interface{},
	ledger *evidence.Ledger,
	env string,
	started time.Time,
) evidence.ToolResultEnvelope {
	flagKey, _ := args["flag_key"].(string)
	flagEnv, _ := args["environment"].(string)
	cfg := m.Config.Connectors.FeatureFlags

	allowed := false
	for _, f := range cfg.AllowedFlags {
		if f == flagKey {
			allowed = true
			break
		}
	}
	if !allowed {
		return errorEnvelope("featureflags.get_flag_state.v1", "SCOPE_DENIED", fmt.Sprintf("flag %q not in allowed_flags", flagKey), args, env, started)
	}

	queryDigest := evidence.ComputeDigest(args)
	if !cfg.Enabled || cfg.BaseURL == "" {
		return unavailableEnvelope("featureflags.get_flag_state.v1", "featureflags", env, "flag:"+flagKey, args, queryDigest, "", "", "Feature flag connector disabled or FLAGD_URL unset", started)
	}

	tCtx, cancel := context.WithTimeout(ctx, time.Duration(maxInt(1, cfg.TimeoutSeconds))*time.Second)
	defer cancel()

	// Query read-only OFREP / flagd JSON endpoint
	target := strings.TrimRight(cfg.BaseURL, "/") + "/ofrep/v1/evaluate/flags/" + url.PathEscape(flagKey)
	reqBody, _ := json.Marshal(map[string]interface{}{"context": map[string]string{"environment": flagEnv}})
	raw, statusCode, _, reqErr := readBounded(tCtx, m.Client, http.MethodPost, target, reqBody, 16384, m.Config.Runtime.MaxCallRetries)
	if reqErr != nil {
		if errors.Is(reqErr, context.DeadlineExceeded) || errors.Is(tCtx.Err(), context.DeadlineExceeded) {
			return timeoutEnvelope("featureflags.get_flag_state.v1", "featureflags", env, "flag:"+flagKey, args, queryDigest, "", "", started)
		}
		return unavailableEnvelope("featureflags.get_flag_state.v1", "featureflags", env, "flag:"+flagKey, args, queryDigest, "", "", "Flag service unreachable", started)
	}
	if statusCode != http.StatusOK {
		return errorEnvelope("featureflags.get_flag_state.v1", "UPSTREAM_UNAVAILABLE", fmt.Sprintf("flag service HTTP %d", statusCode), args, env, started)
	}

	var flagResp map[string]interface{}
	if err := json.Unmarshal(raw, &flagResp); err != nil {
		return errorEnvelope("featureflags.get_flag_state.v1", "UPSTREAM_UNAVAILABLE", "Invalid flag response JSON", args, env, started)
	}

	cleanFlag, _ := evidence.RedactMap(flagResp)
	variant := cleanFlag["variant"]
	val := cleanFlag["value"]
	ev := ledger.Add(evidence.EvidenceRecord{
		Source:           "flagd",
		ConnectorVersion: connectorVersion,
		RecordType:       "flag_state",
		Environment:      env,
		Resource:         map[string]interface{}{"flag.key": flagKey},
		RecordRef:        map[string]interface{}{"flag_key": flagKey, "environment": flagEnv},
		Time:             evidence.EvidenceTime{ObservedAt: time.Now().UTC().Format(time.RFC3339)},
		Summary:          fmt.Sprintf("flag=%s variant=%v value=%v", flagKey, variant, val),
		SafeAttributes:   cleanFlag,
		UntrustedContent: false,
		QueryDigest:      queryDigest,
		Coverage:         "complete",
	})

	return evidence.ToolResultEnvelope{
		Status:      "ok",
		Source:      evidence.ToolSource{Connector: "flagd", ConnectorVersion: connectorVersion, Environment: env, ResourceScope: "flag:" + flagKey},
		Request:     evidence.ToolRequestMeta{ToolID: "featureflags.get_flag_state.v1", NormalizedArguments: args, RenderedQueryDigest: queryDigest},
		TimeRange:   evidence.TimeRange{Start: "", End: "", ClockBasis: "UTC"},
		Coverage:    evidence.CoverageStatus{Complete: true, Warnings: []string{}},
		Records:     []map[string]interface{}{{"evidence_id": ev.EvidenceID, "flag_key": flagKey, "variant": variant, "value": val}},
		EvidenceIDs: []string{ev.EvidenceID},
		DurationMs:  time.Since(started).Milliseconds(),
	}
}

func (m *Manager) getServiceTopology(
	_ context.Context,
	args map[string]interface{},
	ledger *evidence.Ledger,
	env string,
	started time.Time,
) evidence.ToolResultEnvelope {
	service, _ := args["service"].(string)
	queryDigest := evidence.ComputeDigest(args)
	cfg := m.Config.Connectors.Topology
	if !cfg.Enabled || cfg.FixtureFile == "" {
		return unavailableEnvelope("topology.get_service_topology.v1", "topology", env, "service:"+service, args, queryDigest, "", "", "Topology connector unconfigured", started)
	}

	fpath := cfg.FixtureFile
	if !filepath.IsAbs(fpath) {
		fpath = filepath.Join(m.BaseDir, fpath)
	}
	raw, err := os.ReadFile(fpath)
	if err != nil {
		return unavailableEnvelope("topology.get_service_topology.v1", "topology", env, "service:"+service, args, queryDigest, "", "", "Topology fixture unreadable", started)
	}
	var topo struct {
		SourceType  string                       `json:"source_type"`
		CapturedAt  string                       `json:"captured_at"`
		Services    map[string]map[string][]string `json:"services"`
	}
	if err := json.Unmarshal(raw, &topo); err != nil {
		return errorEnvelope("topology.get_service_topology.v1", "INTERNAL_ERROR", "Malformed topology fixture", args, env, started)
	}

	maxHops := 1
	if mh, ok := args["max_hops"].(float64); ok && int(mh) >= 1 && int(mh) <= 4 {
		maxHops = int(mh)
	}

	downstream := []string{}
	if sEntry, ok := topo.Services[service]; ok {
		downstream = append(downstream, sEntry["downstream"]...)
	}

	// BFS traversal up to maxHops when maxHops > 1
	edges := make(map[string][]string)
	edges[service] = downstream
	if maxHops > 1 {
		visited := map[string]bool{service: true}
		frontier := append([]string{}, downstream...)
		for hop := 2; hop <= maxHops && len(frontier) > 0; hop++ {
			nextFrontier := []string{}
			for _, svcNode := range frontier {
				if visited[svcNode] {
					continue
				}
				visited[svcNode] = true
				if entry, ok := topo.Services[svcNode]; ok {
					ds := entry["downstream"]
					edges[svcNode] = append([]string{}, ds...)
					for _, child := range ds {
						if !visited[child] {
							nextFrontier = append(nextFrontier, child)
						}
					}
				}
			}
			frontier = nextFrontier
		}
	}
	srcType := topo.SourceType
	if srcType == "" {
		srcType = "static_fixture"
	}

	ev := ledger.Add(evidence.EvidenceRecord{
		Source:           "topology",
		ConnectorVersion: connectorVersion,
		RecordType:       "topology",
		Environment:      env,
		Resource:         map[string]interface{}{"service.name": service},
		RecordRef:        map[string]interface{}{"service": service, "source_type": srcType},
		Time:             evidence.EvidenceTime{ObservedAt: time.Now().UTC().Format(time.RFC3339)},
		Summary:          fmt.Sprintf("service=%s downstream=%v source_type=%s", service, downstream, srcType),
		UntrustedContent: false,
		QueryDigest:      queryDigest,
		Coverage:         "static_fixture",
	})

	return evidence.ToolResultEnvelope{
		Status: "ok",
		Source: evidence.ToolSource{
			Connector: "topology", ConnectorVersion: connectorVersion, Environment: env,
			ResourceScope: "service:" + service, SourceType: srcType,
		},
		Request:     evidence.ToolRequestMeta{ToolID: "topology.get_service_topology.v1", NormalizedArguments: args, RenderedQueryDigest: queryDigest},
		TimeRange:   evidence.TimeRange{Start: "", End: "", ClockBasis: "UTC"},
		Coverage:    evidence.CoverageStatus{Complete: false, Partial: true, Warnings: []string{"Topology returned from static_fixture, not live runtime discovery"}},
		Records:     []map[string]interface{}{{"evidence_id": ev.EvidenceID, "service": service, "downstream": downstream, "edges": edges, "max_hops": maxHops, "source_type": srcType, "captured_at": topo.CapturedAt}},
		EvidenceIDs: []string{ev.EvidenceID},
		DurationMs:  time.Since(started).Milliseconds(),
	}
}

func (m *Manager) getSignalCoverage(
	ctx context.Context,
	args map[string]interface{},
	ledger *evidence.Ledger,
	env string,
	started time.Time,
) evidence.ToolResultEnvelope {
	service, _ := args["service"].(string)
	startStr, _ := args["start_time"].(string)
	endStr, _ := args["end_time"].(string)
	queryDigest := evidence.ComputeDigest(args)

	probe := func(name string, cfg config.ConnectorEndpointConfig, path string) map[string]interface{} {
		if !cfg.Enabled || cfg.BaseURL == "" {
			return map[string]interface{}{"signal": name, "available": false, "reason": "disabled_or_unconfigured"}
		}
		pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		_, code, _, err := readBounded(pCtx, m.Client, http.MethodGet, strings.TrimRight(cfg.BaseURL, "/")+path, nil, 4096, 0)
		if err != nil || code >= 400 {
			return map[string]interface{}{"signal": name, "available": false, "reason": "unreachable"}
		}
		return map[string]interface{}{"signal": name, "available": true}
	}

	covRecords := []map[string]interface{}{
		probe("prometheus_metrics", m.Config.Connectors.Prometheus, "/-/ready"),
		probe("jaeger_traces", m.Config.Connectors.Jaeger, "/api/v3/services"),
		probe("opensearch_logs", m.Config.Connectors.OpenSearch, "/_cluster/health"),
		probe("flagd", m.Config.Connectors.FeatureFlags, "/readyz"),
	}

	ev := ledger.Add(evidence.EvidenceRecord{
		Source:           "coverage",
		ConnectorVersion: connectorVersion,
		RecordType:       "coverage",
		Environment:      env,
		Resource:         map[string]interface{}{"service.name": service},
		RecordRef:        map[string]interface{}{"service": service},
		Time:             evidence.EvidenceTime{Start: startStr, End: endStr, ObservedAt: time.Now().UTC().Format(time.RFC3339)},
		Summary:          fmt.Sprintf("Signal coverage probe for service=%s", service),
		SafeAttributes:   map[string]interface{}{"signals": covRecords},
		UntrustedContent: false,
		QueryDigest:      queryDigest,
		Coverage:         "complete",
	})

	return evidence.ToolResultEnvelope{
		Status:      "ok",
		Source:      evidence.ToolSource{Connector: "coverage", ConnectorVersion: connectorVersion, Environment: env, ResourceScope: "service:" + service},
		Request:     evidence.ToolRequestMeta{ToolID: "observability.get_signal_coverage.v1", NormalizedArguments: args, RenderedQueryDigest: queryDigest},
		TimeRange:   evidence.TimeRange{Start: startStr, End: endStr, ClockBasis: "UTC"},
		Coverage:    evidence.CoverageStatus{Complete: true, Warnings: []string{}},
		Records:     append(covRecords, map[string]interface{}{"evidence_id": ev.EvidenceID}),
		EvidenceIDs: []string{ev.EvidenceID},
		DurationMs:  time.Since(started).Milliseconds(),
	}
}

type parsedSpan struct {
	SpanID       string
	ParentSpanID string
	Service      string
	Operation    string
	DurationMs   float64
	Status       string
	StartTime    string
	EndTime      string
	Attributes   map[string]interface{}
}

func isOTLPStatusError(stObj map[string]interface{}) bool {
	if stObj == nil {
		return false
	}
	if codeStr, ok := stObj["code"].(string); ok {
		return strings.Contains(strings.ToUpper(codeStr), "ERROR")
	}
	if codeNum, ok := stObj["code"].(float64); ok {
		return int(codeNum) == 2
	}
	return false
}

func parseTraceListPayload(raw []byte, defaultSvc, statusFilter string, limit int) []map[string]interface{} {
	out := make([]map[string]interface{}, 0)
	// Support Jaeger v3 OTLP JSON { result: { resourceSpans: [...] } } OR v2 { data: [...] }
	var top map[string]interface{}
	if err := json.Unmarshal(raw, &top); err != nil {
		return out
	}

	if res, ok := top["result"].(map[string]interface{}); ok {
		if rSpans, ok := res["resourceSpans"].([]interface{}); ok {
			byTrace := make(map[string]map[string]interface{})
			for _, rsRaw := range rSpans {
				rs, _ := rsRaw.(map[string]interface{})
				svc := extractOTLPService(rs, defaultSvc)
				scopeSpans, _ := rs["scopeSpans"].([]interface{})
				for _, ssRaw := range scopeSpans {
					ss, _ := ssRaw.(map[string]interface{})
					spans, _ := ss["spans"].([]interface{})
					for _, spRaw := range spans {
						sp, _ := spRaw.(map[string]interface{})
						tid, _ := sp["traceId"].(string)
						if tid == "" {
							continue
						}
						durMs := otlpDurationMs(sp["startTimeUnixNano"], sp["endTimeUnixNano"])
						stObj, _ := sp["status"].(map[string]interface{})
						spanErr := isOTLPStatusError(stObj)
						entry, exists := byTrace[tid]
						if !exists {
							stLabel := "ok"
							if spanErr {
								stLabel = "error"
							}
							entry = map[string]interface{}{
								"trace_id":    tid,
								"service":     svc,
								"operation":   sp["name"],
								"duration_ms": durMs,
								"span_count":  1,
								"status":      stLabel,
							}
							byTrace[tid] = entry
						} else {
							entry["span_count"] = entry["span_count"].(int) + 1
							if spanErr {
								entry["status"] = "error"
							}
							if d, ok := entry["duration_ms"].(float64); ok && durMs > d {
								entry["duration_ms"] = durMs
								entry["operation"] = sp["name"]
							}
						}
					}
				}
			}
			for _, item := range byTrace {
				if statusFilter != "" && statusFilter != "any" && item["status"] != statusFilter {
					continue
				}
				out = append(out, item)
				if len(out) >= limit {
					break
				}
			}
			return out
		}
	}

	if dataArr, ok := top["data"].([]interface{}); ok {
		for _, trRaw := range dataArr {
			tr, _ := trRaw.(map[string]interface{})
			tid, _ := tr["traceID"].(string)
			spans, _ := tr["spans"].([]interface{})
			var maxDur float64
			var op interface{}
			hasError := false
			for _, spRaw := range spans {
				sp, _ := spRaw.(map[string]interface{})
				if d, ok := sp["duration"].(float64); ok && d/1000.0 > maxDur {
					maxDur = d / 1000.0
					op = sp["operationName"]
				}
				if tags, ok := sp["tags"].([]interface{}); ok {
					for _, tRaw := range tags {
						if tMap, ok := tRaw.(map[string]interface{}); ok && tMap["key"] == "error" && tMap["value"] == true {
							hasError = true
						}
					}
				}
			}
			stLabel := "ok"
			if hasError {
				stLabel = "error"
			}
			if statusFilter != "" && statusFilter != "any" && stLabel != statusFilter {
				continue
			}
			out = append(out, map[string]interface{}{
				"trace_id":    tid,
				"service":     defaultSvc,
				"operation":   op,
				"duration_ms": maxDur,
				"span_count":  len(spans),
				"status":      stLabel,
			})
			if len(out) >= limit {
				break
			}
		}
	}
	return out
}

func parseTraceSpansPayload(raw []byte, maxSpans int) ([]parsedSpan, bool, error) {
	out := make([]parsedSpan, 0)
	truncated := false
	var top map[string]interface{}
	if err := json.Unmarshal(raw, &top); err != nil {
		return out, false, err
	}

	if res, ok := top["result"].(map[string]interface{}); ok {
		if rSpans, ok := res["resourceSpans"].([]interface{}); ok {
			for _, rsRaw := range rSpans {
				rs, _ := rsRaw.(map[string]interface{})
				svc := extractOTLPService(rs, "unknown")
				scopeSpans, _ := rs["scopeSpans"].([]interface{})
				for _, ssRaw := range scopeSpans {
					ss, _ := ssRaw.(map[string]interface{})
					spans, _ := ss["spans"].([]interface{})
					for _, spRaw := range spans {
						if len(out) >= maxSpans {
							truncated = true
							return out, truncated, nil
						}
						sp, _ := spRaw.(map[string]interface{})
						sid, _ := sp["spanId"].(string)
						pid, _ := sp["parentSpanId"].(string)
						op, _ := sp["name"].(string)
						durMs := otlpDurationMs(sp["startTimeUnixNano"], sp["endTimeUnixNano"])
						startRFC := otlpNanoToRFC3339(sp["startTimeUnixNano"])
						endRFC := otlpNanoToRFC3339(sp["endTimeUnixNano"])
						st := "ok"
						if stObj, _ := sp["status"].(map[string]interface{}); isOTLPStatusError(stObj) {
							st = "error"
						}
						attrs := extractOTLPAttrs(sp["attributes"])
						out = append(out, parsedSpan{
							SpanID:       sid,
							ParentSpanID: pid,
							Service:      svc,
							Operation:    op,
							DurationMs:   durMs,
							Status:       st,
							StartTime:    startRFC,
							EndTime:      endRFC,
							Attributes:   attrs,
						})
					}
				}
			}
			return out, truncated, nil
		}
	}

	if dataArr, ok := top["data"].([]interface{}); ok && len(dataArr) > 0 {
		tr, _ := dataArr[0].(map[string]interface{})
		procs, _ := tr["processes"].(map[string]interface{})
		spans, _ := tr["spans"].([]interface{})
		for _, spRaw := range spans {
			if len(out) >= maxSpans {
				truncated = true
				return out, truncated, nil
			}
			sp, _ := spRaw.(map[string]interface{})
			sid, _ := sp["spanID"].(string)
			op, _ := sp["operationName"].(string)
			pidStr, _ := sp["processID"].(string)
			svc := "unknown"
			if pObj, ok := procs[pidStr].(map[string]interface{}); ok {
				if sn, ok := pObj["serviceName"].(string); ok {
					svc = sn
				}
			}
			durMicro, _ := sp["duration"].(float64)
			startMicro, _ := sp["startTime"].(float64)
			var startRFC, endRFC string
			if startMicro > 0 {
				startT := time.UnixMicro(int64(startMicro)).UTC()
				startRFC = startT.Format(time.RFC3339)
				endRFC = startT.Add(time.Duration(durMicro) * time.Microsecond).Format(time.RFC3339)
			}
			st := "ok"
			attrs := make(map[string]interface{})
			if tags, ok := sp["tags"].([]interface{}); ok {
				for _, tRaw := range tags {
					tMap, _ := tRaw.(map[string]interface{})
					if k, ok := tMap["key"].(string); ok {
						attrs[k] = tMap["value"]
						if k == "error" && tMap["value"] == true {
							st = "error"
						}
					}
				}
			}
			out = append(out, parsedSpan{
				SpanID:     sid,
				Service:    svc,
				Operation:  op,
				DurationMs: durMicro / 1000.0,
				Status:     st,
				StartTime:  startRFC,
				EndTime:    endRFC,
				Attributes: attrs,
			})
		}
	}
	return out, truncated, nil
}

func otlpNanoToRFC3339(raw interface{}) string {
	var ns int64
	switch x := raw.(type) {
	case string:
		ns, _ = strconv.ParseInt(x, 10, 64)
	case float64:
		ns = int64(x)
	}
	if ns <= 0 {
		return ""
	}
	return time.Unix(0, ns).UTC().Format(time.RFC3339)
}

func extractOTLPService(rs map[string]interface{}, fallback string) string {
	res, _ := rs["resource"].(map[string]interface{})
	attrs, _ := res["attributes"].([]interface{})
	for _, aRaw := range attrs {
		a, _ := aRaw.(map[string]interface{})
		if a["key"] == "service.name" {
			if v, ok := a["value"].(map[string]interface{}); ok {
				if s, ok := v["stringValue"].(string); ok && s != "" {
					return s
				}
			}
		}
	}
	return fallback
}

func extractOTLPAttrs(raw interface{}) map[string]interface{} {
	out := make(map[string]interface{})
	arr, _ := raw.([]interface{})
	for i, aRaw := range arr {
		if i >= 20 {
			break
		}
		a, _ := aRaw.(map[string]interface{})
		k, _ := a["key"].(string)
		if k == "" {
			continue
		}
		if v, ok := a["value"].(map[string]interface{}); ok {
			if s, ok := v["stringValue"]; ok {
				out[k] = s
			} else if b, ok := v["boolValue"]; ok {
				out[k] = b
			} else if n, ok := v["intValue"]; ok {
				out[k] = n
			} else if d, ok := v["doubleValue"]; ok {
				out[k] = d
			}
		}
	}
	return out
}

func otlpDurationMs(startRaw, endRaw interface{}) float64 {
	parseNano := func(v interface{}) int64 {
		switch x := v.(type) {
		case string:
			n, _ := strconv.ParseInt(x, 10, 64)
			return n
		case float64:
			return int64(x)
		}
		return 0
	}
	s := parseNano(startRaw)
	e := parseNano(endRaw)
	if e > s && s > 0 {
		return float64(e-s) / 1e6
	}
	return 0
}

func timeoutEnvelope(toolID, conn, env, scope string, args map[string]interface{}, qd, st, en string, started time.Time) evidence.ToolResultEnvelope {
	return evidence.ToolResultEnvelope{
		Status:      "timeout",
		Source:      evidence.ToolSource{Connector: conn, ConnectorVersion: connectorVersion, Environment: env, ResourceScope: scope},
		Request:     evidence.ToolRequestMeta{ToolID: toolID, NormalizedArguments: args, RenderedQueryDigest: qd},
		TimeRange:   evidence.TimeRange{Start: st, End: en, ClockBasis: "UTC"},
		Coverage:    evidence.CoverageStatus{Complete: false, TimedOut: true, Partial: true, Warnings: []string{"Upstream request exceeded deadline"}},
		Records:     []map[string]interface{}{},
		EvidenceIDs: []string{},
		DurationMs:  time.Since(started).Milliseconds(),
		ErrorCode:   "UPSTREAM_TIMEOUT",
	}
}

func unavailableEnvelope(toolID, conn, env, scope string, args map[string]interface{}, qd, st, en, msg string, started time.Time) evidence.ToolResultEnvelope {
	return evidence.ToolResultEnvelope{
		Status:       "unavailable",
		Source:       evidence.ToolSource{Connector: conn, ConnectorVersion: connectorVersion, Environment: env, ResourceScope: scope},
		Request:      evidence.ToolRequestMeta{ToolID: toolID, NormalizedArguments: args, RenderedQueryDigest: qd},
		TimeRange:    evidence.TimeRange{Start: st, End: en, ClockBasis: "UTC"},
		Coverage:     evidence.CoverageStatus{Complete: false, Warnings: []string{msg}},
		Records:      []map[string]interface{}{},
		EvidenceIDs:  []string{},
		DurationMs:   time.Since(started).Milliseconds(),
		ErrorCode:    "UPSTREAM_UNAVAILABLE",
		ErrorMessage: msg,
	}
}

func errorEnvelope(toolID, code, msg string, args map[string]interface{}, env string, started time.Time) evidence.ToolResultEnvelope {
	return evidence.ToolResultEnvelope{
		Status:       "error",
		Source:       evidence.ToolSource{Connector: "warden", ConnectorVersion: connectorVersion, Environment: env, ResourceScope: "unknown"},
		Request:      evidence.ToolRequestMeta{ToolID: toolID, NormalizedArguments: args, RenderedQueryDigest: evidence.ComputeDigest(args)},
		TimeRange:    evidence.TimeRange{ClockBasis: "UTC"},
		Coverage:     evidence.CoverageStatus{Complete: false, Warnings: []string{msg}},
		Records:      []map[string]interface{}{},
		EvidenceIDs:  []string{},
		DurationMs:   time.Since(started).Milliseconds(),
		ErrorCode:    code,
		ErrorMessage: msg,
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
