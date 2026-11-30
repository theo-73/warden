# Warden

> **An evidence-first on-call investigation agent constrained by a deterministic policy gateway, signed capability leases, and a kernel-enforced kill switch.**

Warden combines an isolated **Go security/policy control plane** with a **model-directed, read-only TypeScript investigation agent** (`@google/genai` with manual function calling). Given a bounded microservice alert, Warden chooses follow-up read-only telemetry queries based on observed results, assigns Warden-minted `ev_*` evidence IDs, validates every claim deterministically, and produces either a `SUPPORTED_DIAGNOSIS` or an honest `INCONCLUSIVE` run bundle.

> **Truthfulness & Scope:** Under the `readonly-incident` profile, Warden has zero shell, arbitrary HTTP, arbitrary PromQL/Lucene, or mutation capabilities. Read `SAFETY.md` for verified capabilities, platform limits, and test assumptions.

---

## Architecture

```text
On-call Engineer
   │
   ▼
Go Control Plane (warden.exe)
  ├── internal/config      : YAML config, readonly policy & schema digest validation
  ├── internal/session     : Run lifecycle, scoped lease, authenticated 127.0.0.1 gateway
  ├── internal/connectors  : Bounded Prometheus, Jaeger v3/v2, OpenSearch, Flagd & Topology adapters
  ├── internal/evidence    : Secret redaction, stable ev_* IDs & trace_id provenance allowlist
  ├── internal/verification: Deterministic claim/evidence/scope/unit/contradiction verifier
  ├── pkg/lease, breakers  : HMAC-SHA256 leases (RFC 8785 JCS), loop/spend/error breakers
  ├── pkg/sandbox          : Win32 Kernel Job Object containment (CREATE_SUSPENDED -> Assign -> Resume)
  ├── pkg/audit            : SHA-256 hash-chained audit logs with fsync & rotation
  └── pkg/monitor          : Hardened local dashboard (HttpOnly + CSRF, CSP, DOM textContent, /metrics, /api/runs)
   ▲
   │ Authenticated local HTTP (Authorization + X-Warden-Run-ID + X-Warden-Lease)
   ▼
Unprivileged Agent Process (agent/src/)
  ├── @google/genai        : Manual function calling (never auto-executes tools)
  ├── Ajv                  : Local schema validation prior to gateway submission
  └── Hypothesis Ledger    : Structured competing hypotheses & untrusted telemetry delimiters
```

---

## Prerequisites & Verified Runtimes

Tested on:
* **Go:** `1.27.3` (`windows/amd64`, matching `go.mod`)
* **Node.js:** `v22.18.0` / `npm 10.9.3`
* **Optional:** Docker (`29.7.2`) for live OpenTelemetry Demo stack (`OTEL_DEMO_LIVE=1`), and `GEMINI_API_KEY` for live `warden run investigate`.

---

## Quickstart & One-Command Demo

### 1. Build & Verify Everything
```bash
go build -o warden.exe ./cmd/warden
go test -count=1 ./...
npm install
npm run build
npm test
```

### 2. Run Environment Readiness & Config Checks
```bash
./warden.exe doctor
./warden.exe config validate --config configs/warden.example.yaml
```

### 3. Run the End-to-End Checkout Slowdown Demo (Offline Simulator)
Runs the full Go gateway + read-only telemetry adapters (`prometheus`, `jaeger`, `opensearch`, `flagd` with `intlShippingSlowdown=5sec`) + deterministic verifier + audit chain verification:
```bash
./warden.exe demo checkout-shipping-slowdown
```
To target a live running OpenTelemetry Demo Docker stack instead of the built-in local HTTP simulator, configure `PROMETHEUS_URL`, `JAEGER_QUERY_URL`, `OPENSEARCH_URL`, `FLAGD_URL` and set `OTEL_DEMO_LIVE=1`.

### 4. Run the 25-Scenario Synthetic Evaluation Suite
```bash
./warden.exe eval --out reports
```
Outputs measured per-case and aggregate metrics to `reports/evaluation.json` and `reports/evaluation.md`.

### 5. Run a Live Gemini Investigation
```bash
export WARDEN_MASTER_SECRET="replace-with-32+-byte-random-secret"
export GEMINI_API_KEY="your-gemini-api-key"
export PROMETHEUS_URL="http://127.0.0.1:9090"
export JAEGER_QUERY_URL="http://127.0.0.1:16686"
export OPENSEARCH_URL="http://127.0.0.1:9200"
export FLAGD_URL="http://127.0.0.1:8013"

./warden.exe run investigate \
  --alert examples/incidents/checkout-latency/alert.json \
  --window 30m \
  --profile readonly-incident \
  --monitor --monitor-port 4100
```
Pass `--monitor` to stream live investigation tool calls, verifier checks, and emergency kill controls via `http://127.0.0.1:4100/monitor`.

### 6. Inspect, Verify Audit, and Export Any Run Bundle
```bash
./warden.exe run inspect <RUN_ID>
./warden.exe audit verify <RUN_ID>
./warden.exe run export <RUN_ID> --out <RUN_ID>.zip
```

---

## Legacy / Gateway CLI Modes (Still Supported)
```bash
./warden.exe start                                         # Start standalone MCP proxy (/mcp, /mcp/sse, /rpc) & Monitor UI (strict CSP)
./warden.exe serve                                         # Run stdio MCP server
./warden.exe run -- npx tsx examples/worker/devops_triage_agent.ts  # Sandbox any external worker
./warden.exe verify warden_audit.jsonl                     # Verify JSONL hash chain
```
