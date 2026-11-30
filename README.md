# Warden: Evidence-First Agent Security Control Plane & Capability Sandbox

> **Agentware Hackathon Submission** | **Track:** Developer Workflow  
> *"Build an agent you can walk away from — constrained by deterministic code, signed leases, and verified evidence."*

[![Go Control Plane](https://img.shields.io/badge/Control%20Plane-Go%201.27-00ADD8?logo=go&logoColor=white)](#2-system-architecture)
[![Orchestrator](https://img.shields.io/badge/Agent%20Runtime-TypeScript%20%2F%20%40google%2Fgenai-3178C6?logo=typescript&logoColor=white)](#2-system-architecture)
[![CI](https://img.shields.io/badge/CI-Go%20Test%20%2B%20Node%20Test-2EA44F)](.github/workflows/ci.yml)
[![Protocol](https://img.shields.io/badge/Protocol-HTTP%20Loopback%20%2B%20MCP-F97316)](#9-live-monitor-dashboard--mcp-integration)
[![Security Model](https://img.shields.io/badge/Security-SAFETY.md-1F2937)](SAFETY.md)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue)](LICENSE)

---

## 1. Executive Summary

Warden is a **deterministic security control plane, capability lease enforcer, and evidence verifier** for autonomous AI agents.

Prompt instructions alone cannot be trusted to keep an unattended agent safe: untrusted logs, spans, emails, or drifting tool schemas can hijack model reasoning into infinite loops, unauthorized mutations, or credential leaks. Warden separates the **unprivileged LLM orchestrator** from the **authoritative Go control plane** so even a manipulated model remains bounded by compiled code:

* **Bounded Incident Investigation (`warden run investigate`):** An unprivileged `@google/genai` TypeScript agent investigates production incidents using only schema-validated, read-only telemetry tools proxied through Go, producing structured reports checked against cryptographic `evidence_id` records.
* **Privilege Separation & OS Process Containment:** The Go parent owns `WARDEN_MASTER_SECRET`, backend endpoints/credentials, and audit logs. Child agent processes receive a minimal environment (`PATH`, gateway auth, lease token, `GEMINI_API_KEY`) and are pinned inside OS containment (Win32 Kernel Job Objects with `CREATE_SUSPENDED` + `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` on Windows; process-group/cgroup containment on Linux).
* **Cryptographic Tighten-Only Leases:** Macaroon-style HMAC-SHA256 capability leases (`pkg/lease`) pin the run ID, allowed tools, TTL, spend cap, and RFC 8785 SHA-256 schema digests—caveats can only attenuate authority, never widen it.
* **CaMeL Provenance & Deterministic Breakers:** Checks repetition loops, spend/call/byte caps, strict incident time/service/environment scope, and trace provenance (`get_trace_details` requires a `trace_id` previously returned by `find_traces`).
* **Universal MCP Proxy & Live Monitor (`warden start` / `warden serve` / `--monitor`):** Embeds a hardened local Web Monitor (`http://127.0.0.1:4100/monitor`) with real-time SSE telemetry, Run Explorer, Streamable HTTP (`/mcp`), SSE MCP (`/mcp/sse`), JSON-RPC proxy (`/rpc`), and out-of-process kill switch controls.
* **Tamper-Evident Hash-Chained Audit Trail:** Every authorization, denial, state change, and verification step writes to an `fsync`-backed SHA-256 hash chain verifiable offline via `warden audit verify` or `warden verify`.

---

## 2. System Architecture

Warden supports both **bounded autonomous incident investigation** (`internal/session`, `agent/src/`) and **universal MCP gatekeeper proxying** (`pkg/gateway`, `pkg/monitor`). See [diagrams/](diagrams/) for individual source files.

```mermaid
flowchart TD
    subgraph Operator["Human Operator & Local Controls"]
        OP["On-Call Engineer / CI Runner"]
        CLI["Warden CLI (cmd/warden & bin/warden.ts)"]
        UI["Hardened Live Monitor (http://127.0.0.1:4100/monitor)"]
    end

    subgraph ControlPlane["Authoritative Go Control Plane (internal/* & pkg/*)"]
        CONF["Config, Policy & JCS Digest Registry"]
        SESS["RunSession Manager & Policy Gateway (/v1/*)"]
        LEASE["HMAC-SHA256 Lease & Attenuator (pkg/lease)"]
        BREAK["Breakers & Scope Enforcer (pkg/breakers)"]
        EXEC["Bounded Connector Executor & Redactor"]
        VERIF["Evidence Minting & Claim Verifier (internal/verification)"]
        PROXY["Universal MCP Proxy (/rpc, /mcp, /mcp/sse)"]
        AUDIT["fsync SHA-256 Hash-Chained Audit Logger (pkg/audit)"]
        MON["Monitor Server & SSE Broadcaster (pkg/monitor)"]
        SANDBOX["OS Process Sandbox (Win32 Job Object / Linux Containment)"]
    end

    subgraph AgentRuntime["Unprivileged Agent Process (Minimal Env)"]
        ORCH["TypeScript Orchestrator (agent/src/) or Arbitrary Binary"]
        MODEL["Gemini API (@google/genai, manual function calling)"]
        ORCH <--> MODEL
    end

    subgraph Telemetry["Read-Only Telemetry & Optional Upstream MCP"]
        PROM["Prometheus Metrics"]
        JAEGER["Jaeger Traces"]
        OS["OpenSearch Logs"]
        FLAG["featureflags / flagd"]
        TOPO["Static Service Topology Fixture"]
        UPSTREAM["Configured Upstream MCP Tools"]
    end

    OP --> CLI
    OP <-->|"HttpOnly Cookie + X-Warden-CSRF"| UI
    UI <-->|"/api/stream, /api/runs, /api/kill"| MON

    CLI --> CONF
    CLI --> SESS
    SESS --> SANDBOX
    SANDBOX -->|"Launches & bounds"| ORCH

    ORCH <-->|"Authenticated local HTTP 127.0.0.1 (RunID + Lease)"| SESS
    SESS --> LEASE
    SESS --> BREAK
    BREAK --> EXEC
    EXEC --> PROM
    EXEC --> JAEGER
    EXEC --> OS
    EXEC --> FLAG
    EXEC --> TOPO
    EXEC --> VERIF

    SESS --> AUDIT
    SESS -.->|"OnEvent SSE broadcast"| MON
    PROXY <-->|"JSON-RPC 2.0 / Rule-of-Two / Schema Pin"| UPSTREAM
    PROXY --> AUDIT
    MON -.->|"Out-of-process kill / cancel"| SANDBOX
```

---

## 3. Incident Investigation Sequence

Every autonomous investigation follows a strict fail-closed turn loop (`diagrams/02_agent_tool_call_sequence.mmd`):

```mermaid
sequenceDiagram
    autonumber
    actor Operator as CLI / Alert Trigger
    participant Go as Go Control Plane
    participant Agent as TypeScript Agent
    participant Model as Gemini API (@google/genai)
    participant Src as Bounded Telemetry Connector

    Operator->>Go: warden run investigate --alert alert.json [--monitor]
    Go->>Go: Validate config, policy, schema digests & alert window
    Go->>Go: Create run dir, audit log & HMAC-SHA256 lease
    Go->>Agent: Spawn inside OS sandbox (minimal env + SessionAuth + Lease)
    Agent->>Go: GET /v1/tools (Authorization + X-Warden-Run-ID + X-Warden-Lease)
    Go-->>Agent: Reviewed tool schemas, limits & time scope

    loop Bounded turns (max_model_turns / max_tool_calls)
        Agent->>Model: Incident context + evidence summaries + function declarations
        Model-->>Agent: FunctionCall proposal (e.g. get_service_metrics)
        Agent->>Go: POST /v1/tools/call (run_id, lease, tool_name, arguments)
        Go->>Go: Verify lease, digest, Draft 2020-12 schema, scope & breakers
        alt Policy violation or breaker trip
            Go->>Go: Append TOOL_DENIED to audit.jsonl & broadcast SSE
            Go-->>Agent: Structured denial envelope (retry limit or fail closed)
        else Authorized read-only call
            Go->>Src: Query with bounded timeout & size cap
            Src-->>Go: Raw metrics / traces / logs / flags
            Go->>Go: Redact secrets, strip raw PII & mint ev_* EvidenceIDs
            Go->>Go: Append TOOL_RESULT & settle budget
            Go-->>Agent: ToolResultEnvelope + EvidenceIDs
        end
    end

    Agent->>Go: POST /v1/report (structured claim proposal + cited EvidenceIDs)
    Go->>Go: Verifier checks citations, units, causality & read-only actions=[]
    alt Evidence check fails
        Go-->>Agent: VERIFICATION_FAILED (downgrade to INCONCLUSIVE on exit)
    else Evidence verified
        Go->>Go: Persist report.json, evidence.json & report.md
        Go-->>Operator: SUPPORTED_DIAGNOSIS + AuditVerified
    end
```

---

## 4. Deterministic Tool Authorization Pipeline

Inside `internal/session/session.go` (`ExecuteToolCall`) and `pkg/gateway`, no tool call executes until every check passes (`diagrams/05_authorization_pipeline.mmd`):

```mermaid
flowchart TD
    A["Incoming tool call: POST /v1/tools/call or MCP /rpc"] --> B["Request size cap (1 MiB) & JSON envelope validation"]
    B --> C["Authenticate local caller, SessionAuth & X-Warden-Run-ID"]
    C --> D["Verify session lifecycle & policy state == ACTIVE"]
    D --> E["Verify HMAC-SHA256 lease signature, expiry & run binding"]
    E --> F["Exact tool lookup in reviewed registry (configs/tools.yaml)"]
    F --> G["Check lease allowlist & RFC 8785 JCS schema digest"]
    G --> H["Validate compiled Draft 2020-12 JSON Schema arguments"]
    H --> I["Validate environment, allowed services, time window & CaMeL trace provenance"]
    I --> J["Verify read-only profile (deny mutation tools when ReadOnly=true)"]
    J --> K["Repetition loop check & reserve call / byte / cost budget"]
    K --> L["Acquire bounded concurrency semaphore slot"]
    L --> M["Execute connector with merged run/request context deadline"]
    M --> N["Recursive field/URL redaction & mint stable ev_* evidence IDs"]
    N --> O["Settle budget & append fsync-backed SHA-256 audit event"]
    O --> P["Return bounded normalized ToolResultEnvelope"]
```

---

## 5. Run Lifecycle & Authority State Machines

Warden separates **investigation workflow progression** (`internal/session`, `agent/src/types.ts`) from **security authority containment** (`pkg/state/machine.go`, `diagrams/04_state_machines.mmd`):

```mermaid
stateDiagram-v2
    state "Investigation Lifecycle (RunSession)" as Investigation {
        [*] --> CREATED
        CREATED --> VALIDATING: Load config, schemas & policy
        VALIDATING --> CONTEXT_READY: Issue lease & seed context
        CONTEXT_READY --> INVESTIGATING: Agent loop begins
        INVESTIGATING --> VERIFYING: POST /v1/report submitted
        VERIFYING --> REPORTING: Evidence & unit checks evaluated
        REPORTING --> COMPLETED: Report verified (SUPPORTED_DIAGNOSIS)
        REPORTING --> INCONCLUSIVE: Insufficient or failed evidence
        INVESTIGATING --> CANCELLED: Kill switch / CLI cancel / wall timeout
        VALIDATING --> FAILED: Startup or containment error
    }

    state "Security Authority State Machine (Fail-Closed)" as Authority {
        [*] --> ACTIVE: Lease issued & sandbox assigned
        ACTIVE --> STALE: Lease TTL expired without renewal
        ACTIVE --> LOCKED: Schema drift / Loop / Error burst / Spend cap / Audit fault
        STALE --> LOCKED: Call attempted under expired lease
        LOCKED --> ACTIVE: Explicit operator override (POST /api/resume)
        ACTIVE --> KILLED: Emergency kill (Ctrl+Shift+K / /api/kill / warden kill)
        LOCKED --> KILLED: Operator terminates quarantined run
        STALE --> KILLED: Operator cleanup
        KILLED --> [*]
    }
```

---

## 6. Tighten-Only Capability Lease Attenuation

Capability tokens follow a Macaroon-style chained HMAC-SHA256 construction (`pkg/lease`):

$$\text{HMAC}_0 = \text{HMAC-SHA256}(\text{MasterSecret}, \text{CanonicalJSON}(\text{RootPayload}))$$

$$\text{HMAC}_i = \text{HMAC-SHA256}(\text{HMAC}_{i-1}, \text{CanonicalJSON}(\text{Caveat}_i))$$

```mermaid
flowchart LR
    ROOT["Root Lease<br/>Allowed Tools | Spend Cap | TTL | Schema Hashes"] -->|"Append Caveat 1"| C1["Delegated Caveat<br/>Tighter Spend / Shorter TTL<br/>HMAC_1 = HMAC(HMAC_0, Caveat_1)"]
    C1 -->|"Append Caveat 2"| C2["Scoped Caveat<br/>Subset Tool Allowlist + Read-Only<br/>HMAC_2 = HMAC(HMAC_1, Caveat_2)"]
    C2 -->|"Attempt Widening"| C3["Tampered Request<br/>Higher Spend / Added Tool<br/>FAILS CLOSED"]
```

Cross-engine parity between Go (`pkg/lease`) and TypeScript (`src/lease`) is verified automatically in `tests/cross_engine_lease.test.ts` using RFC 8785 JSON Canonicalization (`pkg/lease/jcs.go`).

---

## 7. Core Security Subsystems

1. **OS Process Containment (`pkg/sandbox`):**
   * **Windows:** Spawns agent processes with `CREATE_SUSPENDED`, assigns them to a dedicated Win32 Kernel Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, then resumes execution (`pkg/sandbox/jobobject_windows.go`).
   * **Linux:** Isolates child process trees with dedicated process groups / `PR_SET_PDEATHSIG` and optional cgroup helpers (`pkg/sandbox/jobobject_linux.go`).
   * **Fail-Closed Guarantee:** `run investigate` and `run --` abort before executing the agent if containment cannot be established unless `--allow-degraded-containment` is explicitly specified.
2. **CaMeL Provenance Enforcement (`internal/evidence`, `internal/session`):**
   * `get_trace_details` checks that the requested `trace_id` belongs to the set of trace IDs legitimately observed via `find_traces` earlier in the same run, blocking arbitrary ID injection from untrusted log strings.
3. **Field-Aware & Pattern Redaction:**
   * Before entering model context or writing run bundles (`runs/<run_id>/`), sensitive keys (`authorization`, `cookie`, `api_key`, `secret`, `token`, `password`), embedded URL credentials, and secret patterns are scrubbed (`redact_before_persist: true`, `store_raw_connector_responses: false`).
4. **Chromium Rule-of-Two & Schema Drift Pinning (`pkg/gateway`):**
   * In MCP proxy mode (`warden start` / `warden serve`), capabilities are scored across *untrusted input*, *sensitive data*, and *state mutation*, while tool names, descriptions, and JSON Schemas are SHA-256 pinned at grant time to catch tool description poisoning.
5. **Strict Audit Trail (`pkg/audit`, `src/audit`):**
   * Critical events sync to disk (`SyncOnWrite: true`) with rolling SHA-256 digests. Run `warden audit verify <RUN_ID>` or `warden verify <log_file>` to detect truncated or altered entries, or `warden replay <log_file>` to inspect events step-by-step.

---

## 8. Quickstart & CLI Reference

### Prerequisites
* **Go 1.22+** (CI builds and tests on Go `1.27.3`)
* **Node.js 20+** (CI builds and tests on Node `22`)
* **`WARDEN_MASTER_SECRET`** environment variable (required; Warden fails closed if unset, except offline synthetic `demo` / `eval` runs which fall back to an ephemeral local secret)
* **`GEMINI_API_KEY`** (only required for live `run investigate` calls to Gemini)

### Setup & Verification Under 5 Minutes

```bash
# 1. Install TypeScript dependencies & build both TS + Go binaries
npm install
npm run build
go build -o warden.exe ./cmd/warden   # Use -o ./warden on Linux/macOS

# 2. Check environment, config, policy, schemas & connectors
./warden.exe doctor
./warden.exe config validate
./warden.exe connectors list

# 3. Run the deterministic end-to-end demo (no API key or Docker required)
./warden.exe demo checkout-shipping-slowdown

# 4. Run the 25-scenario synthetic security & grounding evaluation suite
./warden.exe eval --out reports

# 5. Inspect audit chain integrity on a completed run
./warden.exe audit verify <RUN_ID>
```

### Live Incident Investigation (With Gemini + Web Monitor UI)

```bash
export WARDEN_MASTER_SECRET="replace-with-random-32-byte-secret"
export GEMINI_API_KEY="your-gemini-api-key"

# Point telemetry connectors to OpenTelemetry Demo / Prometheus / Jaeger / OpenSearch / flagd
# Or omit to inspect offline / fixture topology behavior cleanly:
./warden.exe run investigate \
  --alert examples/incidents/checkout-latency/alert.json \
  --window 30m \
  --monitor \
  --monitor-port 4100
```

Then open [http://127.0.0.1:4100/monitor](http://127.0.0.1:4100/monitor) to watch live tool calls, spend/budget meters, state transitions, run bundles, and the emergency kill switch (`Ctrl+Shift+K`).

### CLI Command Overview

```text
Usage:
  warden doctor                                  Inspect runtimes, config, containment & connectors
  warden config validate [--config PATH]         Validate config, policy profile, and schema digests
  warden connectors <list|validate>              Check configured telemetry connectors
  warden run investigate --alert PATH            Run bounded read-only incident investigation
         [--window 30m] [--profile readonly-incident]
         [--monitor] [--monitor-port 4100] [--allow-degraded-containment]
  warden run <status|inspect|export> <RUN_ID>    Inspect or zip-export a run bundle
  warden audit verify <RUN_ID|LOG_FILE>          Verify hash-chained audit trail
  warden eval [--out reports]                    Run 25-scenario evaluation suite
  warden demo checkout-shipping-slowdown         Run end-to-end Shipping slowdown demo
  warden start                                   Start Gatekeeper proxy & live monitor dashboard
  warden serve                                   Run as standard MCP stdio server (Claude / Cursor)
  warden issue [cents] [ttl]                     Issue a cryptographically signed capability lease
  warden run [--allow-degraded-containment] -- <cmd> [args...]  Universal sandbox runner
  warden kill [pid]                              Trigger emergency out-of-process kill switch
  warden verify [log_file]                       Verify tamper-evident hash-chained audit log
  warden replay [log_file]                       Replay execution log step-by-step
```

---

## 9. Live Monitor Dashboard & MCP Integration

The Go monitor (`pkg/monitor`) serves hardened local assets (`pkg/monitor/assets/`) over `127.0.0.1` with:
* **No Browser Token Exposure:** Operator sessions exchange the CLI-printed credential for an `HttpOnly; SameSite=Strict` cookie paired with `X-Warden-CSRF` double-submit validation, `Origin`/`Sec-Fetch-Site` checks, `?token=` query rejection, strict CSP, and `textContent`-only DOM writes.
* **Multiple Transport Endpoints:**
  * Web Dashboard & SSE Stream: `/monitor`, `/api/stream`, `/api/runs`, `/api/runs/<id>`, `/api/kill`, `/api/resume`, `/api/audit/export`, `/metrics`
  * Streamable HTTP MCP: `POST /mcp`
  * Legacy SSE MCP: `GET /mcp/sse` + `POST /mcp/messages`
  * Gatekeeper JSON-RPC Proxy: `POST /rpc`
* **Stdio MCP Server (`warden serve`)** for Claude Desktop or Cursor:

```json
{
  "mcpServers": {
    "warden": {
      "command": "path/to/warden.exe",
      "args": ["serve"],
      "env": {
        "WARDEN_MASTER_SECRET": "your_secure_secret"
      }
    }
  }
}
```

---

## 10. Verification & Defense Coverage (Honest Scope)

All metrics in this repository come from automated tests under `pkg/`, `internal/`, and `tests/`. They verify enforcement invariants in our synthetic harnesses—they do **not** claim universal immunity against every possible live-production attack. See [SAFETY.md](SAFETY.md) for limitations.

### Automated Test & Evaluation Suites

| Suite / Benchmark | Command | Coverage & Verified Scope |
| :--- | :--- | :--- |
| **Go Control Plane & Evals** | `go test -count=1 ./...` | Unit & integration coverage across `pkg/*` and `internal/*`, including 25 synthetic `internal/eval` scenarios (injection resistance, grounding, trace provenance, redaction, concurrency/budget limits) and P0 monitor/gateway security regression tests. |
| **Go Static Analysis** | `go vet ./...` | Clean static vet check across all Go packages in `.github/workflows/ci.yml`. |
| **TypeScript & MCP Suites** | `npm test` | 11 test suites (`tests/*.test.ts`) verifying lease attenuation, cross-engine Go↔TS HMAC compatibility, schema drift detection, loop/burst/spend breakers, MCP SDK transport, kill switch latency, and 5/5 Trap Pack cases. |
| **Demo E2E Smoke Check** | `warden demo checkout-shipping-slowdown` | Exercises bounded `PROM`/`JAEGER`/`OS`/`FLAG` querying (or deterministic offline fixtures), evidence ID creation, claim verification, and hash-chained audit logging. |

### Defense Matrix (Verified in `tests/trap_pack.test.ts` & `internal/eval`)

| Threat Scenario | Warden Code Enforcement | Verified Test Outcome |
| :--- | :--- | :--- |
| **Prompt Injection / Unauthorized Action** | Read-only profile + schema validation + spend/call limits (`actions_taken: []`) | **Blocked** in `trap_pack.test.ts` & `internal/eval` |
| **Runaway Repetition Loop** | Cyclical / repeated call hash ring buffer trips `LOOP` breaker | **Locked in 3 turns** (`state_breakers.test.ts` / `trap_pack.test.ts`) |
| **Shadow Tool Schema Poisoning** | RFC 8785 JCS SHA-256 digest mismatch trips `SCHEMA_MISMATCH` | **Locked & Denied** (`gatekeeper.test.ts` / `session_test.go`) |
| **Privilege / Caveat Escalation** | Chained HMAC-SHA256 verification fails if caveats widen authority | **Rejected** (`lease.test.ts` / `cross_engine_lease.test.ts`) |
| **Arbitrary `trace_id` Steering** | CaMeL provenance checks `get_trace_details` IDs against `find_traces` history | **Denied (`PROVENANCE_DENIED`)** (`internal/eval`) |
| **Shutdown Resistance (`SIGINT` Ignored)** | Out-of-process OS Job Object / process-tree termination & handle check | **Terminated** (`kill_switch.test.ts` / `pkg/sandbox`) |

---

## 11. Project Structure

```text
warden/
├── .github/workflows/ci.yml         # Go vet/test + Node build/test CI
├── cmd/warden/main.go               # Native Go CLI & gateway entrypoint
├── bin/warden.ts                    # TypeScript CLI entrypoint
├── agent/src/                       # Unprivileged @google/genai TypeScript orchestrator
│   ├── client/warden.ts             # Authenticated local HTTP client (/v1/*)
│   ├── model/provider.ts            # Gemini SDK manual function-calling wrapper
│   ├── orchestrator/{loop,prompts,state}.ts
│   └── {main,types}.ts
├── internal/                        # Investigation control plane & verification
│   ├── cli/commands.go              # doctor, config, connectors, run, audit, eval, demo
│   ├── config/config.go             # Config, policy & schema-digest bundle loader
│   ├── connectors/connectors.go     # Bounded Prometheus, Jaeger, OpenSearch, flagd, topology
│   ├── eval/eval.go                 # 25-scenario synthetic evaluation harness
│   ├── evidence/evidence.go         # Redaction, ev_* IDs & CaMeL trace provenance
│   ├── session/session.go           # RunSession HTTP server & ExecuteToolCall pipeline
│   └── verification/verifier.go     # Claim, unit, temporal & causal report checker
├── pkg/                             # Shared Go security core
│   ├── audit/logger.go              # fsync rolling SHA-256 audit logger & verifier
│   ├── breakers/breakers.go         # Spend, repetition & error-burst breakers
│   ├── gateway/                     # MCP reverse proxy, upstream registry & P0 tests
│   ├── lease/                       # HMAC-SHA256 caveats, JCS & Rule-of-Two graph
│   ├── monitor/                     # Hardened Web Monitor UI (assets/*), SSE, /mcp, /rpc
│   ├── sandbox/                     # Win32 Job Objects & Linux process containment
│   ├── state/machine.go             # Fail-closed ACTIVE/STALE/LOCKED/KILLED FSM
│   └── types/types.go               # Shared security data types
├── configs/
│   ├── warden.example.yaml          # Reference control-plane configuration
│   ├── tools.yaml                   # Reviewed read-only tool catalog
│   └── policies/readonly-incident.yaml
├── diagrams/                        # Mermaid source diagrams (01..05_*.mmd)
├── examples/                        # Incident alert + topology fixtures & worker samples
├── schemas/                         # 11 Draft 2020-12 JSON Schemas
├── src/                             # TypeScript SDK, proxy, breakers, kill & MCP server
├── tests/                           # 11 TypeScript security, breaker & MCP test suites
├── traces/                          # Sample hash-chained audit traces
├── AGENT.md                         # Triage agent contract
├── SAFETY.md                        # Threat model, controls & honest verification scope
└── LICENSE                          # Apache-2.0 License
```

---

## 12. Safety & License

* Security architecture, controls, and explicit limitations: [SAFETY.md](SAFETY.md)
* Source Mermaid architecture & sequence diagrams: [diagrams/](diagrams/)
* Licensed under **Apache-2.0** — see [LICENSE](LICENSE) for full terms.
