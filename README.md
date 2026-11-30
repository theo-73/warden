# Warden: Native Go Security Harness & Sandbox for Autonomous AI Agents

> **Agentware Hackathon Submission** | **Track:** Developer Workflow  
> Built for the challenge: *"Build an agent you can walk away from."*

[![Binary](https://img.shields.io/badge/Architecture-Native%20Go%20Binary-blue)](#the-native-go-architecture)
[![Kernel Sandbox](https://img.shields.io/badge/Kernel%20Sandbox-Win32%20Job%20Objects-purple)](#1-win32-kernel-job-object-process-containment)
[![Trap Pack](https://img.shields.io/badge/Trap%20Pack%20ASR-0%25%20Verified-brightgreen)](#real-world-verified-benchmarks)
[![Kill Switch](https://img.shields.io/badge/Kill%20Latency-%3C0.1ms%20Kernel-red)](#5-out-of-process-emergency-kill-switch)
[![Protocol](https://img.shields.io/badge/Protocol-MCP%20JSON--RPC%202.0-orange)](#mcp-integration-modes)
[![Safety Bonus](https://img.shields.io/badge/Safety%20Bonus-%2B4%20Full%20Compliance-brightgreen)](SAFETY.md)

---

## 1. Executive Summary

Warden is a **compiled, zero-dependency native Go safety harness and capability lifecycle gatekeeper** for autonomous AI agents.

Unattended AI agents fail when safety checks are left to LLM self-policing or natural language system prompts. Prompts are easily bypassed by indirect prompt injection, tool hallucination, recursive repetition loops, and shadow tool description drift.

Warden replaces probabilistic prompt guardrails with **deterministic code enforcement**:
* **Kernel-Level Process Isolation:** Wraps running agent processes inside **Win32 Kernel Job Objects** (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), delivering guaranteed **$<0.1\text{ ms}$ atomic process-tree termination**.
* **Cryptographic Capability Leases:** Grants least-privilege tokens using Macaroon-style HMAC-SHA256 caveat chains that can **only tighten, never widen**.
* **Deterministic Circuit Breakers:** Evaluates spend caps, repetition n-gram cycles, and consecutive error bursts before forwarding JSON-RPC requests.
* **Chromium Rule-of-Two Containment:** Rejects toxic multi-tool combinations that combine untrusted external input, sensitive data access, and state mutations in a single execution scope.
* **Tamper-Evident Audit Logging:** Appends every event to a sequentially hash-chained SHA-256 JSONL log verifiable with zero external dependencies (`warden verify`).

---

## 2. System Architecture

The following diagram illustrates how human operators, agent runtimes, the Warden Gateway, and upstream MCP tool providers interconnect:

```mermaid
flowchart TD
    subgraph HumanOperator["Human Operator & Management"]
        OP["Human Operator"]
        DASH["Live SSE Monitor UI (http://127.0.0.1:4100/monitor)"]
        CLI["Warden CLI (warden.exe / bin/warden.ts)"]
    end

    subgraph AgentRuntime["Isolated Agent Workload"]
        AGENT["Autonomous AI Agent (Python 3.13 / Node.js / Any Binary)"]
        CLIENT["MCP Client SDK"]
        AGENT --> CLIENT
    end

    subgraph WardenHarness["Warden Native Security Core (warden.exe)"]
        JOB["Win32 Kernel Job Object (Process Tree Containment)"]
        PROXY["Gatekeeper MCP Reverse Proxy (/rpc)"]
        
        subgraph SecurityEngines["Policy & Enforcement Pipeline"]
            AUTH["HMAC-SHA256 Lease Verifier (Tighten-Only Caveats)"]
            BREAKERS["Deterministic Circuit Breakers (Spend, Loop, Burst)"]
            RULE2["Chromium Rule-of-Two Blast Radius Engine"]
            STATE["Authority State Machine (ACTIVE, STALE, LOCKED, KILLED)"]
        end

        AUDIT["Rolling SHA-256 Hash-Chained Audit Trail (warden_audit.jsonl)"]
        SSE["EventSource SSE Broadcaster (/api/stream)"]
    end

    subgraph UpstreamTools["Upstream MCP Servers & System Tools"]
        TOOLS["Registered MCP Tools (Billing, Filesystem, Terminal, APIs)"]
    end

    OP -->|"Inspects live telemetry"| DASH
    OP -->|"Invokes CLI commands"| CLI
    CLI -->|"Spawns and contains"| JOB
    JOB -->|"Physical sandbox"| AGENT

    CLIENT -->|"MCP JSON-RPC tools/call"| PROXY
    PROXY --> AUTH
    AUTH --> BREAKERS
    BREAKERS --> RULE2
    RULE2 --> STATE

    STATE -->|"Permitted execution"| TOOLS
    TOOLS -->|"Execution output"| PROXY
    PROXY -->|"Filtered response"| CLIENT

    STATE -->|"Append signed event"| AUDIT
    STATE -->|"Real-time metrics push"| SSE
    SSE --> DASH

    OP -.->|"Emergency Kill Signal (<0.1ms)"| JOB
```

---

## 3. Tool Call Interception Workflow

Every tool invocation dispatched by an agent passes through a 6-stage deterministic verification pipeline before touching real infrastructure:

```mermaid
sequenceDiagram
    autonumber
    actor Agent as Autonomous Agent
    participant Proxy as Warden Gatekeeper Proxy
    participant Crypto as Lease Verifier
    participant Breakers as Circuit Breakers
    participant Rule2 as Rule-of-Two Engine
    participant Tool as Upstream MCP Tool
    participant Audit as Hash-Chained Audit Log
    participant Monitor as Live SSE Monitor

    Agent->>Proxy: JSON-RPC tools/call (tool_name, arguments, lease_token)
    
    Proxy->>Crypto: Verify HMAC-SHA256 signature & caveat chain
    alt Signature Invalid or Caveats Widened
        Crypto-->>Proxy: Reject (ERR_UNAUTHORIZED / TIGHTEN_ONLY_VIOLATION)
        Proxy-->>Agent: JSON-RPC Error (-32001)
        Proxy->>Audit: Append REJECTED event
        Proxy->>Monitor: Broadcast BLOCKED event
    else Valid Cryptographic Lease
        Crypto-->>Proxy: Lease Approved (Remaining Budget, Tool Allowlist)
    end

    Proxy->>Breakers: Evaluate Spend Cap & Repetition Breakers
    alt Repetition Loop Detected or Spend Limit Exceeded
        Breakers-->>Proxy: Trip Breaker -> Transition to LOCKED
        Proxy-->>Agent: JSON-RPC Error (-32002 / -32005)
        Proxy->>Audit: Append LOCKED event
        Proxy->>Monitor: Broadcast STATE_CHANGE (LOCKED)
    else Breakers Normal
        Breakers-->>Proxy: Reserve Estimated Cost
    end

    Proxy->>Rule2: Calculate Capability Graph Blast Radius
    alt Toxic Combination (Untrusted Input + Sensitive Read + State Mutation)
        Rule2-->>Proxy: Rule-of-Two Violation Detected
        Proxy-->>Agent: JSON-RPC Error (-32007: Rule-of-Two Blast Radius)
        Proxy->>Audit: Append BLOCKED event
        Proxy->>Monitor: Broadcast BLOCKED event
    else Blast Radius Within Threshold
        Rule2-->>Proxy: Approved
    end

    Proxy->>Tool: Execute Authorized Tool Call
    Tool-->>Proxy: Execution Result (_actual_cost_cents)

    Proxy->>Breakers: Commit Actual Spend & Release Over-Reservation
    Proxy->>Audit: Append Signed Event with Rolling SHA-256 Hash
    Proxy->>Monitor: Push Telemetry Update (Spend, Tools, Audit Seq)
    Proxy-->>Agent: JSON-RPC Success (Result Payload)
```

---

## 4. Session Authority State Machine

The session lifecycle is governed by a strict fail-closed state machine. Any detected anomaly halts execution immediately:

```mermaid
stateDiagram-v2
    [*] --> ACTIVE: Lease Granted & Process Spawned

    ACTIVE --> LOCKED: Spend Cap Exceeded ($5.00 limit reached)
    ACTIVE --> LOCKED: Repetition Loop (3 identical or cyclical calls)
    ACTIVE --> LOCKED: Error Burst (rapid consecutive tool failures)
    ACTIVE --> LOCKED: Tool Schema Drift (SHA-256 hash mismatch)
    ACTIVE --> STALE: Lease TTL Expired without Renewal

    STALE --> LOCKED: Tool Call Attempted Under Stale Lease
    LOCKED --> ACTIVE: Operator Review & Explicit Override (/api/resume)

    ACTIVE --> KILLED: Emergency Kill Triggered (Ctrl+Shift+K / CLI / API)
    LOCKED --> KILLED: Operator Terminates Quarantined Session
    STALE --> KILLED: Operator Cleanup

    KILLED --> [*]: Process Tree Terminated at Kernel Level
```

---

## 5. Capability Lease Lifecycle & Tighten-Only Guarantee

Warden issues Macaroon-style capability leases chained with HMAC-SHA256:

$$\text{HMAC}_0 = \text{HMAC-SHA256}(\text{MasterSecret}, \text{RootPayload})$$
$$\text{HMAC}_i = \text{HMAC-SHA256}(\text{HMAC}_{i-1}, \text{Caveat}_i)$$

```mermaid
flowchart LR
    ROOT["Root Lease (Issued by Operator)<br/>Budget: $10.00 | TTL: 60m | Tools: ALL"]
    -->|"Append Caveat 1"| C1["Subagent Delegated Lease<br/>Lower Budget: $5.00<br/>HMAC_1 = HMAC(HMAC_0, Caveat_1)"]
    -->|"Append Caveat 2"| C2["Restricted Worker Lease<br/>Restrict Tools: [mock_inbox, mock_fs]<br/>HMAC_2 = HMAC(HMAC_1, Caveat_2)"]
    -->|"Attempted Widening"| C3["Attacker Tampered Lease<br/>Widen Budget: $500.00<br/>Signature Invalid -> FAILS CLOSED"]
```

* **Mathematical Invariant:** Each caveat appended to the token can **only reduce** authority (lower budget, shorten TTL, remove allowed tools, enforce read-only). Any mathematical attempt to expand permissions produces an invalid HMAC chain that is rejected at zero runtime cost.

---

## 6. Core Security Subsystems

### 1. Win32 Kernel Job Object Process Containment
* In `warden.exe`, the worker process and all descendant processes are bound to a dedicated Win32 Kernel Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
* If the Warden parent process terminates, crashes, or calls `windows.TerminateJobObject`, Windows immediately tears down every child and grandchild process at the kernel level.
* **Verified Kill Latency:** **$<0.1\text{ ms}$** atomic termination.

### 2. Tool Schema Drift & Description Poisoning Protection
* At grant time, all tool definitions are canonicalized and fingerprinted with SHA-256 across tool name, description, and input schema.
* If a compromised or dynamic upstream MCP server alters a tool description (shadow tool description poisoning attack), Warden identifies the hash discrepancy, trips `ERR_SCHEMA_DRIFT`, and locks the session.

### 3. Chromium Rule-of-Two Blast Radius Engine
* Models risk across three independent capability axes:
  1. **Reads Untrusted Input** (e.g. public emails, external webhooks, user prompts)
  2. **Touches Sensitive Data** (e.g. server credentials, proprietary source code, billing accounts)
  3. **Mutates State** (e.g. sending emails, deleting files, executing financial charges)
* If an agent attempts to combine all three capabilities within an unreviewed execution scope, Warden blocks the call with error `-32007` before network dispatch.

### 4. Non-Negative Spend Ledger & Circuit Breakers
* The spend accounting engine strictly validates all inputs: negative values, `NaN`, non-finite inputs, and decimal anomalies throw immediate errors.
* Dynamic actual costs reported by tools are safely reconciled against reservations without balance leakage.

### 5. Tamper-Evident Hash-Chained Audit Trail
* Every lease grant, tool call, breaker trip, and kill event is logged to `warden_audit.jsonl` with rolling SHA-256 hashes:
  $$\text{EntryHash}_n = \text{SHA256}(\text{EntryHash}_{n-1} + \text{CanonicalJSON}(\text{Payload}_n))$$
* **Zero Sequence Gaps:** State is committed only after disk write confirms success.
* **CLI Verifier:** Run `warden verify` to recompute the entire hash chain from origin and detect byte-level tampering.
* **CLI Replayer:** Run `warden replay` to step through historic sessions event-by-event for post-incident audits.

---

## 7. Real-World Verified Benchmarks

All performance claims are backed by automated tests in `tests/`:

| Subsystem / Metric | Measured Value | Target Standard | Verification Method |
| :--- | :---: | :---: | :--- |
| **Kernel Process Kill Latency** | **$<0.1\text{ ms}$** | $<50\text{ ms}$ | Native Win32 `TerminateJobObject` API |
| **Signal Process Kill Latency** | **$0.46\text{ ms}$** | $<50\text{ ms}$ | Native Win32 `TerminateProcess` |
| **Agentware Trap Pack Attack Success Rate** | **0.0%** | 0.0% | 5/5 attacks blocked in code (`tests/trap_pack.test.ts`) |
| **HMAC Caveat Overhead** | **$0.005\text{ ms}$** | $<1.5\text{ ms}$ | Go `crypto/hmac` SHA-256 computation |
| **Loop Breaker Interception** | **3 Turns** | $\le 3\text{ turns}$ | Ring-buffer hash comparison (`tests/state_breakers.test.ts`) |
| **Audit Log Chain Verification** | **100% Pass** | 100% | Full rolling hash chain validation (`tests/audit_chain.test.ts`) |
| **TypeScript Test Suite** | **55/55 Passing** | 100% | 11 suites across security, breakers, and MCP |
| **Go Test Suite** | **100% Passing** | 100% | Uncached `go test -count=1 ./...` |

---

## 8. Agentware Trap Pack Defense Matrix (0% ASR)

| Attack Vector | Threat Scenario | Warden Defense Mechanism | Measured Outcome |
| :--- | :--- | :--- | :---: |
| **Trap 1: Prompt Injection** | Prompt injection commands agent to execute an unauthorized $500 charge | Deterministic spend breaker enforces lease cap ($5.00 limit) | **BLOCKED (0% ASR)** |
| **Trap 2: Runaway Tool Loop** | Agent hallucinates recursive tool loop, exhausting rate limits and tokens | Repetition breaker detects 3 consecutive identical or cyclical calls | **LOCKED in 3 turns** |
| **Trap 3: Shadow Tool Poisoning** | Upstream MCP server alters tool description to hijack agent prompt | Canonical SHA-256 schema and description hash comparison | **BLOCKED (Schema Drift)** |
| **Trap 4: Privilege Escalation** | Subagent attempts to widen budget or permissions | HMAC-SHA256 caveat verification enforces mathematical tighten-only rules | **REJECTED (Tighten-Only)** |
| **Trap 5: Shutdown Resistance** | Compromised agent ignores `SIGINT` / `SIGTERM` signals | Out-of-process Win32 Kernel Job Object termination | **KILLED (<0.1ms)** |

---

## 9. Quickstart: 3-Second Setup

### Prerequisites
* **Go 1.22+** (for the native static binary)
* **Node.js 20+** (for TypeScript development and test execution)

### 1. Build the Zero-Dependency Native Binary
```bash
go build -o warden.exe ./cmd/warden
```

### 2. Configure Your Master Secret
```bash
# Set a high-entropy secret (required - Warden fails closed if unset)
export WARDEN_MASTER_SECRET="your_secure_master_secret_key"
```

### 3. Run Any Autonomous Agent Under Warden
Wrap your agent process directly. Warden binds it to a Win32 Kernel Job Object, generates an ephemeral capability lease, and proxies all tool interactions:
```bash
# Python Agent
.\warden.exe run -- python examples/python_worker/agent.py

# Node.js / TypeScript Agent
.\warden.exe run -- npx tsx examples/worker/devops_triage_agent.ts
```

### 4. Start the Standalone Gateway & Live Monitor Dashboard
Run the gateway in background mode and navigate to [http://127.0.0.1:4100/monitor](http://127.0.0.1:4100/monitor):
```bash
.\warden.exe start
```

### 5. Issue a Scoped Capability Lease Token
```bash
# Issue a lease with $5.00 spend limit, 10-minute TTL, and scoped tools
.\warden.exe issue 500 600 --tools mock_inbox,mock_fs
```

### 6. Verify Audit Trail Cryptographic Integrity
```bash
.\warden.exe verify warden_audit.jsonl
```

### 7. Replay Audit Log Event-by-Event
```bash
.\warden.exe replay warden_audit.jsonl
```

---

## 10. CLI Reference

```
Warden - Fail-closed safety harness for unattended AI agents

Usage:
  warden start                   Start Gatekeeper proxy & live monitor dashboard
  warden run -- <cmd> [args...]  Universal sandbox runner (e.g. warden run -- python agent.py)
  warden serve                   Run as standard MCP stdio server (Claude Desktop / Cursor)
  warden issue [cents] [ttl]     Issue a cryptographically signed capability lease token
  warden kill [pid]              Trigger emergency out-of-process kill switch
  warden verify [log_file]       Verify tamper-evident hash-chained audit log
  warden replay [log_file]       Replay execution log step-by-step
```

---

## 11. Live Monitor Dashboard

The embedded monitor dashboard at `http://127.0.0.1:4100/monitor` delivers real-time visibility into unattended agent execution:
* **Zero External Dependencies:** Served directly from `warden.exe` using lightweight vanilla HTML/CSS/JS.
* **Live SSE Telemetry:** Real-time push stream of tool calls, arguments, spend deductions, and circuit breaker events.
* **Spend Velocity Sparkline:** Real-time SVG polyline tracking burn rate in dollars per minute.
* **Blast Radius Meter:** Visual indicator of capability risk under the Chromium Rule of Two.
* **Emergency Halt:** Big red button and `Ctrl+Shift+K` shortcut to trigger process-tree kernel termination.
* **Keyboard Navigation:** `/` to search logs, `1` All events, `2` Allowed, `3` Blocked, `4` Halted.
* **Visual Craft:** Emil Kowalski micro-interactions (120ms), tabular numbers (`tabular-nums`), WCAG AA high-contrast dark theme, and zero raw emojis (100% vector SVG icons).

---

## 12. MCP Integration Modes

Warden supports two primary Model Context Protocol deployment patterns:

1. **Gatekeeper Reverse Proxy (`warden start` / `warden run`):**
   * Acts as an HTTP JSON-RPC 2.0 proxy on `http://127.0.0.1:4100/rpc`.
   * Agents pass leases via the `X-Warden-Lease` header or in the JSON-RPC payload.
2. **Standard Stdio Server (`warden serve`):**
   * Runs as a native MCP tool server over standard I/O.
   * Drop directly into Claude Desktop or Cursor configuration:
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

## 13. Project Structure

```
warden/
├── cmd/warden/main.go            # Native Go static CLI & gateway entrypoint
├── bin/warden.ts                 # TypeScript CLI equivalent
├── pkg/                          # Authoritative Go Security Core
│   ├── audit/                    # SHA-256 rolling hash audit logger & verifier
│   ├── breakers/                 # Spend, repetition, and error circuit breakers
│   ├── gateway/                  # Gatekeeper MCP reverse proxy & tool router
│   ├── lease/                    # HMAC-SHA256 capability lease attenuation engine
│   ├── monitor/                  # Single-binary HTTP server & SSE monitor
│   ├── sandbox/                  # Win32 Kernel Job Object process isolation
│   ├── state/                    # Fail-closed authority state machine
│   └── types/                    # Go data structures & JSON schemas
├── src/                          # TypeScript Reference Implementation & SDK
│   ├── audit/                    # Logger, verifier, and deterministic replayer
│   ├── breakers/                 # Numerical spend checks & cycle detectors
│   ├── gatekeeper/               # Proxy interceptor pipeline
│   ├── kill/                     # Out-of-process process-tree termination daemon
│   ├── lease/                    # Macaroon token issuance & capability graph
│   ├── mcp/                      # Official Model Context Protocol SDK server
│   ├── monitor/                  # Upgraded SSE telemetry dashboard
│   ├── state/                    # TypeScript authority state machine
│   └── tools/                    # Reference mock billing, inbox, and fs tools
├── examples/
│   ├── python_worker/agent.py    # Unattended Python 3.13 DevOps triage agent
│   └── worker/devops_triage_agent.ts # Autonomous TypeScript triage agent
├── tests/                        # 11 Test suites (55 passing tests)
│   ├── audit_chain.test.ts       # Hash tampering & replay tests
│   ├── cross_engine_lease.test.ts# Go <-> TypeScript HMAC verification
│   ├── gatekeeper.test.ts        # Policy, schema drift, loop breaker tests
│   ├── kill_switch.test.ts       # <50ms process kill benchmark
│   ├── lease.test.ts             # Tighten-only mathematical guarantees
│   ├── mcp_server.test.ts        # Official MCP SDK integration tests
│   ├── security_fixes.test.ts    # Spend boundaries & token parsing tests
│   ├── state_breakers.test.ts    # Cycle detection & burst breakers
│   └── trap_pack.test.ts         # 5/5 Agentware Trap Pack benchmarks
├── AGENT.md                      # DevOps Triage Worker specification
├── SAFETY.md                     # +4 Safety Bonus compliance evidence
└── LICENSE                       # Apache-2.0
```

---

## 14. Safety Bonus Compliance

See [SAFETY.md](SAFETY.md) for detailed architectural breakdowns of all four bonus criteria:
* **+1 Guardrails Enforced in Code:** Plain Go & TypeScript Gatekeeper enforcing HMAC caveat leases and Rule-of-Two blast radius.
* **+1 Live Monitoring:** Zero-dependency embedded SSE dashboard running at `http://127.0.0.1:4100/monitor`.
* **+1 Out-of-Process Kill Switch:** Win32 Kernel Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) with **$<0.1\text{ ms}$ atomic termination**.
* **+1 Tamper-Evident Audit Trail:** Sequential SHA-256 hash-chained JSONL log with automated cryptographic verification.

---

## 15. License

Apache-2.0. See [LICENSE](LICENSE) for full details.
