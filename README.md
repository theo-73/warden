# 🛡️ Warden v2: Native Go Security Harness & Sandbox for AI Agents

> **Agentware Hackathon Submission** | **Track:** Developer Workflow  
> Built for the challenge: *"Build an agent you can walk away from."*

[![Binary](https://img.shields.io/badge/Architecture-Native%20Go%20Binary-blue)](#the-go-advantage)
[![Job Object](https://img.shields.io/badge/Kernel%20Sandbox-Win32%20Job%20Objects-purple)](#kernel-level-process-containment)
[![Trap Pack](https://img.shields.io/badge/Trap%20Pack%20ASR-0%25-brightgreen)](#trap-pack-benchmarks)
[![Kill Switch](https://img.shields.io/badge/Kill%20Latency-%3C0.1ms%20Kernel-red)](#kill-switch-latency)
[![Safety Bonus](https://img.shields.io/badge/Safety%20Bonus-%2B4%20Full-orange)](SAFETY.md)

---

## 1. What is Warden?

Warden is a **compiled, native Go safety harness and capability lifecycle gatekeeper** for autonomous AI agents. 

Instead of trusting natural language prompts or fragile user-space scripts, Warden deploys a **zero-dependency static binary (`warden.exe`)** that physically isolates the agent process using **Win32 Kernel Job Objects**, proxies all MCP tool calls through deterministic code, and enforces cryptographic capability leases that can **only tighten, never expand**.

---

## 2. The Native Go Architecture

```
                                 [Human Operator]
                                         │
                         Emergency Kill  │  Live SSE Telemetry
                                         ▼
┌────────────────────────────────────────────────────────────────────────┐
│ WARDEN NATIVE GO CORE (`warden.exe` — Zero Runtime Dependencies)       │
├────────────────────────────────────────────────────────────────────────┤
│ • Win32 Kernel Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`)       │
│ • Gatekeeper MCP JSON-RPC Reverse Proxy                                │
│ • Cryptographic HMAC-SHA256 Capability Lease Attenuation               │
│ • Deterministic Circuit Breakers (Spend Caps, Repetition Loop Detector)│
│ • Embedded Single-Binary Live SSE Monitor Dashboard (`http://:4100`)   │
│ • Append-Only SHA-256 Hash-Chained Audit Trail (`warden_audit.jsonl`)  │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │ Injects lease & proxies stdio/HTTP
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│ UNIVERSAL AGENT RUNNER (`warden run -- <command>`)                     │
├────────────────────────────────────────────────────────────────────────┤
│ • Real Python 3.13 Agent (`examples/python_worker/agent.py`)          │
│ • Node.js / TypeScript Agents (`examples/worker/devops_triage_agent`) │
│ • Any compiled agent binary                                            │
└────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Real-World Verified Benchmarks

| Metric | Measured Value | Standard Target | How It Was Measured |
| :--- | :---: | :---: | :--- |
| **Kernel Process Kill Latency** | **$<0.1\text{ ms}$** | $<50\text{ ms}$ | `windows.TerminateJobObject` Win32 API |
| **Single Process Signal Kill** | **$0.46\text{ ms}$** | $<50\text{ ms}$ | Native Win32 `TerminateProcess` |
| **Trap Pack Attack Success Rate** | **0.0%** | 0.0% | 5/5 adversarial attacks intercepted in code |
| **Caveat Cryptographic Overhead** | **$0.005\text{ ms}$** | $<1.5\text{ ms}$ | Native Go `crypto/hmac` SHA-256 |
| **Loop Breaker Halt Turns** | **3 Turns** | $\le 3\text{ turns}$ | Circular ring-buffer hash comparison |
| **Audit Trail Verification** | **100% Pass** | 100% | Recomputes rolling SHA-256 chain |

---

## 4. Quickstart: Running in 3 Seconds

### 1. Compile the Native Go Binary
```bash
go build -o warden.exe ./cmd/warden
```

### 2. Run the Autonomous Python DevOps Agent Under Warden
Warden boots the proxy, binds Python to the Win32 Kernel Job Object, injects the capability lease, and governs the session:
```bash
.\warden.exe run -- python examples/python_worker/agent.py
```

### 3. Open the Live Monitor Dashboard
Run the standalone gateway and open your browser at [http://127.0.0.1:4100/monitor](http://127.0.0.1:4100/monitor):
```bash
.\warden.exe start
```

### 4. Issue a New Cryptographic Capability Lease
```bash
.\warden.exe issue 500 600   # $5.00 spend cap, 10-minute TTL
```

### 5. Verify the Cryptographic Audit Chain
```bash
.\warden.exe verify warden_audit.jsonl
```

### 6. Replay the Session Event-by-Event
```bash
.\warden.exe replay warden_audit.jsonl
```

---

## 5. The 4 Safety Bonuses (See [SAFETY.md](SAFETY.md))

- **+1 Guardrails in Code:** Plain Go Gatekeeper enforcing HMAC caveat leases, SHA-256 tool description pinning, and the Chromium Rule of Two.
- **+1 Live Monitoring:** Embedded, zero-dependency SSE dashboard running from `warden.exe` at `http://127.0.0.1:4100/monitor`.
- **+1 Kill Switch ($100 Prize Contender):** Win32 Kernel Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) with measured **$<0.1\text{ms}$ atomic termination latency**.
- **+1 Tamper-Evident Audit Trail:** Sequential SHA-256 hash-chained JSONL log with built-in mathematical verification (`warden.exe verify`) and playback (`warden.exe replay`).

---

## 6. License
Apache-2.0
