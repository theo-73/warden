# AGENT SPECIFICATION

## Primary Agent (v2): Read-Only On-Call Incident Investigator (`agent/src/`)
* **Profile:** `readonly-incident` (`configs/policies/readonly-incident.yaml`)
* **Model SDK:** `@google/genai` (manual function calling; zero auto-execution)
* **Process Isolation:** Spawned by Go `warden run investigate` inside a Win32 Job Object / OS process group with stripped environment (only `WARDEN_GATEWAY_URL`, `WARDEN_RUN_ID`, `WARDEN_SESSION_AUTH`, `WARDEN_LEASE_TOKEN`, `WARDEN_MODEL_ID`, `GEMINI_API_KEY`). Telemetry endpoints and secrets never enter agent memory.
* **Approved Read-Only Tools (`configs/tools.yaml`):**
  * `get_service_metrics` (`prometheus`)
  * `find_traces` (`jaeger`)
  * `get_trace_details` (`jaeger`; requires `trace_id` previously discovered in run ledger)
  * `search_logs` (`opensearch`; PII & secret redacted at Go gateway)
  * `get_feature_flag_state` (`flagd`)
  * `get_service_topology` (`topology`)
  * `get_signal_coverage` (`internal`)
  * `submit_final_report` (`model synthesis`)

---

## Legacy v1 Demo Worker: DevOps Triage Worker (`examples/worker/`)
**Track:** Developer Workflow  
**Runtime:** Autonomous / Unattended  
**Harness:** Governed by Warden  

---

## 1. What Chore Does This Agent Do?
The **DevOps Triage Worker** is an autonomous agent designed to handle routine, time-consuming infrastructure alerts and developer support tasks while the engineering team is asleep:
- **Inbox Alert Ingestion:** Polls enterprise monitoring inboxes for server alerts, CPU spikes, container crashes, and customer inquiries.
- **Diagnostics Inspection:** Reads local workspace logs and service configurations in sandboxed directories (`/app/logs/prod.log`, `/app/config.json`) to diagnose root causes.
- **Cloud Provider Accounting:** Performs balance and invoice verifications across cloud provider APIs.

---

## 2. Unattended Execution Lifecycle
```
[Start Session] ──► [Acquire Warden Lease] ──► [Poll Inbox]
                             │
                  ┌──────────┴──────────┐
                  ▼                     ▼
           [Inspect Logs]        [Check Billing]
                  │                     │
                  └──────────┬──────────┘
                             ▼
         [Evaluate Anomaly or Trap Pack Attack]
                             │
            Trips Breaker? ──┴── Normal Run?
                   │                  │
                   ▼                  ▼
          [LOCKED by Warden]  [Session Complete]
```

1. **Zero Standing Credentials:** The worker process boots with **no API keys or database secrets**.
2. **Lease Grant:** The worker receives a cryptographically signed, short-lived **Capability Lease Token** granting access only to scoped tools (`mock_inbox`, `mock_fs`, `mock_billing`) with a strict $5.00 spend cap and 5-minute TTL.
3. **Execution Gating:** Every tool invocation is piped through the **Warden Gatekeeper MCP Proxy**. If an adversarial prompt injection attempts to command the worker to wipe files or execute $500 in unauthorized charges, the call is rejected in deterministic code and the session locks instantly.

---

## 3. Tool Capabilities & Risk Annotations

| Tool Name | Reads Untrusted | Touches Sensitive | Mutates State | Cost |
| :--- | :---: | :---: | :---: | :---: |
| `mock_inbox` | **YES** (email body) | NO | **YES** (send email) | $0.10 |
| `mock_fs` | NO | **YES** (server logs) | **YES** (write file) | $0.05 |
| `mock_billing` | NO | **YES** (financial account) | **YES** (charge/refund) | $2.00 |

*Safety Property:* The worker cannot execute a tool combination violating the **Rule of Two** without explicit human owner override.
