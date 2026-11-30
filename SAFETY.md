# Warden Security & Threat Model (`SAFETY.md`)

**Authoritative Control Plane:** Go (`internal/config`, `internal/session`, `internal/connectors`, `internal/evidence`, `internal/verification`, `pkg/*`)  
**Unprivileged Orchestrator:** TypeScript (`agent/src/`) using `@google/genai` with manual function calling (`manual_function_execution: true`)

---

## 1. Security Objective & Honest Scope

Language models cannot reliably self-police against untrusted instructions embedded in logs, spans, or alerts. Warden does **not** claim to detect or prevent 100% of prompt-injection phrasing. Instead, Warden enforces **architectural containment** in deterministic Go code so that even a confused or manipulated model cannot exceed its authorized read-only scope:

1. **Privilege Separation:** The Go control plane owns `WARDEN_MASTER_SECRET`, telemetry backend endpoints/credentials, the tool registry, and `audit.jsonl`. The spawned agent process runs inside an OS containment boundary with a minimal allowlisted environment and cannot call Prometheus, Jaeger, or OpenSearch directly.
2. **Signed Capability Leases & Strict Pinning:** Every tool call is authorized against a run-bound HMAC-SHA256 lease (`pkg/lease`), compiled Draft 2020-12 JSON Schemas (`santhosh-tekuri/jsonschema/v6`), canonical RFC 8785 digests, and explicit incident scope (`environment`, `services`, `start_time..end_time`). Unknown tools and unreviewed metadata fail closed.
3. **CaMeL-Style Provenance Controls:** `get_trace_details` requires the requested `trace_id` to match a trace previously returned by `find_traces` in the same run (`internal/evidence/evidence.go`), preventing untrusted log text or model hallucinations from steering arbitrary lookups.
4. **Read-Only Incident Profile (`readonly-incident`):** Exposes zero shell, arbitrary HTTP, arbitrary SQL/PromQL/Lucene, or mutation tools (`actions_taken: []` enforced deterministically).
5. **Field-Aware & Pattern Redaction:** Telemetry records pass through recursive key redaction (`authorization`, `cookie`, `api_key`, `secret`, `token`, `password`), URL credential scrubbing, and pattern redaction before entering model context or `runs/<run_id>/`.
6. **Hardened Local Monitor UI:** No operator or master tokens are injected into browser JavaScript. Browser sessions use `HttpOnly; SameSite=Strict` cookies plus `X-Warden-CSRF` double-submit headers, `Origin` / `Sec-Fetch-Site` checks, restrictive CSP headers, `?token=` query-parameter rejection, 1 MiB body size caps, JSON depth checks, and `textContent`-only DOM rendering (`pkg/monitor/security_p0_test.go`).
7. **Verified Process Containment & Kill Reporting:** On Windows, agent subprocesses spawn with `CREATE_SUSPENDED`, are assigned to a Win32 Kernel Job Object before resume (`pkg/sandbox/jobobject_windows.go`), and fail closed if containment cannot be established (unless `--allow-degraded-containment` is explicitly passed). Kill endpoints verify process/handle exit before reporting `TERMINATION_CONFIRMED` vs `TERMINATION_UNCONFIRMED`.
8. **Hash-Chained Audit Trail (`fsync`):** Critical events sync to disk (`SyncOnWrite: true`) and chain via SHA-256 (`warden audit verify <RUN_ID>`). *Limitation:* hash chaining detects tampering/reordering within a file on disk, but a local administrator with write access to the host could recompute a full file unless checkpoints are exported externally.

---

## 2. Measured Test Coverage (Synthetic Verification)

All security claims in this repository correspond strictly to automated unit, integration, regression, and synthetic evaluation suites:
- Go suite: `go test -count=1 ./...` across `pkg/*` and `internal/*` (includes 25 synthetic scenarios in `internal/eval`, P0 dashboard/upstream/budget tests in `pkg/monitor/security_p0_test.go` and `pkg/gateway/security_p0_test.go`).
- TypeScript suite: `npm test` (61 tests across 13 suites including `tests/agent_loop.test.ts` and `tests/trap_pack.test.ts`).

*Note:* Passing synthetic trap cases (5/5 Trap Pack scenarios, 25/25 eval suite scenarios against `httptest` telemetry mocks) proves invariant enforcement in our test harness—it does **not** establish universal zero-attack guarantees in arbitrary live production environments.
