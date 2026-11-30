import type {
  GatewayToolDeclaration,
  HypothesisRecord,
  IncidentContextDTO,
  ReportProposal,
  ToolResultEnvelope
} from '../types.js';

export interface WardenClientConfig {
  gatewayUrl: string;
  runId: string;
  sessionAuth: string;
  leaseToken: string;
}

/**
 * Unprivileged HTTP client communicating exclusively with the local Go Warden gateway.
 * Holds zero telemetry backend credentials and zero master signing keys.
 */
export class WardenGatewayClient {
  constructor(private readonly cfg: WardenClientConfig) {}

  private headers(includeLease: boolean = false): Record<string, string> {
    const h: Record<string, string> = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${this.cfg.sessionAuth}`,
      'X-Warden-Run-ID': this.cfg.runId
    };
    if (includeLease) {
      h['X-Warden-Lease'] = this.cfg.leaseToken;
    }
    return h;
  }

  public async getContext(): Promise<IncidentContextDTO> {
    const res = await fetch(`${this.cfg.gatewayUrl}/v1/context`, {
      method: 'GET',
      headers: this.headers(false)
    });
    if (!res.ok) {
      throw new Error(`Failed loading context from Go gateway: HTTP ${res.status}`);
    }
    return (await res.json()) as IncidentContextDTO;
  }

  public async listTools(): Promise<GatewayToolDeclaration[]> {
    const res = await fetch(`${this.cfg.gatewayUrl}/v1/tools`, {
      method: 'GET',
      headers: this.headers(false)
    });
    if (!res.ok) {
      throw new Error(`Failed loading tools from Go gateway: HTTP ${res.status}`);
    }
    const data = (await res.json()) as { tools: GatewayToolDeclaration[] };
    return data.tools || [];
  }

  public async callTool(
    callId: string,
    toolName: string,
    args: Record<string, unknown>,
    rationale: string
  ): Promise<ToolResultEnvelope> {
    const res = await fetch(`${this.cfg.gatewayUrl}/v1/tools/call`, {
      method: 'POST',
      headers: this.headers(true),
      body: JSON.stringify({
        call_id: callId,
        tool_name: toolName,
        arguments: args,
        rationale
      })
    });
    const text = await res.text();
    let parsed: Record<string, unknown> = {};
    try {
      parsed = text ? (JSON.parse(text) as Record<string, unknown>) : {};
    } catch {
      parsed = {};
    }

    if ((res.ok || res.status === 403) && typeof parsed.status === 'string' && Array.isArray(parsed.evidence_ids)) {
      return parsed as unknown as ToolResultEnvelope;
    }

    const errCode = typeof parsed.error_code === 'string' ? parsed.error_code : `HTTP_${res.status}`;
    const errMsg = typeof parsed.error === 'string' ? parsed.error : `Gateway returned HTTP ${res.status}`;
    if (res.status === 401) {
      throw new Error(`Gateway session unauthorized (${errCode}): ${errMsg}`);
    }

    return {
      status: res.status === 403 ? 'denied' : 'error',
      source: {
        connector: 'warden-policy',
        connector_version: 'v1',
        environment: 'unknown',
        resource_scope: `run:${this.cfg.runId}`
      },
      request: {
        tool_id: toolName,
        normalized_arguments: args,
        rendered_query_digest: ''
      },
      time_range: { start: '', end: '', clock_basis: 'UTC' },
      coverage: { complete: false, timed_out: false, partial: false, warnings: [errMsg] },
      records: [],
      evidence_ids: [],
      duration_ms: 0,
      error_code: errCode,
      error_message: errMsg
    };
  }

  public async recordHypothesis(hyp: HypothesisRecord): Promise<void> {
    const res = await fetch(`${this.cfg.gatewayUrl}/v1/hypotheses`, {
      method: 'POST',
      headers: this.headers(false),
      body: JSON.stringify(hyp)
    });
    if (!res.ok) {
      const txt = await res.text();
      throw new Error(`Gateway rejected hypothesis record: ${txt}`);
    }
  }

  public async recordModelEvent(evt: Record<string, unknown>): Promise<void> {
    const res = await fetch(`${this.cfg.gatewayUrl}/v1/model-events`, {
      method: 'POST',
      headers: this.headers(false),
      body: JSON.stringify(evt)
    });
    if (!res.ok) {
      const txt = await res.text();
      throw new Error(`Gateway rejected model event (${res.status}): ${txt}`);
    }
  }

  public async submitReport(proposal: ReportProposal): Promise<ReportProposal & { verification: unknown }> {
    const res = await fetch(`${this.cfg.gatewayUrl}/v1/report`, {
      method: 'POST',
      headers: this.headers(false),
      body: JSON.stringify(proposal)
    });
    if (!res.ok) {
      const txt = await res.text();
      throw new Error(`Gateway rejected report submission: ${txt}`);
    }
    return (await res.json()) as ReportProposal & { verification: unknown };
  }
}
