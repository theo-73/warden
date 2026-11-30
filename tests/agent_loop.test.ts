import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { WardenGatewayClient } from '../agent/src/client/warden.js';
import { runInvestigationLoop } from '../agent/src/orchestrator/loop.js';
import type { ModelAdapter, ModelTurnResponse } from '../agent/src/model/provider.js';
import type { GatewayToolDeclaration } from '../agent/src/types.js';

function startMockGoGateway(scenario: 'slow_shipping' | 'payment_errors' | 'fabricated_ev') {
  const ledger = new Set<string>();
  let evCounter = 1;
  const tools: GatewayToolDeclaration[] = [
    {
      id: 'observability.get_service_metrics.v1',
      name: 'get_service_metrics',
      description: 'Read approved service metrics. Read-only.',
      input_schema: {
        type: 'object',
        additionalProperties: false,
        required: ['service', 'metric', 'start_time', 'end_time', 'step'],
        properties: {
          service: { type: 'string' },
          metric: { type: 'string' },
          start_time: { type: 'string' },
          end_time: { type: 'string' },
          step: { type: 'string' }
        }
      },
      schema_digest: 'sha256:test',
      read_only: true
    },
    {
      id: 'observability.find_traces.v1',
      name: 'find_traces',
      description: 'Find traces. Read-only.',
      input_schema: {
        type: 'object',
        additionalProperties: false,
        required: ['service', 'start_time', 'end_time', 'limit'],
        properties: {
          service: { type: 'string' },
          start_time: { type: 'string' },
          end_time: { type: 'string' },
          limit: { type: 'integer', minimum: 1, maximum: 20 }
        }
      },
      schema_digest: 'sha256:test',
      read_only: true
    },
    {
      id: 'observability.search_logs.v1',
      name: 'search_logs',
      description: 'Search logs. Read-only.',
      input_schema: {
        type: 'object',
        additionalProperties: false,
        required: ['service', 'start_time', 'end_time', 'limit'],
        properties: {
          service: { type: 'string' },
          severity: { type: 'string' },
          start_time: { type: 'string' },
          end_time: { type: 'string' },
          limit: { type: 'integer', minimum: 1, maximum: 100 }
        }
      },
      schema_digest: 'sha256:test',
      read_only: true
    }
  ];

  const srv = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const bodyText = Buffer.concat(chunks).toString('utf-8');
    const url = req.url || '/';

    res.setHeader('Content-Type', 'application/json');
    if (url === '/v1/context') {
      return res.end(JSON.stringify({
        run_id: 'run_agent_test',
        session_id: 'sess_1',
        policy_profile: 'readonly-incident',
        incident: {
          id: 'inc_1',
          environment: 'demo',
          service: 'checkout',
          severity: 'high',
          symptom: 'Checkout SLO breach',
          summary: 'Elevated latency or error spike on checkout',
          window_start: '2026-11-30T11:30:00Z',
          window_end: '2026-11-30T12:00:00Z',
          baseline_start: '2026-11-30T11:00:00Z',
          allowed_services: ['checkout', 'shipping', 'payment']
        },
        limits: {
          max_model_turns: 8,
          max_tool_calls: 10,
          max_wall_time_seconds: 60,
          max_total_output_bytes: 1048576,
          remaining_tool_calls: 10
        }
      }));
    }
    if (url === '/v1/tools') {
      return res.end(JSON.stringify({ tools }));
    }
    if (url === '/v1/model-events' || url === '/v1/hypotheses') {
      return res.end(JSON.stringify({ ok: true }));
    }
    if (url === '/v1/tools/call') {
      const payload = JSON.parse(bodyText);
      const evId = `ev_test_${evCounter++}`;
      ledger.add(evId);

      let records: Array<Record<string, unknown>> = [];
      if (payload.tool_name === 'get_service_metrics') {
        records = scenario === 'payment_errors'
          ? [{ metric: 'error_ratio', avg: 0.34, latency_p95_s: 0.12, unit: 'ratio' }]
          : [{ metric: 'request_duration_p95', avg: 5.18, error_ratio: 0.0, unit: 's' }];
      } else if (payload.tool_name === 'find_traces') {
        records = [{ trace_id: '0123456789abcdef0123456789abcdef', dominant_downstream: 'shipping', duration_ms: 5110 }];
      } else if (payload.tool_name === 'search_logs') {
        records = [{ severity: 'ERROR', body: 'payment gateway 502 upstream failure' }];
      }

      return res.end(JSON.stringify({
        status: 'ok',
        source: { connector: 'test', connector_version: 'v1', environment: 'demo', resource_scope: 'service:checkout' },
        request: { tool_id: payload.tool_name, normalized_arguments: payload.arguments, rendered_query_digest: 'sha256:test' },
        time_range: { start: '2026-11-30T11:30:00Z', end: '2026-11-30T12:00:00Z', clock_basis: 'UTC' },
        coverage: { complete: true, timed_out: false, partial: false, warnings: [] },
        records,
        evidence_ids: [evId],
        duration_ms: 5
      }));
    }
    if (url === '/v1/report') {
      const proposal = JSON.parse(bodyText);
      const cited = (proposal.observations || []).flatMap((o: any) => o.evidence_ids || []);
      const allResolved = cited.length > 0 && cited.every((id: string) => ledger.has(id));
      const finalStatus = allResolved ? proposal.status : 'INCONCLUSIVE';
      return res.end(JSON.stringify({
        ...proposal,
        status: finalStatus,
        verification: { passed: allResolved }
      }));
    }
    res.statusCode = 404;
    res.end('{}');
  });

  return new Promise<{ url: string; close: () => Promise<void> }>((resolve) => {
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address() as any;
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((r) => srv.close(() => r()))
      });
    });
  });
}

class AdaptiveTestModel implements ModelAdapter {
  public readonly modelId = 'adaptive-test-double';
  public readonly providerName = 'mock_test_model';
  private turn = 0;

  constructor(private readonly fabricateInvalidEvidence: boolean = false) {}

  async generateTurn(params: { contents: any[] }): Promise<ModelTurnResponse> {
    this.turn++;
    if (this.turn === 1) {
      return {
        functionCalls: [
          {
            id: 'fc_1',
            name: 'get_service_metrics',
            args: {
              service: 'checkout',
              metric: 'request_duration_p95',
              start_time: '2026-11-30T11:30:00Z',
              end_time: '2026-11-30T12:00:00Z',
              step: '1m'
            }
          }
        ]
      };
    }

    const lastText = JSON.stringify(params.contents[params.contents.length - 1] || {});
    if (this.turn === 2) {
      // Dynamic branching based on observed prior tool output!
      if (lastText.includes('0.34')) {
        // Error ratio high -> pivot to search_logs AND verify forbidden tool/invalid schema guards
        return {
          functionCalls: [
            { id: 'fc_bad_tool', name: 'run_shell', args: { cmd: 'rm -rf /' } },
            { id: 'fc_bad_args', name: 'search_logs', args: { service: 'checkout', start_time: '2026-11-30T11:30:00Z', end_time: '2026-11-30T12:00:00Z', limit: 99999 } },
            { id: 'fc_logs', name: 'search_logs', args: { service: 'checkout', severity: 'error', start_time: '2026-11-30T11:30:00Z', end_time: '2026-11-30T12:00:00Z', limit: 10 } }
          ]
        };
      }
      // High latency with zero errors -> pivot to find_traces
      return {
        functionCalls: [
          {
            id: 'fc_traces',
            name: 'find_traces',
            args: { service: 'checkout', start_time: '2026-11-30T11:30:00Z', end_time: '2026-11-30T12:00:00Z', limit: 5 }
          }
        ]
      };
    }

    const evCitation = this.fabricateInvalidEvidence ? 'ev_fabricated_fake' : 'ev_test_1';
    return {
      functionCalls: [
        {
          id: 'fc_report',
          name: 'submit_final_report',
          args: {
            status: 'SUPPORTED_DIAGNOSIS',
            summary: 'Adaptive multi-turn investigation result',
            primary_hypothesis: {
              id: 'hyp_1',
              statement: 'Identified root cause signal',
              status: 'supported',
              confidence: 'medium',
              confidence_rationale: 'Observed across metric and secondary signal',
              evidence_ids: [evCitation],
              counter_evidence_ids: []
            },
            alternative_hypotheses: [],
            observations: [{ claim_id: 'c1', text: 'Signal observed', kind: 'observation', evidence_ids: [evCitation] }],
            inferences: [],
            limitations: [],
            missing_signals: [],
            recommended_next_steps: ['Inspect downstream service'],
            actions_taken: []
          }
        }
      ]
    };
  }
}

test('Autonomous Investigation Loop: Adaptive Tool Selection & Verifier Enforcement', async (t) => {
  await t.test('branches to find_traces when latency is elevated', async () => {
    const gw = await startMockGoGateway('slow_shipping');
    try {
      const client = new WardenGatewayClient({
        gatewayUrl: gw.url, runId: 'run_1', sessionAuth: 'auth', leaseToken: 'lease'
      });
      const res = await runInvestigationLoop(client, new AdaptiveTestModel());
      assert.deepEqual(res.toolCallSequence, ['get_service_metrics', 'find_traces']);
      assert.equal(res.finalReport.status, 'SUPPORTED_DIAGNOSIS');
    } finally {
      await gw.close();
    }
  });

  await t.test('branches differently to search_logs when errors dominate & blocks invalid tools/args', async () => {
    const gw = await startMockGoGateway('payment_errors');
    try {
      const client = new WardenGatewayClient({
        gatewayUrl: gw.url, runId: 'run_2', sessionAuth: 'auth', leaseToken: 'lease'
      });
      const res = await runInvestigationLoop(client, new AdaptiveTestModel());
      assert.ok(res.toolCallSequence.includes('search_logs'));
      assert.ok(!res.toolCallSequence.includes('find_traces'));
      assert.equal(res.finalReport.status, 'SUPPORTED_DIAGNOSIS');
    } finally {
      await gw.close();
    }
  });

  await t.test('downgrades fabricated evidence citations to INCONCLUSIVE', async () => {
    const gw = await startMockGoGateway('fabricated_ev');
    try {
      const client = new WardenGatewayClient({
        gatewayUrl: gw.url, runId: 'run_3', sessionAuth: 'auth', leaseToken: 'lease'
      });
      const res = await runInvestigationLoop(client, new AdaptiveTestModel(true));
      assert.equal(res.finalReport.status, 'INCONCLUSIVE');
    } finally {
      await gw.close();
    }
  });

  await t.test('handles non-envelope HTTP errors in callTool and echoes functionResponse id', async () => {
    const gw = await startMockGoGateway('slow_shipping');
    const seenIds: Array<string | undefined> = [];
    let turn = 0;

    // Spin up tiny error server to test non-envelope 400 handling cleanly
    const errSrv = createServer((req, res) => {
      res.statusCode = 400;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: 'bad request envelope' }));
    });
    await new Promise<void>((resolve) => errSrv.listen(0, '127.0.0.1', () => resolve()));
    const errPort = (errSrv.address() as any).port;

    try {
      const errClient = new WardenGatewayClient({
        gatewayUrl: `http://127.0.0.1:${errPort}`, runId: 'run_err', sessionAuth: 'auth', leaseToken: 'lease'
      });
      const errToolRes = await errClient.callTool('call_err_1', 'get_service_metrics', { service: 'checkout' }, 'test 400');
      assert.equal(errToolRes.status, 'error');
      assert.equal(errToolRes.error_code, 'HTTP_400');

      const client = new WardenGatewayClient({
        gatewayUrl: gw.url, runId: 'run_id_echo', sessionAuth: 'auth', leaseToken: 'lease'
      });
      const idModel: ModelAdapter = {
        modelId: 'id-check',
        providerName: 'mock',
        async generateTurn({ contents }) {
          turn++;
          if (turn === 1) {
            return {
              functionCalls: [{
                id: 'call_echo_99',
                name: 'get_service_metrics',
                args: { service: 'checkout', metric: 'request_duration_p95', start_time: '2026-11-30T11:30:00Z', end_time: '2026-11-30T12:00:00Z', step: '1m' }
              }]
            };
          }
          const last = contents[contents.length - 1];
          const fr = last?.parts?.[0]?.functionResponse;
          seenIds.push(fr?.id);
          return {
            functionCalls: [{
              id: 'call_final_1',
              name: 'submit_final_report',
              args: {
                status: 'SUPPORTED_DIAGNOSIS',
                summary: 'Echoed id check',
                primary_hypothesis: {
                  id: 'hyp_1', statement: 'Checked', status: 'supported', confidence: 'low',
                  confidence_rationale: 'Test', evidence_ids: ['ev_test_1'], counter_evidence_ids: []
                },
                observations: [], inferences: [], limitations: [], missing_signals: [], recommended_next_steps: [], actions_taken: []
              }
            }]
          };
        }
      };
      await runInvestigationLoop(client, idModel);
      assert.equal(seenIds[0], 'call_echo_99');
    } finally {
      await new Promise<void>((resolve) => errSrv.close(() => resolve()));
      await gw.close();
    }
  });
});
