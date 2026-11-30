import Ajv2020 from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';
import type { Content } from '@google/genai';
import { WardenGatewayClient } from '../client/warden.js';
import {
  buildIncidentPacket,
  getPromptDigest,
  PROMPT_TEMPLATE_VERSION,
  SYSTEM_INSTRUCTION,
  wrapUntrustedToolResult
} from './prompts.js';
import { InvestigationState } from './state.js';
import { normalizeReportProposal, type ModelAdapter } from '../model/provider.js';
import type { GatewayToolDeclaration, ReportProposal } from '../types.js';

export interface RunLoopResult {
  finalReport: ReportProposal & { verification: unknown };
  turnsUsed: number;
  callsUsed: number;
  evidenceIds: string[];
  toolCallSequence: string[];
}

export async function runInvestigationLoop(
  client: WardenGatewayClient,
  model: ModelAdapter
): Promise<RunLoopResult> {
  const state = new InvestigationState();
  state.setState('VALIDATING');

  const ctx = await client.getContext();
  const tools = await client.listTools();
  const toolMap = new Map<string, GatewayToolDeclaration>(tools.map((t) => [t.name, t]));

  // Compile local Ajv validators from Go's reviewed schemas before entering loop
  const AjvCtor = (Ajv2020 as any).default || Ajv2020;
  const addFormatsFn = (addFormats as any).default || addFormats;
  const ajv = new AjvCtor({ allErrors: true, strict: false });
  addFormatsFn(ajv);
  const validators = new Map<string, (args: unknown) => boolean>();
  for (const t of tools) {
    if (t.input_schema) {
      validators.set(t.name, ajv.compile(t.input_schema));
    }
  }

  state.setState('CONTEXT_READY');
  state.setState('INVESTIGATING');

  const promptDigest = getPromptDigest();
  const contents: Content[] = [
    {
      role: 'user',
      parts: [{ text: buildIncidentPacket(ctx, state.listHypotheses()) }]
    }
  ];

  const toolCallSequence: string[] = [];
  let submittedProposal: ReportProposal | null = null;
  const maxTurns = ctx.limits.max_model_turns || 12;
  const wallDeadlineMs = Date.now() + (ctx.limits.max_wall_time_seconds || 180) * 1000;
  const perReqTimeoutMs = (ctx.model?.request_timeout_seconds || 30) * 1000;
  let synthesisOnly = false;

  for (let turn = 1; turn <= maxTurns; turn++) {
    const remainingWallMs = wallDeadlineMs - Date.now();
    if (remainingWallMs <= 500) {
      break;
    }

    state.turnsUsed = turn;
    const turnTimeoutMs = Math.min(remainingWallMs, perReqTimeoutMs);
    const turnResp = await model.generateTurn({
      systemInstruction: SYSTEM_INSTRUCTION,
      contents,
      tools: synthesisOnly ? [] : tools,
      temperature: ctx.model?.temperature,
      maxOutputTokens: ctx.model?.max_output_tokens,
      signal: AbortSignal.timeout(turnTimeoutMs)
    });

    if (turnResp.modelContent) {
      contents.push(turnResp.modelContent);
    }

    try {
      await client.recordModelEvent({
        turn,
        model_id: model.modelId,
        provider: model.providerName,
        prompt_version: PROMPT_TEMPLATE_VERSION,
        prompt_digest: promptDigest,
        token_count: turnResp.tokenCount ?? null,
        proposed_calls: turnResp.functionCalls.map((fc) => fc.name),
        timestamp: new Date().toISOString()
      });
    } catch {
      // Stop if gateway rejected further model turns (e.g. MaxModelTurns / revoked)
      break;
    }

    // If model emitted no function calls, try parsing text JSON report proposal or prompt once
    if (turnResp.functionCalls.length === 0) {
      if (turnResp.textProposal) {
        try {
          const cleaned = turnResp.textProposal
            .trim()
            .replace(/^```(?:json)?\s*/i, '')
            .replace(/\s*```$/, '');
          const parsed = JSON.parse(cleaned);
          if (parsed && typeof parsed === 'object') {
            submittedProposal = normalizeReportProposal(parsed, ctx.run_id);
            break;
          }
        } catch {
          contents.push({
            role: 'user',
            parts: [{ text: 'Invalid response format: invoke a read-only tool or call submit_final_report with structured JSON.' }]
          });
          continue;
        }
      }
      break;
    }

    const functionResponseParts: Array<{ functionResponse: { id?: string; name: string; response: Record<string, unknown> } }> = [];

    for (const fc of turnResp.functionCalls) {
      if (fc.name === 'update_hypothesis') {
        const hyp = state.upsertHypothesis(fc.args as any);
        try {
          await client.recordHypothesis(hyp);
          functionResponseParts.push({
            functionResponse: { id: fc.id, name: fc.name, response: { recorded: true, hypothesis_id: hyp.hypothesis_id } }
          });
        } catch (err) {
          functionResponseParts.push({
            functionResponse: { id: fc.id, name: fc.name, response: { recorded: false, error: (err as Error).message } }
          });
        }
        continue;
      }

      if (fc.name === 'submit_final_report') {
        submittedProposal = normalizeReportProposal(fc.args, ctx.run_id);
        functionResponseParts.push({
          functionResponse: { id: fc.id, name: fc.name, response: { accepted_for_verification: true } }
        });
        continue;
      }

      if (synthesisOnly || state.callsUsed >= ctx.limits.max_tool_calls) {
        functionResponseParts.push({
          functionResponse: {
            id: fc.id,
            name: fc.name,
            response: { status: 'denied', error_code: 'BUDGET_EXCEEDED', error_message: 'Tool call budget exhausted; call submit_final_report now.' }
          }
        });
        continue;
      }

      // External telemetry tool proposal: validate locally, then dispatch to authoritative Go gateway
      toolCallSequence.push(fc.name);
      state.callsUsed++;

      if (!toolMap.has(fc.name)) {
        functionResponseParts.push({
          functionResponse: {
            id: fc.id,
            name: fc.name,
            response: { status: 'denied', error_code: 'TOOL_UNKNOWN', error_message: `Unknown tool ${fc.name}` }
          }
        });
        continue;
      }

      const validate = validators.get(fc.name);
      if (validate && !validate(fc.args)) {
        functionResponseParts.push({
          functionResponse: {
            id: fc.id,
            name: fc.name,
            response: { status: 'denied', error_code: 'ARGS_INVALID', error_message: `Local schema validation failed for ${fc.name}` }
          }
        });
        continue;
      }

      const rationale = `Turn ${turn}: model selected ${fc.name}`;
      const envelope = await client.callTool(fc.id, fc.name, fc.args, rationale);
      state.registerEvidence(envelope.evidence_ids || []);

      functionResponseParts.push({
        functionResponse: {
          id: fc.id,
          name: fc.name,
          response: {
            status: envelope.status,
            wrapped_untrusted_payload: wrapUntrustedToolResult(fc.name, envelope)
          }
        }
      });
    }

    if (submittedProposal) {
      break;
    }

    if (functionResponseParts.length > 0) {
      contents.push({
        role: 'user',
        parts: functionResponseParts as any
      });
    }

    if (state.callsUsed >= ctx.limits.max_tool_calls && !synthesisOnly) {
      synthesisOnly = true;
      contents.push({
        role: 'user',
        parts: [{ text: 'Tool call budget reached. Synthesize your collected evidence now by calling submit_final_report.' }]
      });
    }
  }

  state.setState('VERIFYING');
  if (!submittedProposal) {
    submittedProposal = {
      report_version: 1,
      run_id: ctx.run_id,
      status: 'INCONCLUSIVE',
      summary: 'Investigation stopped before producing a supported diagnosis (turn or tool call cap reached).',
      primary_hypothesis: null,
      alternative_hypotheses: state.listHypotheses(),
      observations: [],
      inferences: [],
      limitations: ['Investigation hit bounded turn or tool limit without final synthesis'],
      missing_signals: ['Complete synthesis'],
      recommended_next_steps: ['Inspect collected evidence records in runs/' + ctx.run_id],
      actions_taken: []
    };
  }

  state.setState('REPORTING');
  const verified = await client.submitReport(submittedProposal);
  state.setState(verified.status === 'SUPPORTED_DIAGNOSIS' ? 'COMPLETED' : 'INCONCLUSIVE');

  return {
    finalReport: verified,
    turnsUsed: state.turnsUsed,
    callsUsed: state.callsUsed,
    evidenceIds: Array.from(state.knownEvidenceIds),
    toolCallSequence
  };
}
