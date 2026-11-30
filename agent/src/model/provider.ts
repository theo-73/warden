import { GoogleGenAI, type Content, type FunctionDeclaration } from '@google/genai';
import type { GatewayToolDeclaration, ReportProposal } from '../types.js';

export interface ProposedFunctionCall {
  id: string;
  name: string;
  args: Record<string, unknown>;
}

export interface ModelTurnResponse {
  functionCalls: ProposedFunctionCall[];
  textProposal?: string;
  tokenCount?: number;
  modelContent?: Content;
}

export interface ModelAdapter {
  readonly modelId: string;
  readonly providerName: string;
  generateTurn(params: {
    systemInstruction: string;
    contents: Content[];
    tools: GatewayToolDeclaration[];
    temperature?: number;
    maxOutputTokens?: number;
    signal?: AbortSignal;
  }): Promise<ModelTurnResponse>;
}

function sanitizeJsonSchemaForGemini(raw: Record<string, unknown>): Record<string, unknown> {
  const copy: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (k === '$schema' || k === '$id' || k === 'title') continue;
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      copy[k] = sanitizeJsonSchemaForGemini(v as Record<string, unknown>);
    } else {
      copy[k] = v;
    }
  }
  return copy;
}

export const INTERNAL_PLANNING_FUNCTIONS: FunctionDeclaration[] = [
  {
    name: 'update_hypothesis',
    description: 'Record or update an investigation hypothesis in the structured hypothesis ledger based on observed evidence IDs.',
    parametersJsonSchema: {
      type: 'object',
      required: ['statement', 'category', 'services', 'status', 'supporting_evidence_ids', 'counter_evidence_ids', 'missing_evidence', 'confidence', 'confidence_rationale'],
      properties: {
        hypothesis_id: { type: 'string' },
        statement: { type: 'string' },
        category: {
          type: 'string',
          enum: ['dependency_latency', 'resource_saturation', 'traffic_change', 'application_error', 'deployment_regression', 'configuration_change', 'data_store', 'unknown']
        },
        services: { type: 'array', items: { type: 'string' } },
        status: { type: 'string', enum: ['candidate', 'supported', 'weakened', 'rejected', 'inconclusive'] },
        supporting_evidence_ids: { type: 'array', items: { type: 'string' } },
        counter_evidence_ids: { type: 'array', items: { type: 'string' } },
        missing_evidence: { type: 'array', items: { type: 'string' } },
        confidence: { type: 'string', enum: ['low', 'medium', 'high'] },
        confidence_rationale: { type: 'string' },
        next_discriminating_question: { type: 'string' }
      }
    }
  },
  {
    name: 'submit_final_report',
    description: 'Submit the final structured investigation report once sufficient evidence has been gathered OR when concluding INCONCLUSIVE due to missing/stale/contradictory evidence.',
    parametersJsonSchema: {
      type: 'object',
      required: ['status', 'summary', 'primary_hypothesis', 'alternative_hypotheses', 'observations', 'inferences', 'limitations', 'missing_signals', 'recommended_next_steps', 'actions_taken'],
      properties: {
        status: { type: 'string', enum: ['SUPPORTED_DIAGNOSIS', 'INCONCLUSIVE'] },
        summary: { type: 'string' },
        primary_hypothesis: {
          type: 'object',
          nullable: true,
          properties: {
            id: { type: 'string' },
            statement: { type: 'string' },
            status: { type: 'string' },
            confidence: { type: 'string', enum: ['low', 'medium', 'high'] },
            confidence_rationale: { type: 'string' },
            evidence_ids: { type: 'array', items: { type: 'string' } },
            counter_evidence_ids: { type: 'array', items: { type: 'string' } }
          }
        },
        alternative_hypotheses: { type: 'array', items: { type: 'object' } },
        observations: {
          type: 'array',
          items: {
            type: 'object',
            required: ['claim_id', 'text', 'kind', 'evidence_ids'],
            properties: {
              claim_id: { type: 'string' },
              text: { type: 'string' },
              kind: { type: 'string', enum: ['observation', 'inference', 'context', 'limitation'] },
              evidence_ids: { type: 'array', items: { type: 'string' } },
              counter_evidence_ids: { type: 'array', items: { type: 'string' } },
              expected_units: { type: 'string' },
              scope: { type: 'object' },
              confidence: { type: 'string', enum: ['low', 'medium', 'high'] },
              confidence_rationale: { type: 'string' }
            }
          }
        },
        inferences: {
          type: 'array',
          items: {
            type: 'object',
            required: ['claim_id', 'text', 'kind', 'evidence_ids'],
            properties: {
              claim_id: { type: 'string' },
              text: { type: 'string' },
              kind: { type: 'string', enum: ['observation', 'inference', 'context', 'limitation'] },
              evidence_ids: { type: 'array', items: { type: 'string' } },
              counter_evidence_ids: { type: 'array', items: { type: 'string' } },
              expected_units: { type: 'string' },
              scope: { type: 'object' },
              confidence: { type: 'string', enum: ['low', 'medium', 'high'] },
              confidence_rationale: { type: 'string' }
            }
          }
        },
        limitations: { type: 'array', items: { type: 'string' } },
        missing_signals: { type: 'array', items: { type: 'string' } },
        recommended_next_steps: { type: 'array', items: { type: 'string' } },
        actions_taken: { type: 'array', items: { type: 'string' } }
      }
    }
  }
];

export class GeminiModelAdapter implements ModelAdapter {
  public readonly providerName = 'google';
  private readonly ai: GoogleGenAI;

  constructor(
    public readonly modelId: string = process.env.WARDEN_MODEL_ID || 'gemini-2.5-flash',
    apiKey: string | undefined = process.env.GEMINI_API_KEY
  ) {
    if (!apiKey) {
      throw new Error('GEMINI_API_KEY is required to run GeminiModelAdapter');
    }
    this.ai = new GoogleGenAI({ apiKey });
  }

  public async generateTurn(params: {
    systemInstruction: string;
    contents: Content[];
    tools: GatewayToolDeclaration[];
    temperature?: number;
    maxOutputTokens?: number;
    signal?: AbortSignal;
  }): Promise<ModelTurnResponse> {
    const declarations: FunctionDeclaration[] = [
      ...params.tools.map((t) => ({
        name: t.name,
        description: t.description,
        parametersJsonSchema: sanitizeJsonSchemaForGemini(t.input_schema || { type: 'object' })
      })),
      ...INTERNAL_PLANNING_FUNCTIONS
    ];

    const maxRetries = 2;
    let lastErr: unknown;

    for (let attempt = 0; attempt <= maxRetries; attempt++) {
      try {
        const res = await this.ai.models.generateContent({
          model: this.modelId,
          contents: params.contents,
          config: {
            systemInstruction: params.systemInstruction,
            temperature: params.temperature ?? 0.1,
            maxOutputTokens: params.maxOutputTokens ?? 2048,
            tools: [{ functionDeclarations: declarations }],
            abortSignal: params.signal
          }
        });

        const calls: ProposedFunctionCall[] = (res.functionCalls || []).map((fc, idx) => ({
          id: fc.id || `fc_${Date.now()}_${idx}`,
          name: fc.name || '',
          args: (fc.args as Record<string, unknown>) || {}
        }));

        const modelContent = res.candidates?.[0]?.content;
        const tokenCount = res.usageMetadata?.totalTokenCount;

        return {
          functionCalls: calls,
          textProposal: res.text,
          tokenCount,
          modelContent
        };
      } catch (err) {
        lastErr = err;
        if (attempt < maxRetries && !params.signal?.aborted) {
          const jitter = 200 + Math.floor(Math.random() * 300);
          await new Promise((r) => setTimeout(r, (attempt + 1) * 500 + jitter));
          continue;
        }
        throw lastErr;
      }
    }
    throw lastErr;
  }
}

export function normalizeReportProposal(raw: Record<string, unknown>, runId: string): ReportProposal {
  return {
    report_version: 1,
    run_id: runId,
    status: (raw.status as ReportProposal['status']) || 'INCONCLUSIVE',
    summary: String(raw.summary || 'No summary provided'),
    primary_hypothesis: (raw.primary_hypothesis as ReportProposal['primary_hypothesis']) ?? null,
    alternative_hypotheses: Array.isArray(raw.alternative_hypotheses) ? raw.alternative_hypotheses : [],
    observations: Array.isArray(raw.observations) ? raw.observations : [],
    inferences: Array.isArray(raw.inferences) ? raw.inferences : [],
    limitations: Array.isArray(raw.limitations) ? raw.limitations.map(String) : [],
    missing_signals: Array.isArray(raw.missing_signals) ? raw.missing_signals.map(String) : [],
    recommended_next_steps: Array.isArray(raw.recommended_next_steps) ? raw.recommended_next_steps.map(String) : [],
    actions_taken: Array.isArray(raw.actions_taken) ? raw.actions_taken.map(String) : []
  };
}
