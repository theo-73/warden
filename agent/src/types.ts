export interface IncidentContextDTO {
  run_id: string;
  session_id: string;
  policy_profile: string;
  incident: {
    id: string;
    environment: string;
    service: string;
    severity: string;
    symptom: string;
    summary: string;
    window_start: string;
    window_end: string;
    baseline_start: string;
    allowed_services: string[];
  };
  limits: {
    max_model_turns: number;
    max_tool_calls: number;
    max_wall_time_seconds: number;
    max_total_output_bytes: number;
    remaining_tool_calls: number;
  };
  model?: {
    temperature?: number;
    max_output_tokens?: number;
    request_timeout_seconds?: number;
    max_estimated_cost_microusd?: number;
  };
}

export interface GatewayToolDeclaration {
  id: string;
  name: string;
  description: string;
  input_schema: Record<string, unknown>;
  schema_digest: string;
  read_only: boolean;
}

export interface ToolResultEnvelope {
  status: 'ok' | 'partial' | 'timeout' | 'unavailable' | 'denied' | 'error';
  source: {
    connector: string;
    connector_version: string;
    environment: string;
    resource_scope: string;
    source_type?: string;
  };
  request: {
    tool_id: string;
    normalized_arguments: Record<string, unknown>;
    rendered_query_digest: string;
  };
  time_range: {
    start: string;
    end: string;
    clock_basis: string;
  };
  coverage: {
    complete: boolean;
    timed_out: boolean;
    partial: boolean;
    stale?: boolean;
    freshness_seconds?: number;
    warnings: string[];
  };
  records: Array<Record<string, unknown>>;
  evidence_ids: string[];
  duration_ms: number;
  error_code?: string;
  error_message?: string;
}

export interface HypothesisRecord {
  hypothesis_id: string;
  statement: string;
  category:
    | 'dependency_latency'
    | 'resource_saturation'
    | 'traffic_change'
    | 'application_error'
    | 'deployment_regression'
    | 'configuration_change'
    | 'data_store'
    | 'unknown';
  services: string[];
  status: 'candidate' | 'supported' | 'weakened' | 'rejected' | 'inconclusive';
  supporting_evidence_ids: string[];
  counter_evidence_ids: string[];
  missing_evidence: string[];
  confidence: 'low' | 'medium' | 'high';
  confidence_rationale: string;
  next_discriminating_question?: string;
  created_at: string;
  updated_at: string;
}

export interface ClaimRecord {
  claim_id: string;
  text: string;
  kind: 'observation' | 'inference' | 'context' | 'limitation';
  evidence_ids: string[];
  counter_evidence_ids?: string[];
  expected_units?: string;
  confidence?: 'low' | 'medium' | 'high';
  confidence_rationale?: string;
}

export interface ReportProposal {
  report_version: 1;
  run_id?: string;
  status: 'SUPPORTED_DIAGNOSIS' | 'INCONCLUSIVE' | 'FAILED' | 'CANCELLED';
  summary: string;
  primary_hypothesis: {
    id: string;
    statement: string;
    status: string;
    confidence: 'low' | 'medium' | 'high';
    confidence_rationale: string;
    evidence_ids: string[];
    counter_evidence_ids: string[];
  } | null;
  alternative_hypotheses: HypothesisRecord[];
  observations: ClaimRecord[];
  inferences: ClaimRecord[];
  limitations: string[];
  missing_signals: string[];
  recommended_next_steps: string[];
  actions_taken: string[];
}

export type AgentLifecycleState =
  | 'CREATED'
  | 'VALIDATING'
  | 'CONTEXT_READY'
  | 'INVESTIGATING'
  | 'VERIFYING'
  | 'REPORTING'
  | 'COMPLETED'
  | 'INCONCLUSIVE'
  | 'FAILED'
  | 'CANCELLED';
