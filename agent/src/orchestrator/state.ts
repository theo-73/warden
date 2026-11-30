import { randomUUID } from 'node:crypto';
import type { AgentLifecycleState, HypothesisRecord } from '../types.js';

export class InvestigationState {
  public lifecycle: AgentLifecycleState = 'CREATED';
  public readonly hypotheses: Map<string, HypothesisRecord> = new Map();
  public readonly knownEvidenceIds: Set<string> = new Set();
  public turnsUsed = 0;
  public callsUsed = 0;

  public setState(next: AgentLifecycleState): void {
    this.lifecycle = next;
  }

  public registerEvidence(ids: string[]): void {
    for (const id of ids) {
      if (id && id.startsWith('ev_')) {
        this.knownEvidenceIds.add(id);
      }
    }
  }

  public upsertHypothesis(
    input: Omit<HypothesisRecord, 'hypothesis_id' | 'created_at' | 'updated_at'> & { hypothesis_id?: string }
  ): HypothesisRecord {
    const now = new Date().toISOString();
    const id = input.hypothesis_id || `hyp_${randomUUID().slice(0, 8)}`;
    const existing = this.hypotheses.get(id);

    // Filter to strictly known Warden-minted evidence IDs
    const validSupport = (input.supporting_evidence_ids || []).filter((e) => this.knownEvidenceIds.has(e));
    const validCounter = (input.counter_evidence_ids || []).filter((e) => this.knownEvidenceIds.has(e));

    const record: HypothesisRecord = {
      hypothesis_id: id,
      statement: input.statement,
      category: input.category,
      services: input.services || [],
      status: input.status,
      supporting_evidence_ids: validSupport,
      counter_evidence_ids: validCounter,
      missing_evidence: input.missing_evidence || [],
      confidence: input.confidence,
      confidence_rationale: input.confidence_rationale,
      next_discriminating_question: input.next_discriminating_question,
      created_at: existing?.created_at || now,
      updated_at: now
    };
    this.hypotheses.set(id, record);
    return record;
  }

  public listHypotheses(): HypothesisRecord[] {
    return Array.from(this.hypotheses.values());
  }
}
