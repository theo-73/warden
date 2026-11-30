import { WardenGatewayClient } from './client/warden.js';
import { GeminiModelAdapter } from './model/provider.js';
import { runInvestigationLoop } from './orchestrator/loop.js';

async function main() {
  const gatewayUrl = process.env.WARDEN_GATEWAY_URL;
  const runId = process.env.WARDEN_RUN_ID;
  const sessionAuth = process.env.WARDEN_SESSION_AUTH;
  const leaseToken = process.env.WARDEN_LEASE_TOKEN;
  const modelId = process.env.WARDEN_MODEL_ID || 'gemini-2.5-flash';

  if (!gatewayUrl || !runId || !sessionAuth || !leaseToken) {
    console.error('FATAL: Missing required Warden run environment variables (WARDEN_GATEWAY_URL, WARDEN_RUN_ID, WARDEN_SESSION_AUTH, WARDEN_LEASE_TOKEN)');
    process.exit(1);
  }

  const client = new WardenGatewayClient({
    gatewayUrl,
    runId,
    sessionAuth,
    leaseToken
  });

  const model = new GeminiModelAdapter(modelId, process.env.GEMINI_API_KEY);
  const result = await runInvestigationLoop(client, model);
  console.log(JSON.stringify({
    run_id: runId,
    status: result.finalReport.status,
    turns_used: result.turnsUsed,
    calls_used: result.callsUsed,
    evidence_count: result.evidenceIds.length
  }));
}

if (process.argv[1]?.endsWith('main.ts') || process.argv[1]?.endsWith('main.js')) {
  main().catch((err) => {
    console.error('Agent investigation error:', err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
