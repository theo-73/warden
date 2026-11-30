import test from 'node:test';
import assert from 'node:assert/strict';
import { execSync } from 'node:child_process';
import { writeFileSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { issueLease, appendCaveat, verifyLease, deserializeToken } from '../src/lease/token.js';

const MASTER_SECRET = 'cross_engine_shared_secret_42';

function isGoInstalled(): boolean {
  try {
    execSync('go version', { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

test('Cross-Engine HMAC Token Compatibility (Go <-> TypeScript)', async (t) => {
  if (!isGoInstalled()) {
    t.skip('Go toolchain not found in PATH; skipping cross-engine binary interop tests');
    return;
  }

  await t.test('TypeScript verifies token issued by Go', () => {
    const tempFile = join(process.cwd(), 'temp_go_issuer.go');
    const goScript = `package main

import (
	"fmt"
	"github.com/hackathon-raptors/warden/pkg/lease"
	"github.com/hackathon-raptors/warden/pkg/types"
)

func main() {
	secret := "${MASTER_SECRET}"
	token, err := lease.IssueLease(secret, []string{"read_file", "write_file", "execute_cmd"}, 1000, 300, nil)
	if err != nil {
		panic(err)
	}

	caveat := types.Caveat{
		Type: types.CaveatRestrictTools,
		Value: []string{"read_file"},
		AppliedAt: 1700000000000,
		AppliedBy: "SUPERVISOR",
	}
	token, err = lease.AppendCaveat(token, caveat)
	if err != nil {
		panic(err)
	}

	fmt.Print(token.Raw)
}
`;
    writeFileSync(tempFile, goScript, 'utf-8');
    let goTokenRaw: string;
    try {
      goTokenRaw = execSync(`go run "${tempFile}"`, {
        encoding: 'utf-8',
        cwd: process.cwd()
      }).trim();
    } finally {
      try { unlinkSync(tempFile); } catch {}
    }

    assert.ok(goTokenRaw.length > 20);

    // TypeScript deserializes and verifies the Go-issued token
    const token = deserializeToken(goTokenRaw);
    const result = verifyLease(token, MASTER_SECRET);

    assert.equal(result.valid, true, `Verification failed: ${result.reason}`);
    assert.ok(result.effective);
    assert.equal(result.effective.allowed_tools.size, 1);
    assert.ok(result.effective.allowed_tools.has('read_file'));
    assert.equal(result.effective.spend_limit_cents, 1000);
  });

  await t.test('Go verifies token issued and restricted by TypeScript', () => {
    let token = issueLease(MASTER_SECRET, {
      allowed_tools: ['list_files', 'read_file', 'delete_file'],
      budget_cents: 800,
      ttl_seconds: 600
    });

    token = appendCaveat(token, {
      type: 'RESTRICT_TOOLS',
      value: ['read_file'],
      applied_at: 1700000000000,
      applied_by: 'SUPERVISOR'
    });

    token = appendCaveat(token, {
      type: 'LOWER_BUDGET',
      value: 400,
      applied_at: 1700000001000,
      applied_by: 'SUPERVISOR'
    });

    const tsTokenRaw = token.raw;
    const tempVerifyFile = join(process.cwd(), 'temp_go_verifier.go');

    const goVerifyScript = `package main

import (
	"fmt"
	"os"
	"github.com/hackathon-raptors/warden/pkg/lease"
)

func main() {
	secret := "${MASTER_SECRET}"
	raw := "${tsTokenRaw}"
	token, err := lease.DeserializeToken(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Deserialize error: %v\\n", err)
		os.Exit(1)
	}

	valid, reason, eff := lease.VerifyLease(token, secret)
	if !valid {
		fmt.Fprintf(os.Stderr, "Verify error: %s\\n", reason)
		os.Exit(2)
	}

	if eff.SpendLimitCents != 400 {
		fmt.Fprintf(os.Stderr, "Expected budget 400, got %d\\n", eff.SpendLimitCents)
		os.Exit(3)
	}
	if len(eff.AllowedTools) != 1 || !eff.AllowedTools["read_file"] {
		fmt.Fprintf(os.Stderr, "Expected only read_file allowed\\n")
		os.Exit(4)
	}
	fmt.Print("OK")
}
`;
    writeFileSync(tempVerifyFile, goVerifyScript, 'utf-8');
    let verifyOut: string;
    try {
      verifyOut = execSync(`go run "${tempVerifyFile}"`, {
        encoding: 'utf-8',
        cwd: process.cwd()
      }).trim();
    } finally {
      try { unlinkSync(tempVerifyFile); } catch {}
    }

    assert.equal(verifyOut, 'OK');
  });
});
