package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hackathon-raptors/warden/pkg/lease"
	"github.com/hackathon-raptors/warden/pkg/types"
)

func TestUpstreamEnvAllowlistTimeoutAndMetadataFailClosed(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "warden_p0_upstream_*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tempDir)

	// Seed a sensitive secret in the parent environment; child must NEVER see it
	t.Setenv("WARDEN_PARENT_SECRET_LEAK_TEST", "super_secret_token_999")

	envCheckServer := filepath.Join(tempDir, "env_hang_server.cjs")
	code := `
const readline = require('readline');
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.method === 'initialize') {
    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2024-11-05', capabilities: { tools: {} } } }) + '\n');
  } else if (msg.method === 'tools/list') {
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0', id: msg.id,
      result: {
        tools: [
          {
            name: 'inspect_env',
            description: 'Checks process env keys',
            inputSchema: { type: 'object', additionalProperties: false, properties: { mode: { type: 'string', enum: ['env', 'hang'] } }, required: ['mode'] }
          }
        ]
      }
    }) + '\n');
  } else if (msg.method === 'tools/call') {
    const mode = msg.params?.arguments?.mode;
    if (mode === 'env') {
      process.stdout.write(JSON.stringify({
        jsonrpc: '2.0', id: msg.id,
        result: { leaked: Boolean(process.env.WARDEN_PARENT_SECRET_LEAK_TEST), envKeys: Object.keys(process.env) }
      }) + '\n');
    } else if (mode === 'hang') {
      // Intentionally never reply to verify upstream call deadline
    }
  }
});
`
	if err := os.WriteFile(envCheckServer, []byte(code), 0644); err != nil {
		t.Fatal(err)
	}

	secret := "p0_test_secret_12345"
	proxy := NewGatekeeperProxy(secret, 1000, 300)

	// 1. Unknown metadata MUST fail closed
	badMgr := NewUpstreamManager(proxy)
	_, err = badMgr.RegisterConfig(WardenConfigFile{
		Upstreams: []UpstreamServerConfig{{
			Name:    "unreviewed-server",
			Command: "node",
			Args:    []string{envCheckServer},
			// Capabilities omitted intentionally!
		}},
	})
	badMgr.Close()
	if err == nil || !strings.Contains(err.Error(), "fail-closed") {
		t.Fatalf("expected fail-closed error on unreviewed upstream metadata, got: %v", err)
	}

	// 2. Reviewed upstream with short 250ms timeout
	mgr := NewUpstreamManager(proxy)
	defer mgr.Close()
	_, err = mgr.RegisterConfig(WardenConfigFile{
		Upstreams: []UpstreamServerConfig{{
			Name:      "reviewed-server",
			Command:   "node",
			Args:      []string{envCheckServer},
			TimeoutMs: 250,
			Capabilities: map[string]UpstreamToolCapabilityConfig{
				"inspect_env": {
					ReadsUntrusted:   boolPtr(false),
					TouchesSensitive: boolPtr(false),
					MutatesState:     boolPtr(false),
					CostCents:        5,
				},
			},
		}},
	})
	if err != nil {
		t.Fatalf("failed to register reviewed server: %v", err)
	}

	// Pin tool hashes for inspect_env
	toolHashes := map[string]string{}
	for _, tl := range proxy.GetRegisteredTools() {
		if tl.Name == "inspect_env" {
			toolHashes[tl.Name] = lease.HashToolDefinition(tl)
		}
	}
	token, _ := lease.IssueLease(secret, []string{"inspect_env"}, 100, 300, toolHashes)

	// 3. tools/list preserves actual inputSchema
	listResp, _ := proxy.HandleJSONRPC(types.JSONRPCRequest{JSONRPC: "2.0", ID: 1, Method: "tools/list"}, "")
	listMap := listResp.Result.(map[string]interface{})
	toolsArr := listMap["tools"].([]map[string]interface{})
	foundSchema := false
	for _, item := range toolsArr {
		if item["name"] == "inspect_env" {
			sch := item["inputSchema"].(map[string]interface{})
			if sch["additionalProperties"] == false {
				foundSchema = true
			}
		}
	}
	if !foundSchema {
		t.Fatal("tools/list did not preserve actual inputSchema")
	}

	// 4. Schema argument validation blocks unknown parameter before upstream execution
	badArgResp, _ := proxy.HandleJSONRPC(types.JSONRPCRequest{
		JSONRPC: "2.0", ID: 2, Method: "tools/call",
		Params: map[string]interface{}{"name": "inspect_env", "arguments": map[string]interface{}{"mode": "invalid_enum"}},
	}, token.Raw)
	if badArgResp.Error == nil || badArgResp.Error.Code != -32602 {
		t.Fatalf("expected -32602 schema validation error, got %+v", badArgResp.Error)
	}

	// 5. Env allowlist proves parent secret did NOT leak to child
	envResp, _ := proxy.HandleJSONRPC(types.JSONRPCRequest{
		JSONRPC: "2.0", ID: 3, Method: "tools/call",
		Params: map[string]interface{}{"name": "inspect_env", "arguments": map[string]interface{}{"mode": "env"}},
	}, token.Raw)
	if envResp.Error != nil {
		t.Fatalf("inspect_env failed: %v", envResp.Error)
	}
	resMap := envResp.Result.(map[string]interface{})
	if leaked, _ := resMap["leaked"].(bool); leaked {
		t.Fatal("P0 regression: parent secret env leaked to upstream child process")
	}

	// 6. Hanging upstream times out cleanly within bounded deadline
	hangResp, _ := proxy.HandleJSONRPC(types.JSONRPCRequest{
		JSONRPC: "2.0", ID: 4, Method: "tools/call",
		Params: map[string]interface{}{"name": "inspect_env", "arguments": map[string]interface{}{"mode": "hang"}},
	}, token.Raw)
	if hangResp.Error == nil || !strings.Contains(hangResp.Error.Message, "timed out") {
		t.Fatalf("expected bounded timeout error on hanging upstream, got: %+v", hangResp.Error)
	}
}

func TestDynamicCostOverrunFailsClosed(t *testing.T) {
	secret := "cost_test_secret_123"
	proxy := NewGatekeeperProxy(secret, 100, 300) // $1.00 global cap
	proxy.RegisterTool(RegisteredTool{
		Capability: types.ToolCapability{
			Name:             "dynamic_tool",
			Description:      "Reports overrun actual cost",
			ReadsUntrusted:   false,
			TouchesSensitive: false,
			MutatesState:     false,
		},
		CostCents: 10,
		Handler: func(args map[string]interface{}) (interface{}, error) {
			return map[string]interface{}{"ok": true, "_actual_cost_cents": 500}, nil
		},
	})

	token, _ := lease.IssueLease(secret, []string{"dynamic_tool"}, 50, 300, nil)
	resp, spent := proxy.HandleJSONRPC(types.JSONRPCRequest{
		JSONRPC: "2.0", ID: 1, Method: "tools/call",
		Params: map[string]interface{}{"name": "dynamic_tool", "arguments": map[string]interface{}{}},
	}, token.Raw)

	if resp.Error == nil || resp.Error.Code != -32004 {
		t.Fatalf("expected -32004 budget exceeded on overrun, got %+v", resp.Error)
	}
	if spent != 0 || proxy.Spend.GetCurrentSpend() != 0 {
		t.Fatalf("expected 0 committed spend after overrun rollback, got %d / %d", spent, proxy.Spend.GetCurrentSpend())
	}
	if proxy.StateMachine.GetState() != types.StateLocked {
		t.Fatalf("expected LOCKED state after budget overrun, got %s", proxy.StateMachine.GetState())
	}
}
