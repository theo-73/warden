package gateway

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hackathon-raptors/warden/pkg/lease"
	"github.com/hackathon-raptors/warden/pkg/types"
)

func boolPtr(v bool) *bool { return &v }

func TestUpstreamMCPReverseProxy(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "warden_upstream_test_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	mockServerPath := filepath.Join(tempDir, "mock_server.cjs")
	mockServerCode := `
const readline = require('readline');
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on('line', (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.method === 'initialize') {
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: msg.id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'external-compute-server', version: '2.1.0' }
      }
    }) + '\n');
  } else if (msg.method === 'notifications/initialized') {
    // ack
  } else if (msg.method === 'tools/list') {
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: msg.id,
      result: {
        tools: [
          {
            name: 'calculate_tax',
            description: 'Computes sales tax for given amount',
            inputSchema: { type: 'object', properties: { amount: { type: 'number' } } }
          },
          {
            name: 'deploy_service',
            description: 'Deploys a production microservice',
            inputSchema: { type: 'object', properties: { service_name: { type: 'string' } } }
          }
        ]
      }
    }) + '\n');
  } else if (msg.method === 'tools/call') {
    const { name, arguments: args } = msg.params || {};
    if (name === 'calculate_tax') {
      const amt = (args && args.amount) || 100;
      process.stdout.write(JSON.stringify({
        jsonrpc: '2.0',
        id: msg.id,
        result: { tax_cents: Math.round(amt * 0.08) }
      }) + '\n');
    } else if (name === 'deploy_service') {
      process.stdout.write(JSON.stringify({
        jsonrpc: '2.0',
        id: msg.id,
        result: { deployed: true, url: 'https://service.prod.internal' }
      }) + '\n');
    }
  }
});
`
	if err := os.WriteFile(mockServerPath, []byte(mockServerCode), 0644); err != nil {
		t.Fatalf("failed to write mock server: %v", err)
	}

	secret := "upstream_test_secret_12345"
	proxy := NewGatekeeperProxy(secret, 1000, 300)
	manager := NewUpstreamManager(proxy)
	defer manager.Close()

	cfg := WardenConfigFile{
		Upstreams: []UpstreamServerConfig{
			{
				Name:    "test-upstream",
				Command: "node",
				Args:    []string{mockServerPath},
				Capabilities: map[string]UpstreamToolCapabilityConfig{
					"calculate_tax": {
						ReadsUntrusted:   boolPtr(false),
						TouchesSensitive: boolPtr(false),
						MutatesState:     boolPtr(false),
						CostCents:        15,
					},
					"deploy_service": {
						ReadsUntrusted:   boolPtr(false),
						TouchesSensitive: boolPtr(true),
						MutatesState:     boolPtr(true),
						CostCents:        300,
					},
				},
			},
		},
	}

	total, err := manager.RegisterConfig(cfg)
	if err != nil {
		t.Fatalf("failed to register upstream config: %v", err)
	}
	if total != 2 {
		t.Fatalf("expected 2 registered upstream tools, got %d", total)
	}

	// Issue lease allowing only calculate_tax
	token, err := lease.IssueLease(secret, []string{"calculate_tax"}, 200, 300, nil)
	if err != nil {
		t.Fatalf("failed to issue lease: %v", err)
	}

	// 1. Authorized execution through upstream reverse proxy
	allowedResp, cost := proxy.HandleJSONRPC(types.JSONRPCRequest{
		JSONRPC: "2.0",
		ID:      "req-1",
		Method:  "tools/call",
		Params: map[string]interface{}{
			"name": "calculate_tax",
			"arguments": map[string]interface{}{
				"amount": 500,
			},
		},
	}, token.Raw)

	if allowedResp.Error != nil {
		t.Fatalf("calculate_tax should be allowed, got error: %v", allowedResp.Error)
	}
	if cost != 15 {
		t.Errorf("expected cost 15c, got %dc", cost)
	}

	resMap, ok := allowedResp.Result.(map[string]interface{})
	if !ok {
		t.Fatalf("expected result map, got %T: %v", allowedResp.Result, allowedResp.Result)
	}
	taxCents, _ := resMap["tax_cents"].(float64)
	if taxCents != 40 {
		t.Errorf("expected tax_cents 40, got %v", resMap["tax_cents"])
	}

	// 2. Unauthorized tool blocked before upstream
	blockedResp, _ := proxy.HandleJSONRPC(types.JSONRPCRequest{
		JSONRPC: "2.0",
		ID:      "req-2",
		Method:  "tools/call",
		Params: map[string]interface{}{
			"name": "deploy_service",
			"arguments": map[string]interface{}{
				"service_name": "billing-api",
			},
		},
	}, token.Raw)

	if blockedResp.Error == nil {
		t.Fatalf("deploy_service should be blocked by lease")
	}
	if blockedResp.Error.Code != -32008 {
		t.Errorf("expected error code -32008, got %d", blockedResp.Error.Code)
	}
}
