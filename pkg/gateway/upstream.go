package gateway

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"

	"github.com/hackathon-raptors/warden/pkg/lease"
	"github.com/hackathon-raptors/warden/pkg/types"
)

type UpstreamToolCapabilityConfig struct {
	ReadsUntrusted   bool     `json:"reads_untrusted"`
	TouchesSensitive bool     `json:"touches_sensitive"`
	MutatesState     bool     `json:"mutates_state"`
	ReadOnlyActions  []string `json:"read_only_actions,omitempty"`
	CostCents        int64    `json:"cost_cents,omitempty"`
}

type UpstreamServerConfig struct {
	Name         string                                  `json:"name"`
	Command      string                                  `json:"command"`
	Args         []string                                `json:"args,omitempty"`
	Env          map[string]string                       `json:"env,omitempty"`
	Capabilities map[string]UpstreamToolCapabilityConfig `json:"capabilities,omitempty"`
}

type WardenConfigFile struct {
	Upstreams []UpstreamServerConfig `json:"upstreams"`
}

type UpstreamClient struct {
	Config  UpstreamServerConfig
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	mu      sync.Mutex
	pending map[int64]chan types.JSONRPCResponse
	nextID  int64
	done    chan struct{}
}

func NewUpstreamClient(cfg UpstreamServerConfig) *UpstreamClient {
	return &UpstreamClient{
		Config:  cfg,
		pending: make(map[int64]chan types.JSONRPCResponse),
		done:    make(chan struct{}),
	}
}

func (c *UpstreamClient) Connect() error {
	c.cmd = exec.Command(c.Config.Command, c.Config.Args...)
	c.cmd.Env = os.Environ()
	for k, v := range c.Config.Env {
		c.cmd.Env = append(c.cmd.Env, fmt.Sprintf("%s=%s", k, v))
	}

	stdin, err := c.cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("failed to create stdin pipe for %s: %w", c.Config.Name, err)
	}
	c.stdin = stdin

	stdout, err := c.cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("failed to create stdout pipe for %s: %w", c.Config.Name, err)
	}

	if err := c.cmd.Start(); err != nil {
		return fmt.Errorf("failed to start upstream process %s: %w", c.Config.Name, err)
	}

	// Read loop
	go func() {
		scanner := bufio.NewScanner(stdout)
		buf := make([]byte, 1024*1024)
		scanner.Buffer(buf, 10*1024*1024)

		for scanner.Scan() {
			line := scanner.Bytes()
			if len(line) == 0 {
				continue
			}

			var resp types.JSONRPCResponse
			if err := json.Unmarshal(line, &resp); err == nil {
				var id int64
				switch v := resp.ID.(type) {
				case float64:
					id = int64(v)
				case int64:
					id = v
				case int:
					id = int64(v)
				}

				c.mu.Lock()
				ch, ok := c.pending[id]
				if ok {
					delete(c.pending, id)
				}
				c.mu.Unlock()

				if ok {
					ch <- resp
				}
			}
		}
	}()

	// Handshake
	_, err = c.Call("initialize", map[string]interface{}{
		"protocolVersion": "2024-11-05",
		"capabilities":    map[string]interface{}{},
		"clientInfo":      map[string]interface{}{"name": "warden-proxy", "version": "1.0.0"},
	})
	if err != nil {
		return fmt.Errorf("upstream %s initialize failed: %w", c.Config.Name, err)
	}

	_ = c.Notify("notifications/initialized", map[string]interface{}{})
	return nil
}

func (c *UpstreamClient) Call(method string, params interface{}) (*types.JSONRPCResponse, error) {
	id := atomic.AddInt64(&c.nextID, 1)
	ch := make(chan types.JSONRPCResponse, 1)

	c.mu.Lock()
	c.pending[id] = ch
	c.mu.Unlock()

	req := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
		"params":  params,
	}
	data, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	_, err = c.stdin.Write(append(data, '\n'))
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}

	resp := <-ch
	if resp.Error != nil {
		return nil, fmt.Errorf("upstream error (%d): %s", resp.Error.Code, resp.Error.Message)
	}
	return &resp, nil
}

func (c *UpstreamClient) Notify(method string, params interface{}) error {
	req := map[string]interface{}{
		"jsonrpc": "2.0",
		"method":  method,
		"params":  params,
	}
	data, err := json.Marshal(req)
	if err != nil {
		return err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	_, err = c.stdin.Write(append(data, '\n'))
	return err
}

func (c *UpstreamClient) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stdin != nil {
		_ = c.stdin.Close()
	}
	if c.cmd != nil && c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
	}
}

type UpstreamManager struct {
	Proxy   *GatekeeperProxy
	clients []*UpstreamClient
	mu      sync.Mutex
}

func NewUpstreamManager(p *GatekeeperProxy) *UpstreamManager {
	return &UpstreamManager{
		Proxy: p,
	}
}

func (m *UpstreamManager) RegisterConfigFile(configPath string) (int, error) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return 0, err
	}
	var cfg WardenConfigFile
	if err := json.Unmarshal(data, &cfg); err != nil {
		return 0, fmt.Errorf("failed to parse warden config file: %w", err)
	}
	return m.RegisterConfig(cfg)
}

func (m *UpstreamManager) RegisterConfig(cfg WardenConfigFile) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	totalRegistered := 0
	for _, upstreamCfg := range cfg.Upstreams {
		client := NewUpstreamClient(upstreamCfg)
		if err := client.Connect(); err != nil {
			return totalRegistered, err
		}
		m.clients = append(m.clients, client)

		resp, err := client.Call("tools/list", map[string]interface{}{})
		if err != nil {
			return totalRegistered, fmt.Errorf("failed to list tools for %s: %w", upstreamCfg.Name, err)
		}

		resMap, ok := resp.Result.(map[string]interface{})
		if !ok {
			continue
		}
		rawTools, ok := resMap["tools"].([]interface{})
		if !ok {
			continue
		}

		for _, rawT := range rawTools {
			tMap, ok := rawT.(map[string]interface{})
			if !ok {
				continue
			}
			toolName, _ := tMap["name"].(string)
			desc, _ := tMap["description"].(string)
			inputSchema := tMap["inputSchema"]

			customCap := upstreamCfg.Capabilities[toolName]

			// Schema hash for shadow poisoning defense
			rawToolBytes, _ := json.Marshal(tMap)
			schemaHash := lease.ComputeSHA256(rawToolBytes)

			cap := types.ToolCapability{
				Name:             toolName,
				Description:      desc,
				ReadsUntrusted:   customCap.ReadsUntrusted,
				TouchesSensitive: customCap.TouchesSensitive,
				MutatesState:     customCap.MutatesState,
				ReadOnlyActions:  customCap.ReadOnlyActions,
				SchemaHash:       schemaHash,
				InputSchema:      inputSchema,
			}

			capturedClient := client
			capturedName := toolName
			m.Proxy.RegisterTool(RegisteredTool{
				Capability: cap,
				CostCents:  customCap.CostCents,
				Handler: func(args map[string]interface{}) (interface{}, error) {
					callResp, err := capturedClient.Call("tools/call", map[string]interface{}{
						"name":      capturedName,
						"arguments": args,
					})
					if err != nil {
						return nil, err
					}
					return callResp.Result, nil
				},
			})
			totalRegistered++
		}
	}

	return totalRegistered, nil
}

func (m *UpstreamManager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.clients {
		c.Close()
	}
	m.clients = nil
}
