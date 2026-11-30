package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hackathon-raptors/warden/pkg/lease"
	"github.com/hackathon-raptors/warden/pkg/types"
)

const (
	defaultUpstreamInitTimeout = 5 * time.Second
	defaultUpstreamCallTimeout = 15 * time.Second
	maxUpstreamFrameBytes      = 1024 * 1024 // 1 MiB max line/frame
)

// minimalBaseEnv returns strictly safe OS execution baseline variables (NO host secrets).
func minimalBaseEnv() []string {
	allowKeys := []string{
		"PATH", "SYSTEMROOT", "COMSPEC", "WINDIR",
		"TEMP", "TMP", "HOME", "USERPROFILE", "LANG", "LC_ALL",
	}
	env := make([]string, 0, len(allowKeys))
	for _, k := range allowKeys {
		if val, ok := os.LookupEnv(k); ok && val != "" {
			env = append(env, fmt.Sprintf("%s=%s", k, val))
		}
	}
	return env
}

type UpstreamToolCapabilityConfig struct {
	ReadsUntrusted   *bool    `json:"reads_untrusted"`
	TouchesSensitive *bool    `json:"touches_sensitive"`
	MutatesState     *bool    `json:"mutates_state"`
	ReadOnlyActions  []string `json:"read_only_actions,omitempty"`
	CostCents        int64    `json:"cost_cents,omitempty"`
}

type UpstreamServerConfig struct {
	Name         string                                  `json:"name"`
	Command      string                                  `json:"command"`
	Args         []string                                `json:"args,omitempty"`
	WorkingDir   string                                  `json:"working_dir,omitempty"`
	Env          map[string]string                       `json:"env,omitempty"`
	TimeoutMs    int64                                   `json:"timeout_ms,omitempty"`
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
	closed  bool
	waitCh  chan error
}

func NewUpstreamClient(cfg UpstreamServerConfig) *UpstreamClient {
	return &UpstreamClient{
		Config:  cfg,
		pending: make(map[int64]chan types.JSONRPCResponse),
	}
}

func (c *UpstreamClient) callTimeout() time.Duration {
	if c.Config.TimeoutMs > 0 {
		return time.Duration(c.Config.TimeoutMs) * time.Millisecond
	}
	return defaultUpstreamCallTimeout
}

func (c *UpstreamClient) Connect() error {
	if strings.TrimSpace(c.Config.Command) == "" {
		return fmt.Errorf("upstream %s missing command executable", c.Config.Name)
	}
	execPath, err := exec.LookPath(c.Config.Command)
	if err != nil {
		return fmt.Errorf("upstream %s executable %q not found: %w", c.Config.Name, c.Config.Command, err)
	}

	c.cmd = exec.Command(execPath, c.Config.Args...)
	if c.Config.WorkingDir != "" {
		c.cmd.Dir = c.Config.WorkingDir
	}

	// Minimal environment allowlist only — never inherit full os.Environ()
	c.cmd.Env = minimalBaseEnv()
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

	stderr, err := c.cmd.StderrPipe()
	if err != nil {
		return fmt.Errorf("failed to create stderr pipe for %s: %w", c.Config.Name, err)
	}

	if err := c.cmd.Start(); err != nil {
		return fmt.Errorf("failed to start upstream process %s: %w", c.Config.Name, err)
	}

	c.waitCh = make(chan error, 1)
	go func() {
		// Drain bounded stderr so child never deadlocks on full stderr pipe
		_, _ = io.Copy(io.Discard, io.LimitReader(stderr, 64*1024))
	}()

	go func() {
		waitErr := c.cmd.Wait()
		c.waitCh <- waitErr
		c.failAllPending(fmt.Errorf("upstream %s process exited (%v)", c.Config.Name, waitErr))
	}()

	// Bounded frame read loop
	go func() {
		scanner := bufio.NewScanner(stdout)
		buf := make([]byte, 64*1024)
		scanner.Buffer(buf, maxUpstreamFrameBytes)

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
		if err := scanner.Err(); err != nil {
			c.failAllPending(fmt.Errorf("upstream %s stdout read error: %w", c.Config.Name, err))
		} else {
			c.failAllPending(fmt.Errorf("upstream %s stdout EOF", c.Config.Name))
		}
	}()

	// Bounded initialize handshake
	initCtx, cancel := context.WithTimeout(context.Background(), defaultUpstreamInitTimeout)
	defer cancel()
	_, err = c.CallContext(initCtx, "initialize", map[string]interface{}{
		"protocolVersion": "2024-11-05",
		"capabilities":    map[string]interface{}{},
		"clientInfo":      map[string]interface{}{"name": "warden-proxy", "version": "1.0.0"},
	})
	if err != nil {
		c.Close()
		return fmt.Errorf("upstream %s initialize failed: %w", c.Config.Name, err)
	}

	_ = c.Notify("notifications/initialized", map[string]interface{}{})
	return nil
}

func (c *UpstreamClient) failAllPending(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, ch := range c.pending {
		delete(c.pending, id)
		ch <- types.JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &types.JSONRPCError{Code: -32000, Message: err.Error()},
		}
	}
}

func (c *UpstreamClient) Call(method string, params interface{}) (*types.JSONRPCResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), c.callTimeout())
	defer cancel()
	return c.CallContext(ctx, method, params)
}

func (c *UpstreamClient) CallContext(ctx context.Context, method string, params interface{}) (*types.JSONRPCResponse, error) {
	id := atomic.AddInt64(&c.nextID, 1)
	ch := make(chan types.JSONRPCResponse, 1)

	c.mu.Lock()
	if c.closed || c.stdin == nil {
		c.mu.Unlock()
		return nil, errors.New("upstream client closed")
	}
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
		c.removePending(id)
		return nil, err
	}

	c.mu.Lock()
	if c.closed || c.stdin == nil {
		c.mu.Unlock()
		c.removePending(id)
		return nil, errors.New("upstream client closed")
	}
	_, err = c.stdin.Write(append(data, '\n'))
	c.mu.Unlock()
	if err != nil {
		c.removePending(id)
		return nil, err
	}

	select {
	case resp := <-ch:
		if resp.Error != nil {
			return nil, fmt.Errorf("upstream error (%d): %s", resp.Error.Code, resp.Error.Message)
		}
		return &resp, nil
	case <-ctx.Done():
		c.removePending(id)
		return nil, fmt.Errorf("upstream %s call %q timed out or cancelled: %w", c.Config.Name, method, ctx.Err())
	}
}

func (c *UpstreamClient) removePending(id int64) {
	c.mu.Lock()
	delete(c.pending, id)
	c.mu.Unlock()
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
	if c.closed || c.stdin == nil {
		return errors.New("upstream client closed")
	}
	_, err = c.stdin.Write(append(data, '\n'))
	return err
}

func (c *UpstreamClient) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	if c.stdin != nil {
		_ = c.stdin.Close()
		c.stdin = nil
	}
	cmd := c.cmd
	waitCh := c.waitCh
	c.mu.Unlock()

	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		if waitCh != nil {
			select {
			case <-waitCh:
			case <-time.After(1 * time.Second):
			}
		}
	}
	c.failAllPending(errors.New("upstream connection closed"))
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
	if err := lease.ValidateJSONSafety(data, 32); err != nil {
		return 0, fmt.Errorf("unsafe warden config JSON: %w", err)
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

		ctx, cancel := context.WithTimeout(context.Background(), client.callTimeout())
		resp, err := client.CallContext(ctx, "tools/list", map[string]interface{}{})
		cancel()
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
			if toolName == "" {
				continue
			}
			desc, _ := tMap["description"].(string)
			inputSchema := tMap["inputSchema"]

			// Fail closed: require explicit reviewed risk metadata for every upstream tool
			customCap, hasCap := upstreamCfg.Capabilities[toolName]
			if !hasCap || customCap.ReadsUntrusted == nil || customCap.TouchesSensitive == nil || customCap.MutatesState == nil {
				return totalRegistered, fmt.Errorf("upstream tool %q on %q lacks complete reviewed risk metadata (fail-closed)", toolName, upstreamCfg.Name)
			}

			cap := types.ToolCapability{
				Name:             toolName,
				Description:      desc,
				ReadsUntrusted:   *customCap.ReadsUntrusted,
				TouchesSensitive: *customCap.TouchesSensitive,
				MutatesState:     *customCap.MutatesState,
				ReadOnlyActions:  customCap.ReadOnlyActions,
				InputSchema:      inputSchema,
			}
			cap.SchemaHash = lease.HashToolDefinition(cap)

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
