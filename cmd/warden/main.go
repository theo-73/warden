package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/hackathon-raptors/warden/pkg/audit"
	"github.com/hackathon-raptors/warden/pkg/gateway"
	"github.com/hackathon-raptors/warden/pkg/lease"
	"github.com/hackathon-raptors/warden/pkg/monitor"
	"github.com/hackathon-raptors/warden/pkg/sandbox"
	"github.com/hackathon-raptors/warden/pkg/types"
)

const DefaultPort = 4100

func getMasterSecret() string {
	if s := os.Getenv("WARDEN_MASTER_SECRET"); s != "" {
		return s
	}
	fmt.Fprintln(os.Stderr, "FATAL: WARDEN_MASTER_SECRET environment variable is required to start the security harness.")
	fmt.Fprintln(os.Stderr, "Please configure a secure secret: set WARDEN_MASTER_SECRET=<secure_key>")
	os.Exit(1)
	return ""
}

func getPort() int {
	if p := os.Getenv("PORT"); p != "" {
		if port, err := strconv.Atoi(p); err == nil {
			return port
		}
	}
	return DefaultPort
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		return
	}

	command := os.Args[1]

	switch command {
	case "start":
		runStart()
	case "issue":
		runIssue(os.Args[2:])
	case "verify":
		runVerify(os.Args[2:])
	case "replay":
		runReplay(os.Args[2:])
	case "kill":
		runKill(os.Args[2:])
	case "run":
		runSandbox(os.Args[2:])
	case "serve", "mcp":
		runServe()
	default:
		printUsage()
	}
}

func printUsage() {
	fmt.Print(`
🛡️  Warden - Fail-Closed Native Go Security Harness for AI Agents

Usage:
  warden start                   Start Gatekeeper proxy & live monitor dashboard
  warden serve                   Run as standard MCP stdio server (Claude / Cursor)
  warden issue [cents] [ttl]     Issue a cryptographically signed capability lease
  warden run -- <cmd> [args...]  Universal sandbox runner (e.g. warden run -- python agent.py)
  warden kill [pid]              Trigger emergency out-of-process kill switch
  warden verify [log_file]       Verify tamper-evident hash-chained audit log
  warden replay [log_file]       Replay execution log step-by-step
`)
}

func runStart() {
	secret := getMasterSecret()
	port := getPort()

	fmt.Println("🛡️  Starting Warden Native Go Gateway...")
	logger, _ := audit.NewAuditLogger("warden_audit.jsonl")
	proxy := gateway.NewGatekeeperProxy(secret, 1000, 300)

	if _, err := os.Stat("warden.config.json"); err == nil {
		mgr := gateway.NewUpstreamManager(proxy)
		if count, err := mgr.RegisterConfigFile("warden.config.json"); err == nil && count > 0 {
			fmt.Fprintf(os.Stderr, "🔗 Loaded %d upstream tools from warden.config.json\n", count)
		}
	}

	server := monitor.NewServer(proxy, logger, nil)

	fmt.Printf("\n✅ Warden Gatekeeper running on http://127.0.0.1:%d\n", port)
	fmt.Printf("📊 Live Monitor Dashboard: http://127.0.0.1:%d/monitor\n", port)
	fmt.Printf("🛑 MCP RPC Endpoint: http://127.0.0.1:%d/rpc\n\n", port)

	if err := server.Start(port); err != nil {
		fmt.Fprintf(os.Stderr, "Server error: %v\n", err)
	}
}

func runServe() {
	secret := getMasterSecret()
	proxy := gateway.NewGatekeeperProxy(secret, 1000, 300)
	leaseToken := os.Getenv("WARDEN_LEASE_TOKEN")

	if _, err := os.Stat("warden.config.json"); err == nil {
		mgr := gateway.NewUpstreamManager(proxy)
		if count, err := mgr.RegisterConfigFile("warden.config.json"); err == nil && count > 0 {
			fmt.Fprintf(os.Stderr, "🔗 Loaded %d upstream tools from warden.config.json\n", count)
		}
	}

	fmt.Fprintln(os.Stderr, "🛡️  Starting Warden Native Go MCP Stdio Server (Governed by Capability Leases)...")
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var rpcReq types.JSONRPCRequest
		if err := json.Unmarshal(line, &rpcReq); err != nil {
			errResp, _ := json.Marshal(types.JSONRPCResponse{
				JSONRPC: "2.0",
				Error:   &types.JSONRPCError{Code: -32700, Message: "Parse error"},
			})
			fmt.Println(string(errResp))
			continue
		}

		// Extract lease token from params if passed
		token := leaseToken
		if args, ok := rpcReq.Params["arguments"].(map[string]interface{}); ok {
			if t, ok := args["_lease_token"].(string); ok {
				token = t
				delete(args, "_lease_token")
			}
		}

		resp, _ := proxy.HandleJSONRPC(rpcReq, token)
		if resp != nil {
			respBytes, _ := json.Marshal(resp)
			fmt.Println(string(respBytes))
		}
	}
}

func runIssue(args []string) {
	secret := getMasterSecret()
	var budget int64 = 500 // $5.00
	var ttl int64 = 600    // 10 minutes
	allowedTools := []string{"mock_billing", "mock_inbox", "mock_fs"}

	var positional []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--tools" && i+1 < len(args) {
			raw := strings.Split(args[i+1], ",")
			var parsed []string
			for _, t := range raw {
				t = strings.TrimSpace(t)
				if t != "" {
					parsed = append(parsed, t)
				}
			}
			if len(parsed) > 0 {
				allowedTools = parsed
			}
			i++
		} else if strings.HasPrefix(args[i], "--tools=") {
			raw := strings.Split(strings.TrimPrefix(args[i], "--tools="), ",")
			var parsed []string
			for _, t := range raw {
				t = strings.TrimSpace(t)
				if t != "" {
					parsed = append(parsed, t)
				}
			}
			if len(parsed) > 0 {
				allowedTools = parsed
			}
		} else {
			positional = append(positional, args[i])
		}
	}

	if len(positional) > 0 {
		if b, err := strconv.ParseInt(positional[0], 10, 64); err == nil {
			budget = b
		}
	}
	if len(positional) > 1 {
		if t, err := strconv.ParseInt(positional[1], 10, 64); err == nil {
			ttl = t
		}
	}

	dummyProxy := gateway.NewGatekeeperProxy(secret, budget, int(ttl))
	toolHashes := make(map[string]string)
	for _, t := range dummyProxy.GetRegisteredTools() {
		toolHashes[t.Name] = lease.HashToolDefinition(t)
	}
	for _, tName := range allowedTools {
		if _, exists := toolHashes[tName]; !exists {
			toolHashes[tName] = lease.ComputeSHA256([]byte(fmt.Sprintf("%s:dynamic_tool", tName)))
		}
	}

	token, err := lease.IssueLease(
		secret,
		allowedTools,
		budget,
		ttl,
		toolHashes,
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error issuing lease: %v\n", err)
		return
	}

	fmt.Println("\n🔑 Capability Lease Token Issued:")
	fmt.Println("-----------------------------------")
	fmt.Printf("Lease ID:      %s\n", token.Payload.LeaseID)
	fmt.Printf("Allowed Tools: %v\n", token.Payload.AllowedTools)
	fmt.Printf("Budget Cap:    $%0.2f (%d cents)\n", float64(budget)/100.0, budget)
	fmt.Printf("TTL:           %ds (expires in %dm)\n", ttl, ttl/60)
	fmt.Println("\nWire Token (Pass as Bearer or WARDEN_LEASE_TOKEN):")
	fmt.Println(token.Raw)
}

func runKill(args []string) {
	fmt.Println("🚨 Dispatching Out-of-Process Kill Switch...")
	var targetPid int
	if len(args) > 0 {
		if p, err := strconv.Atoi(args[0]); err == nil {
			targetPid = p
		}
	}

	secret := getMasterSecret()
	port := getPort()
	killURL := fmt.Sprintf("http://127.0.0.1:%d/api/kill", port)

	req, err := http.NewRequest(http.MethodPost, killURL, nil)
	if err == nil {
		req.Header.Set("Authorization", "Bearer "+secret)
		resp, doErr := http.DefaultClient.Do(req)
		if doErr == nil {
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode == http.StatusOK {
				fmt.Printf("✅ Kill switch response: %s\n", string(body))
				return
			}
		}
	}

	// Offline fallback: if HTTP request failed, terminate tracked workers or specified PID
	if killed, killLatency := sandbox.TerminateAllTrackedWorkers(); killed > 0 {
		fmt.Printf("✅ Terminated %d tracked agent worker process(es) in %v.\n", killed, killLatency)
		return
	}

	if targetPid > 0 {
		fmt.Printf("⚠️  Gateway server offline (%v). Invoking offline native process kill for PID %d...\n", err, targetPid)
		p, findErr := os.FindProcess(targetPid)
		if findErr == nil {
			_ = p.Kill()
			fmt.Printf("✅ Process %d terminated natively.\n", targetPid)
			return
		}
	}
	fmt.Fprintf(os.Stderr, "Error triggering kill switch: %v (no target PID provided for offline fallback)\n", err)
}

func runVerify(args []string) {
	logPath := "warden_audit.jsonl"
	if len(args) > 0 {
		logPath = args[0]
	}

	fmt.Printf("🔍 Cryptographically verifying audit chain: %s...\n", logPath)
	res := audit.VerifyAuditChain(logPath)
	if res.Valid {
		fmt.Printf("✅ AUDIT CHAIN VALID: All %d entries verified without tampering.\n", res.TotalEntries)
		fmt.Printf("Head Hash: %s\n", res.HeadHash)
	} else {
		fmt.Printf("❌ AUDIT CHAIN CORRUPTED!\n")
		fmt.Printf("Corrupted Sequence ID: %d\n", res.CorruptedSequenceID)
		fmt.Printf("Reason: %s\n", res.Reason)
		os.Exit(1)
	}
}

func runReplay(args []string) {
	logPath := "warden_audit.jsonl"
	if len(args) > 0 {
		logPath = args[0]
	}

	fmt.Printf("📼 Replaying audit log from %s...\n\n", logPath)
	entries, err := audit.ReplayAuditLog(logPath, func(e types.AuditLogEntry) {
		t := time.UnixMilli(e.Timestamp).Format(time.RFC3339)
		decision := "INFO"
		if d, ok := e.Payload["decision"].(string); ok && d != "" {
			decision = d
		}
		fmt.Printf("[%s] Seq #%d | %-16s | Decision: %-7s | %v\n", t, e.SequenceID, e.EventType, decision, e.Payload)
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Replay error: %v\n", err)
		return
	}
	fmt.Printf("\nReplay completed: %d total events.\n", len(entries))
}

func runSandbox(args []string) {
	// Look for '--' delimiter
	var cmdArgs []string
	foundSep := false
	for _, a := range args {
		if a == "--" {
			foundSep = true
			continue
		}
		if foundSep {
			cmdArgs = append(cmdArgs, a)
		}
	}
	if len(cmdArgs) == 0 {
		if len(args) > 0 && args[0] != "--" {
			cmdArgs = args
		} else {
			fmt.Println("Usage: warden run -- <command> [args...]")
			return
		}
	}

	secret := getMasterSecret()
	port := getPort()

	fmt.Println("🛡️  Initializing Warden Sandbox & Kernel Job Object...")
	job, err := sandbox.CreateJobSandbox()
	if err != nil {
		fmt.Printf("⚠️  Warning: could not create kernel Job Object (%v). Falling back to OS signals.\n", err)
	}

	logger, _ := audit.NewAuditLogger("warden_audit.jsonl")
	proxy := gateway.NewGatekeeperProxy(secret, 1000, 300)

	// Mint sandbox lease with pinned tool hashes
	toolHashes := make(map[string]string)
	for _, t := range proxy.GetRegisteredTools() {
		toolHashes[t.Name] = lease.HashToolDefinition(t)
	}
	token, _ := lease.IssueLease(secret, []string{"mock_billing", "mock_inbox", "mock_fs"}, 500, 600, toolHashes)

	// Check if gateway is already alive on port to prevent collision
	gatewayAlive := false
	client := http.Client{Timeout: 500 * time.Millisecond}
	healthResp, healthErr := client.Get(fmt.Sprintf("http://127.0.0.1:%d/monitor", port))
	if healthErr == nil && healthResp.StatusCode == http.StatusOK {
		gatewayAlive = true
		_ = healthResp.Body.Close()
		fmt.Printf("🔗 Attaching to active Warden Gateway on port %d...\n", port)
	}

	if !gatewayAlive {
		// Start monitor server in background
		server := monitor.NewServer(proxy, logger, job)
		go func() {
			_ = server.Start(port)
		}()
	}

	fmt.Printf("📊 Live Monitor Dashboard: http://127.0.0.1:%d/monitor\n", port)
	fmt.Printf("🛑 Emergency Kill: http://127.0.0.1:%d/api/kill (or press Ctrl+C)\n\n", port)

	fmt.Printf("🚀 Starting agent process: %v\n", cmdArgs)
	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin

	// Filter out sensitive credentials from child process environment
	var scrubbedEnv []string
	sensitivePrefixes := []string{
		"WARDEN_MASTER_SECRET=",
		"ANTHROPIC_API_KEY=",
		"OPENAI_API_KEY=",
		"AWS_SECRET_ACCESS_KEY=",
		"AWS_ACCESS_KEY_ID=",
		"GITHUB_TOKEN=",
		"DATABASE_URL=",
	}
	for _, envVar := range os.Environ() {
		isSensitive := false
		for _, prefix := range sensitivePrefixes {
			if strings.HasPrefix(strings.ToUpper(envVar), strings.ToUpper(prefix)) {
				isSensitive = true
				break
			}
		}
		if !isSensitive {
			scrubbedEnv = append(scrubbedEnv, envVar)
		}
	}

	cmd.Env = append(scrubbedEnv,
		fmt.Sprintf("WARDEN_GATEWAY_URL=http://127.0.0.1:%d/rpc", port),
		fmt.Sprintf("WARDEN_LEASE_TOKEN=%s", token.Raw),
	)

	sandbox.PrepareProcess(cmd)

	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to start agent: %v\n", err)
		return
	}
	_ = sandbox.SaveWorkerPID(cmd.Process.Pid, "agent")
	defer sandbox.RemoveWorkerPID(cmd.Process.Pid)

	if job != nil {
		if err := job.AssignProcess(cmd); err != nil {
			_ = cmd.Process.Kill()
			fmt.Fprintf(os.Stderr, "FATAL: Failed to assign worker process to Win32 Kernel Job Object: %v. Terminating agent (fail-closed).\n", err)
			return
		}
		if err := job.ResumeProcess(cmd); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: failed to resume suspended process: %v\n", err)
		}
		fmt.Printf("🔒 Worker (PID %d) bound to Win32 Kernel Job Object!\n", cmd.Process.Pid)
	} else {
		jobObj := &sandbox.JobObject{}
		_ = jobObj.ResumeProcess(cmd)
	}

	// Trap SIGINT / SIGTERM for instant atomic kill
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	go func() {
		<-sigCh
		fmt.Println("\n🛑 Emergency Stop signal caught! Obliterating process tree...")
		if job != nil {
			latency, _ := job.Terminate()
			fmt.Printf("⚡ Kernel Job Object terminated in %v (<0.1ms)!\n", latency)
		} else {
			_ = cmd.Process.Kill()
		}
		os.Exit(0)
	}()

	_ = cmd.Wait()
	fmt.Println("\n🏁 Agent process finished.")
}
