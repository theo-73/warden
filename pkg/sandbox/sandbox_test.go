package sandbox

import (
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"
)

func TestProcessLiveness(t *testing.T) {
	// Current process must be alive
	if !isProcessAlive(os.Getpid()) {
		t.Fatalf("expected current process (PID %d) to be alive", os.Getpid())
	}

	// Bogus PID must not be alive
	if isProcessAlive(99999999) {
		t.Fatalf("expected bogus PID 99999999 to not be alive")
	}

	// Negative PID must not be alive
	if isProcessAlive(-1) {
		t.Fatalf("expected negative PID -1 to not be alive")
	}
}

func TestWorkerPIDLifecycle(t *testing.T) {
	// Ensure cleanup
	_ = os.Remove(pidsFilePath)
	defer os.Remove(pidsFilePath)

	curPid := os.Getpid()
	err := SaveWorkerPID(curPid, "test_worker_active")
	if err != nil {
		t.Fatalf("failed to save worker PID: %v", err)
	}

	workers := LoadMonitoredWorkers()
	if len(workers) != 1 {
		t.Fatalf("expected 1 worker, got %d", len(workers))
	}
	if workers[0].Pid != curPid {
		t.Fatalf("expected worker PID %d, got %d", curPid, workers[0].Pid)
	}
	if workers[0].Label != "test_worker_active" {
		t.Fatalf("expected label 'test_worker_active', got '%s'", workers[0].Label)
	}

	RemoveWorkerPID(curPid)
	workersAfter := LoadMonitoredWorkers()
	if len(workersAfter) != 0 {
		t.Fatalf("expected 0 workers after remove, got %d", len(workersAfter))
	}
}

func TestJobObjectCreationAndTermination(t *testing.T) {
	job, err := CreateJobSandbox()
	if err != nil {
		t.Fatalf("failed to create job sandbox: %v", err)
	}

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("powershell.exe", "-NoProfile", "-Command", "Start-Sleep -Seconds 30")
	} else {
		cmd = exec.Command("sleep", "30")
	}

	PrepareProcess(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start test process: %v", err)
	}
	defer func() { _ = cmd.Wait() }()

	pid := cmd.Process.Pid
	if pid <= 0 {
		t.Fatalf("invalid process PID: %d", pid)
	}

	if err := job.AssignProcess(cmd); err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("failed to assign process to job object: %v", err)
	}

	if err := job.ResumeProcess(cmd); err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("failed to resume process: %v", err)
	}

	// Give process a moment to begin running
	time.Sleep(50 * time.Millisecond)
	if !isProcessAlive(pid) {
		t.Fatalf("expected process %d to be alive after resume", pid)
	}

	// Execute instant termination
	latency, err := job.Terminate()
	if err != nil {
		t.Fatalf("job.Terminate() failed: %v", err)
	}

	t.Logf("Job object termination completed in %v", latency)
	if latency > 50*time.Millisecond {
		t.Errorf("expected termination latency < 50ms, got %v", latency)
	}

	// Allow process termination to propagate in OS
	time.Sleep(50 * time.Millisecond)
	if isProcessAlive(pid) {
		t.Errorf("expected process %d to be terminated, but still alive", pid)
		_ = cmd.Process.Kill()
	}
}
