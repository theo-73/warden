package sandbox

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"time"
)

type MonitoredWorker struct {
	Pid       int    `json:"pid"`
	Label     string `json:"label"`
	StartedAt int64  `json:"startedAt"`
}

var pidsMu sync.Mutex

const pidsFilePath = ".warden_pids.json"

// SaveWorkerPID registers an active worker process ID on disk for cross-process management
func SaveWorkerPID(pid int, label string) error {
	pidsMu.Lock()
	defer pidsMu.Unlock()

	workers := loadWorkersUnsafe()
	// Filter out any stale dead PIDs
	var active []MonitoredWorker
	for _, w := range workers {
		if isProcessAlive(w.Pid) && w.Pid != pid {
			active = append(active, w)
		}
	}

	active = append(active, MonitoredWorker{
		Pid:       pid,
		Label:     label,
		StartedAt: time.Now().UnixMilli(),
	})

	data, err := json.MarshalIndent(active, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(pidsFilePath, data, 0644)
}

// RemoveWorkerPID unregisters a completed worker process ID
func RemoveWorkerPID(pid int) {
	pidsMu.Lock()
	defer pidsMu.Unlock()

	workers := loadWorkersUnsafe()
	var remaining []MonitoredWorker
	for _, w := range workers {
		if w.Pid != pid && isProcessAlive(w.Pid) {
			remaining = append(remaining, w)
		}
	}

	if len(remaining) == 0 {
		_ = os.Remove(pidsFilePath)
	} else {
		data, _ := json.MarshalIndent(remaining, "", "  ")
		_ = os.WriteFile(pidsFilePath, data, 0644)
	}
}

// LoadMonitoredWorkers returns all active monitored workers
func LoadMonitoredWorkers() []MonitoredWorker {
	pidsMu.Lock()
	defer pidsMu.Unlock()
	return loadWorkersUnsafe()
}

func loadWorkersUnsafe() []MonitoredWorker {
	data, err := os.ReadFile(pidsFilePath)
	if err != nil {
		return nil
	}
	var workers []MonitoredWorker
	_ = json.Unmarshal(data, &workers)
	return workers
}

// TerminateAllTrackedWorkers terminates all active worker process trees across processes
func TerminateAllTrackedWorkers() (int, time.Duration) {
	pidsMu.Lock()
	defer pidsMu.Unlock()

	start := time.Now()
	workers := loadWorkersUnsafe()
	killed := 0

	for _, w := range workers {
		if w.Pid <= 0 {
			continue
		}
		if runtime.GOOS == "windows" {
			// Terminate process tree forcibly on Windows
			_ = exec.Command("taskkill", "/PID", fmt.Sprintf("%d", w.Pid), "/T", "/F").Run()
		}
		if p, err := os.FindProcess(w.Pid); err == nil {
			_ = p.Kill()
		}
		killed++
	}

	_ = os.Remove(pidsFilePath)
	return killed, time.Since(start)
}

func isProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		// On Windows FindProcess always succeeds, checking via signal 0 is not supported
		return true
	}
	// On Unix, sending signal 0 checks for process existence
	err = p.Signal(os.Signal(nil))
	return err == nil
}
