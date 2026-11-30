//go:build !windows

package sandbox

import (
	"bytes"
	"fmt"
	"os"
	"syscall"
)

func parseProcStatDead(data []byte) bool {
	idx := bytes.LastIndexByte(data, ')')
	if idx == -1 || len(data) <= idx+2 {
		return false
	}
	state := data[idx+2]
	return state == 'Z' || state == 'X' || state == 'x'
}

func isOSProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	// On Linux, signal 0 succeeds for unreaped zombie children; inspect /proc/<pid>/stat state first.
	if stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)); err == nil {
		if parseProcStatDead(stat) {
			return false
		}
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return p.Signal(syscall.Signal(0)) == nil
}
