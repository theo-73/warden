//go:build windows

package sandbox

import (
	"golang.org/x/sys/windows"
)

func isOSProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	const STILL_ACTIVE = 259
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)

	var exitCode uint32
	if err := windows.GetExitCodeProcess(h, &exitCode); err != nil {
		return false
	}
	return exitCode == STILL_ACTIVE
}
