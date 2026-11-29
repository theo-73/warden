//go:build windows

package sandbox

import (
	"fmt"
	"os/exec"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type JobObject struct {
	handle windows.Handle
}

func CreateJobSandbox() (*JobObject, error) {
	handle, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create Win32 Job Object: %w", err)
	}

	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
		BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
			LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
		},
	}

	_, err = windows.SetInformationJobObject(
		handle,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	)
	if err != nil {
		_ = windows.CloseHandle(handle)
		return nil, fmt.Errorf("failed to set job object limit flags: %w", err)
	}

	return &JobObject{handle: handle}, nil
}

func (j *JobObject) AssignProcess(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return fmt.Errorf("process has not started yet")
	}

	hProcess, err := windows.OpenProcess(
		windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE,
		false,
		uint32(cmd.Process.Pid),
	)
	if err != nil {
		return fmt.Errorf("failed to open process handle: %w", err)
	}
	defer windows.CloseHandle(hProcess)

	err = windows.AssignProcessToJobObject(j.handle, hProcess)
	if err != nil {
		return fmt.Errorf("failed to assign process to job object: %w", err)
	}
	return nil
}

func (j *JobObject) Terminate() (time.Duration, error) {
	t0 := time.Now()
	err := windows.TerminateJobObject(j.handle, 1)
	latency := time.Since(t0)
	_ = windows.CloseHandle(j.handle)
	return latency, err
}

func PrepareProcess(cmd *exec.Cmd) {
	// On Windows, Job Object containment is bound via AssignProcess post-start
}
