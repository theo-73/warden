//go:build windows

package sandbox

import (
	"fmt"
	"os/exec"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ntdll        = windows.NewLazySystemDLL("ntdll.dll")
	procNtResume = ntdll.NewProc("NtResumeProcess")
)

type JobObject struct {
	handle      windows.Handle
	assignedPID int
	procHandle  windows.Handle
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
		windows.PROCESS_ALL_ACCESS,
		false,
		uint32(cmd.Process.Pid),
	)
	if err != nil {
		return fmt.Errorf("failed to open process handle: %w", err)
	}

	err = windows.AssignProcessToJobObject(j.handle, hProcess)
	if err != nil {
		_ = windows.CloseHandle(hProcess)
		return fmt.Errorf("failed to assign process to job object: %w", err)
	}
	j.assignedPID = cmd.Process.Pid
	j.procHandle = hProcess
	return nil
}

// ResumeProcess resumes a process that was spawned with CREATE_SUSPENDED
func (j *JobObject) ResumeProcess(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return fmt.Errorf("process has not started yet")
	}
	hProcess, err := windows.OpenProcess(
		windows.PROCESS_ALL_ACCESS,
		false,
		uint32(cmd.Process.Pid),
	)
	if err != nil {
		return fmt.Errorf("failed to open process handle for resume: %w", err)
	}
	defer windows.CloseHandle(hProcess)

	r, _, _ := procNtResume.Call(uintptr(hProcess))
	if r != 0 {
		return fmt.Errorf("NtResumeProcess failed with status: 0x%x", r)
	}
	return nil
}

func (j *JobObject) Terminate() (time.Duration, error) {
	latency, _, err := j.TerminateVerified()
	return latency, err
}

// TerminateVerified invokes TerminateJobObject and waits on handles/PIDs to confirm termination.
func (j *JobObject) TerminateVerified() (time.Duration, bool, error) {
	t0 := time.Now()
	err := windows.TerminateJobObject(j.handle, 1)
	confirmed := err == nil

	if j.procHandle != 0 {
		ev, waitErr := windows.WaitForSingleObject(j.procHandle, 250)
		confirmed = confirmed && waitErr == nil && ev == windows.WAIT_OBJECT_0
		_ = windows.CloseHandle(j.procHandle)
		j.procHandle = 0
	} else if j.assignedPID > 0 {
		deadline := time.Now().Add(250 * time.Millisecond)
		confirmed = false
		for time.Now().Before(deadline) {
			if !isOSProcessAlive(j.assignedPID) {
				confirmed = true
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	latency := time.Since(t0)
	_ = windows.CloseHandle(j.handle)
	return latency, confirmed, err
}

func PrepareProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_SUSPENDED,
	}
}
