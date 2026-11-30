//go:build linux

package sandbox

import (
	"fmt"
	"os/exec"
	"syscall"
	"time"
)

type JobObject struct {
	pgid int
}

func CreateJobSandbox() (*JobObject, error) {
	return &JobObject{}, nil
}

func (j *JobObject) AssignProcess(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return fmt.Errorf("process has not started yet")
	}
	j.pgid = cmd.Process.Pid
	return nil
}

func (j *JobObject) ResumeProcess(cmd *exec.Cmd) error {
	return nil
}

func (j *JobObject) Terminate() (time.Duration, error) {
	latency, _, err := j.TerminateVerified()
	return latency, err
}

func (j *JobObject) TerminateVerified() (time.Duration, bool, error) {
	t0 := time.Now()
	var err error
	confirmed := true
	if j.pgid > 0 {
		err = syscall.Kill(-j.pgid, syscall.SIGKILL)
		confirmed = false
		deadline := time.Now().Add(250 * time.Millisecond)
		for time.Now().Before(deadline) {
			if !isOSProcessAlive(j.pgid) {
				confirmed = true
				break
			}
			time.Sleep(1 * time.Millisecond)
		}
	}
	latency := time.Since(t0)
	return latency, confirmed, err
}

// PrepareProcess configures process-group isolation and Pdeathsig so child dies if parent terminates.
func PrepareProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid:   true,
		Pdeathsig: syscall.SIGKILL,
	}
}
