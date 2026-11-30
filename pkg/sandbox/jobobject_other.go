//go:build !windows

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
	t0 := time.Now()
	var err error
	if j.pgid > 0 {
		err = syscall.Kill(-j.pgid, syscall.SIGKILL)
	}
	latency := time.Since(t0)
	return latency, err
}

func PrepareProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}
