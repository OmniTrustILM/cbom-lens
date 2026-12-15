//go:build unix && !sensor_minimal

package main

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

func runDiscoveryScanProcess(cmd *exec.Cmd) error {
	// Scanner tools inherit this group, so cancellation reaches them too.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	return cmd.Run()
}

func enterDiscoveryScanJob() error { return nil }
