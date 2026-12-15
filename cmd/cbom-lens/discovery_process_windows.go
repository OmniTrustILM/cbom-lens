//go:build windows && !sensor_minimal

package main

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const discoveryJobHandleEnv = "CBOM_LENS_DISCOVERY_JOB_HANDLE"

func runDiscoveryScanProcess(cmd *exec.Cmd) error {
	attributes := windows.SecurityAttributes{InheritHandle: 1}
	attributes.Length = uint32(unsafe.Sizeof(attributes))
	job, err := windows.CreateJobObject(&attributes, nil)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(job) }()

	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		return err
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(job)}}
	cmd.Env = append(cmd.Environ(), discoveryJobHandleEnv+"="+strconv.FormatUint(uint64(job), 10))
	cmd.Cancel = func() error {
		// Kill a child still starting, as well as anything that joined its job.
		err := cmd.Process.Kill()
		if errors.Is(err, os.ErrProcessDone) {
			err = nil
		}
		return errors.Join(err, windows.TerminateJobObject(job, 1))
	}
	return cmd.Run()
}

func enterDiscoveryScanJob() error {
	raw, ok := os.LookupEnv(discoveryJobHandleEnv)
	if !ok {
		return nil
	}
	value, err := strconv.ParseUint(raw, 10, strconv.IntSize)
	if err != nil {
		return err
	}
	job := windows.Handle(value)
	defer func() { _ = windows.CloseHandle(job) }()
	if err := os.Unsetenv(discoveryJobHandleEnv); err != nil {
		return err
	}
	// Join before the scanner reads configuration or starts tools. The child
	// closes its handle so the parent owns the job for the rest of the scan.
	return windows.AssignProcessToJobObject(job, windows.CurrentProcess())
}
