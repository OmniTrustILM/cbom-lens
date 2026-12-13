//go:build linux && (amd64 || arm64)

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

func offlinePrerequisite() string {
	noNewPrivileges, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	if os.Geteuid() == 0 || err != nil || noNewPrivileges != 1 {
		return "attempt tracing requires an unprivileged user with no-new-privileges enabled"
	}
	var caps [2]unix.CapUserData
	err = unix.Capget(&unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}, &caps[0])
	if err != nil || caps[0] != (unix.CapUserData{}) || caps[1] != (unix.CapUserData{}) {
		return "attempt tracing requires empty effective, permitted and inheritable capability sets"
	}
	const missing = "could not verify the isolated network interfaces"
	interfaces, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return missing
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return missing
	}
	defer func() { _ = unix.Close(fd) }()
	var loopback bool
	for line := range strings.SplitSeq(string(interfaces), "\n") {
		name, _, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		ifr, err := unix.NewIfreq(strings.TrimSpace(name))
		if err != nil || unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr) != nil {
			return missing
		}
		if ifr.Uint16()&unix.IFF_UP != 0 {
			return "attempt tracing requires an isolated network with all interfaces down"
		}
		loopback = loopback || ifr.Uint16()&unix.IFF_LOOPBACK != 0
	}
	if !loopback {
		return missing
	}
	return ""
}

func offlineHelper(args []string) (int, bool) {
	if len(args) == 0 {
		return 0, false
	}
	switch args[0] {
	case traceCommand:
		if len(args) < 4 || offlinePrerequisite() != "" {
			return 2, true
		}
		trace, err := traceLinux(args[2], args[3:])
		if err != nil || writeJSON(args[1], trace) != nil {
			return 2, true
		}
		return 0, true
	case probeParent:
		executable, err := os.Executable()
		if err == nil && exec.Command(executable, probeChild).Run() == nil {
			return 0, true
		}
		return 2, true
	case probeChild:
		if offlinePrerequisite() != "" {
			return 2, true
		}
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return 2, true
		}
		defer func() { _ = unix.Close(fd) }()
		if err := unix.Connect(fd, &unix.SockaddrInet4{Port: 9, Addr: [4]byte{192, 0, 2, 1}}); err == nil {
			return 2, true
		}
		return 0, true
	}
	return 0, false
}

func traceLinux(engineSocket string, args []string) (traceEnvelope, error) {
	// Linux binds the tracer relationship to the thread that started the child.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.SysProcAttr = &unix.SysProcAttr{Ptrace: true, Pdeathsig: unix.SIGKILL}
	if err := cmd.Start(); err != nil {
		return traceEnvelope{}, err
	}
	defer func() { _ = cmd.Process.Release() }()
	pid := cmd.Process.Pid
	var initial unix.WaitStatus
	if _, err := waitTraceTask(pid, &initial, 0); err != nil || !initial.Stopped() {
		return traceEnvelope{}, fmt.Errorf("could not establish the root trace stop")
	}
	const flags = unix.PTRACE_O_TRACESYSGOOD | unix.PTRACE_O_TRACEFORK | unix.PTRACE_O_TRACEVFORK |
		unix.PTRACE_O_TRACECLONE | unix.PTRACE_O_TRACEEXEC | unix.PTRACE_O_EXITKILL
	if err := unix.PtraceSetOptions(pid, flags); err != nil {
		_ = cmd.Process.Kill()
		return traceEnvelope{}, err
	}
	if err := unix.PtraceSyscall(pid, 0); err != nil {
		return traceEnvelope{}, err
	}
	return collectTrace(pid, engineSocket)
}

type traceSession struct {
	root         int
	engineSocket string
	observed     map[int]bool
	awaitingExit map[int]bool
	trace        traceEnvelope
}

func collectTrace(root int, engineSocket string) (traceEnvelope, error) {
	session := traceSession{
		root: root, engineSocket: engineSocket,
		observed: map[int]bool{root: true}, awaitingExit: make(map[int]bool),
	}
	for {
		var state unix.WaitStatus
		pid, err := waitTraceTask(-1, &state, unix.WALL)
		if errors.Is(err, unix.ECHILD) {
			break
		}
		if err != nil {
			return session.trace, err
		}
		if err := session.observe(pid, state); err != nil {
			return session.trace, err
		}
	}
	trace := session.trace
	if trace.Scanner.Exit == nil || len(session.observed) != 0 || len(session.awaitingExit) != 0 {
		return trace, fmt.Errorf("process-tree trace ended before all tasks completed")
	}
	trace.Attempts.Status = "passed"
	if trace.Attempts.Unexpected != 0 {
		trace.Attempts.Status = "failed"
		trace.Attempts.Reason = "process tree made unexpected connection or datagram attempts"
	}
	return trace, nil
}

func (s *traceSession) observe(pid int, state unix.WaitStatus) error {
	if state.Exited() || state.Signaled() {
		if s.awaitingExit[pid] {
			return fmt.Errorf("task exited during an observed attempt")
		}
		if pid == s.root {
			code := state.ExitStatus()
			s.trace.Scanner = processResult{State: "exited", Exit: &code}
		}
		delete(s.observed, pid)
		return nil
	}
	if !state.Stopped() {
		return fmt.Errorf("unexpected traced task wait status")
	}
	signal, err := s.signalToResume(pid, state)
	if err != nil {
		return err
	}
	s.observed[pid] = true
	return unix.PtraceSyscall(pid, int(signal))
}

func (s *traceSession) signalToResume(pid int, state unix.WaitStatus) (unix.Signal, error) {
	signal := state.StopSignal()
	switch {
	case signal == unix.SIGTRAP|0x80:
		return 0, readSyscall(pid, s.engineSocket, s.awaitingExit, &s.trace.Attempts)
	case state.TrapCause() > 0:
		switch state.TrapCause() {
		case unix.PTRACE_EVENT_FORK, unix.PTRACE_EVENT_VFORK, unix.PTRACE_EVENT_CLONE:
			s.trace.Attempts.DescendantTasks++
		}
		return 0, nil
	case !s.observed[pid] && signal == unix.SIGSTOP:
		// Linux auto-attaches descendants at their first stop.
		return 0, nil
	default:
		return signal, nil
	}
}

func waitTraceTask(pid int, state *unix.WaitStatus, options int) (int, error) {
	for {
		got, err := unix.Wait4(pid, state, options, nil)
		if !errors.Is(err, unix.EINTR) {
			return got, err
		}
	}
}

func readSyscall(pid int, engineSocket string, pending map[int]bool, result *offlineAttemptResult) error {
	// struct ptrace_syscall_info has a 24-byte header. Entry data contains
	// the syscall number and six arguments; exit data starts with rval.
	var info [88]byte
	read, _, errno := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_GET_SYSCALL_INFO, uintptr(pid),
		uintptr(len(info)), uintptr(unsafe.Pointer(&info[0])), 0, 0)
	if errno != 0 || read < 32 {
		return fmt.Errorf("could not read traced syscall metadata")
	}
	arch := binary.NativeEndian.Uint32(info[4:8])
	if (runtime.GOARCH == "amd64" && arch != unix.AUDIT_ARCH_X86_64) ||
		(runtime.GOARCH == "arm64" && arch != unix.AUDIT_ARCH_AARCH64) {
		return fmt.Errorf("unsupported trace syscall ABI")
	}
	value := binary.NativeEndian.Uint64(info[24:32])
	switch info[0] {
	case 1: // PTRACE_SYSCALL_INFO_ENTRY
		if read < 80 || (runtime.GOARCH == "amd64" && value&0x40000000 != 0) {
			return fmt.Errorf("incomplete or unsupported syscall entry metadata")
		}
		return countSyscallEntry(pid, engineSocket, pending, result, value, info[:])
	case 2: // PTRACE_SYSCALL_INFO_EXIT
		return countSyscallExit(pid, pending, result, read, info[32])
	default:
		return fmt.Errorf("unknown syscall stop in trace")
	}
}

func countSyscallExit(pid int, pending map[int]bool, result *offlineAttemptResult, size uintptr, isError byte) error {
	if !pending[pid] {
		return nil
	}
	if size < 33 {
		return fmt.Errorf("incomplete syscall exit metadata")
	}
	if isError != 0 {
		result.FailedAttempts++
	}
	delete(pending, pid)
	return nil
}

func countSyscallEntry(pid int, engineSocket string, pending map[int]bool, result *offlineAttemptResult, number uint64, info []byte) error {
	switch number {
	case unix.SYS_CONNECT, unix.SYS_SENDTO, unix.SYS_SENDMSG, unix.SYS_SENDMMSG:
		result.Attempts++
		pending[pid] = true
		if number == unix.SYS_CONNECT && isEngineConnection(pid, engineSocket,
			binary.NativeEndian.Uint64(info[40:48]), binary.NativeEndian.Uint64(info[48:56])) {
			result.EngineAttempts++
		} else {
			result.Unexpected++
		}
	case unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER:
		return fmt.Errorf("attempt tracing could not account for io_uring operations")
	}
	return nil
}

func isEngineConnection(pid int, socket string, address, size uint64) bool {
	if socket == "" {
		return false
	}
	// Read only the sockaddr family and expected path span. Payload buffers
	// and other syscall arguments are never read from the tracee's memory.
	expected := append([]byte(socket), 0)
	if size < uint64(2+len(expected)) {
		return false
	}
	actual := make([]byte, 2+len(expected))
	n, err := unix.PtracePeekData(pid, uintptr(address), actual)
	return err == nil && n == len(actual) && binary.NativeEndian.Uint16(actual[:2]) == unix.AF_UNIX &&
		bytes.Equal(actual[2:], expected)
}
