//go:build linux && (amd64 || arm64)

package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestTraceSyscallAccounting(t *testing.T) {
	const pid = 123
	for _, tc := range []struct {
		name      string
		number    uint64
		exitError byte
		want      offlineAttemptResult
	}{
		{"connect failure", unix.SYS_CONNECT, 1, offlineAttemptResult{Attempts: 1, Unexpected: 1, FailedAttempts: 1}},
		{"sendto success", unix.SYS_SENDTO, 0, offlineAttemptResult{Attempts: 1, Unexpected: 1}},
		{"sendmsg failure", unix.SYS_SENDMSG, 1, offlineAttemptResult{Attempts: 1, Unexpected: 1, FailedAttempts: 1}},
		{"sendmmsg success", unix.SYS_SENDMMSG, 0, offlineAttemptResult{Attempts: 1, Unexpected: 1}},
		{"unrelated syscall failure", unix.SYS_GETPID, 1, offlineAttemptResult{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pending := make(map[int]bool)
			var attempts offlineAttemptResult
			var entry [88]byte
			if err := countSyscallEntry(pid, "", pending, &attempts, tc.number, entry[:]); err != nil {
				t.Fatal(err)
			}
			if got := pending[pid]; got != (tc.want.Attempts == 1) {
				t.Fatalf("entry pending = %t with %d attempts expected", got, tc.want.Attempts)
			}
			if err := countSyscallExit(pid, pending, &attempts, 33, tc.exitError); err != nil {
				t.Fatal(err)
			}
			if attempts != tc.want || len(pending) != 0 {
				t.Fatalf("trace attempts = %+v, pending = %v; want %+v and no pending tasks", attempts, pending, tc.want)
			}
		})
	}
}

func TestTraceRejectsIOUring(t *testing.T) {
	for _, number := range []uint64{unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER} {
		pending := make(map[int]bool)
		var attempts offlineAttemptResult
		if err := countSyscallEntry(123, "", pending, &attempts, number, nil); err == nil {
			t.Errorf("io_uring syscall %d did not fail the trace", number)
		}
		if attempts != (offlineAttemptResult{}) || len(pending) != 0 {
			t.Errorf("io_uring syscall %d was counted as %+v, pending = %v", number, attempts, pending)
		}
	}
}

func TestTraceExactEngineSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "engine.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	t.Setenv("CBOM_CORPUS_TEST_ENGINE_SOCKET", path)

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	trace, err := traceLinux(path, []string{executable, "-test.run=^TestTraceEngineSocketChild$", "-test.timeout=15s"})
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
		t.Skipf("kernel denies child process tracing: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	got := trace.Attempts
	if !trace.Scanner.succeeded() || got.Status != "failed" || got.Attempts != 2 ||
		got.EngineAttempts != 1 || got.Unexpected != 1 || got.FailedAttempts != 1 {
		t.Fatalf("trace = %+v; want one permitted connection and one failed unexpected connection", trace)
	}
}

func TestTraceEngineSocketChild(t *testing.T) {
	path := os.Getenv("CBOM_CORPUS_TEST_ENGINE_SOCKET")
	if path == "" {
		t.Skip("only run as the traced engine socket child")
	}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	if err := unix.Connect(fd, &unix.SockaddrUnix{Name: path}); err != nil {
		t.Fatalf("connect to synthetic engine socket: %v", err)
	}

	otherFD, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(otherFD) }()
	if err := unix.Connect(otherFD, &unix.SockaddrUnix{Name: path + ".other"}); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("connect to adjacent nonexistent socket = %v, want ENOENT", err)
	}
}
