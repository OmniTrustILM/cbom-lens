//go:build darwin || linux

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestRunLensCancellationStopsWorker(t *testing.T) {
	dir := t.TempDir()
	workerInput := filepath.Join(dir, "worker-input")
	require.NoError(t, unix.Mkfifo(workerInput, 0600))

	lens := filepath.Join(dir, "lens")
	script := `#!/bin/sh
(IFS= read -r message < worker-input) </dev/null >/dev/null 2>&1 &
wait "$!"
`
	require.NoError(t, os.WriteFile(lens, []byte(script), 0700))

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	finished := make(chan error, 1)
	go func() {
		_, err := runLens(ctx, dir, options{lens: lens, version: "1.7"})
		finished <- err
	}()

	// Opening the FIFO's writer proves the child is trying to read from it.
	// Keep the writer open so the child sees neither data nor EOF during cancellation.
	var writer int
	require.Eventually(t, func() bool {
		fd, err := unix.Open(workerInput, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return false
		}
		writer = fd
		return true
	}, 5*time.Second, 10*time.Millisecond, "Lens worker did not open the FIFO")
	defer func() { _ = unix.Close(writer) }()

	cancel()
	select {
	case err := <-finished:
		require.EqualError(t, err, "CBOM Lens failed to generate the offline F5 CBOM")
	case <-time.After(5 * time.Second):
		t.Fatal("canceled Lens scan did not return")
	}

	require.Eventually(t, func() bool {
		fd, err := unix.Open(workerInput, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err == nil {
			_ = unix.Close(fd)
		}
		return errors.Is(err, unix.ENXIO)
	}, time.Second, 10*time.Millisecond, "Lens worker is still waiting for input after cancellation")
}
