//go:build unix && !sensor_minimal

package main

import (
	"os"
	"syscall"
)

// A file replaced by a FIFO between Stat and OpenFile must never wait for a writer.
const regularScanOpenFlags = os.O_RDONLY | syscall.O_NONBLOCK
