//go:build unix

package tlsconfig

import (
	"os"
	"syscall"
)

// A file replaced by a FIFO between Stat and OpenFile must never wait for a writer.
const openFileFlags = os.O_RDONLY | syscall.O_NONBLOCK
