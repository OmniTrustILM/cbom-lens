package main

import (
	"os"
	"syscall"
)

func benchmarkPeakRSS(state *os.ProcessState) (*int64, string) {
	usage, ok := state.SysUsage().(*syscall.Rusage)
	if !ok || usage == nil || usage.Maxrss <= 0 {
		return nil, "Darwin process peak RSS was unavailable"
	}
	// Darwin reports the direct child's ru_maxrss in bytes.
	return &usage.Maxrss, ""
}
