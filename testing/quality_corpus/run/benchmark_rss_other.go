//go:build !darwin

package main

import "os"

func benchmarkPeakRSS(_ *os.ProcessState) (*int64, string) {
	return nil, "process peak RSS collector is unavailable on this operating system"
}
