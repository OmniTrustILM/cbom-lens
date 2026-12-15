//go:build !unix && !windows && !sensor_minimal

package main

import "os/exec"

func runDiscoveryScanProcess(cmd *exec.Cmd) error { return cmd.Run() }

func enterDiscoveryScanJob() error { return nil }
