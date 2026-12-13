package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	passiveFilesystem = "passive-filesystem"
	passiveImage      = "passive-image"
	passiveRegistry   = "passive-registry"
	traceCommand      = "__offline_trace"
	probeParent       = "__offline_probe_parent"
	probeChild        = "__offline_probe_child"
)

func passiveOptions(conf string) string {
	return strings.Replace(conf, "\nports:\n  enabled: false\n", "\n", 1)
}

func isPassive(profile string) bool {
	return profile == passiveFilesystem || profile == passiveImage || profile == passiveRegistry
}

type offlineAttemptResult struct {
	Status          string `json:"status"`
	Reason          string `json:"reason,omitempty"`
	Attempts        int    `json:"attempts"`
	FailedAttempts  int    `json:"failedAttempts"`
	EngineAttempts  int    `json:"engineAttempts"`
	Unexpected      int    `json:"unexpectedAttempts"`
	DescendantTasks int    `json:"descendantTasks"`
}

func (r *offlineAttemptResult) exitCode() int {
	if r == nil || r.Status == "passed" {
		return 0
	}
	if r.Status == "failed" {
		return 1
	}
	return 2
}

type offlineTracer struct {
	executable string
	socket     string
}

type traceEnvelope struct {
	Attempts offlineAttemptResult `json:"trace"`
	Scanner  processResult        `json:"process"`
}

func configureOffline(r *runResult, out, engineSocket string) {
	status := offlineAttemptResult{Status: "unverified"}
	var tracer *offlineTracer
	if reason := offlinePrerequisite(); reason != "" {
		status.Reason = reason
	} else if executable, err := os.Executable(); err != nil {
		status.Reason = "could not locate the corpus process-tree tracer"
	} else {
		probe := &offlineTracer{executable: executable}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		path := filepath.Join(out, "offline-calibration.json")
		cmd := probe.command(ctx, path, executable, probeParent)
		cmd.Env = scannerEnv("")
		process := execute(cmd, ctx, filepath.Join(out, "offline-calibration.log"), "")
		cancel()
		child, calibrated := readOfflineTrace(path, process)
		if child.succeeded() && calibrated.Status == "failed" && calibrated.Attempts == 1 &&
			calibrated.FailedAttempts == 1 && calibrated.Unexpected == 1 && calibrated.DescendantTasks > 0 {
			status.Status, status.Reason = incomplete, "scanner attempt trace did not complete"
			tracer = &offlineTracer{executable: executable, socket: engineSocket}
		} else {
			status.Reason = "isolated process-tree tracer did not capture the failed descendant calibration attempt"
		}
	}
	for i := range r.Runs {
		attempts := status
		r.Runs[i].OfflineAttempts = &attempts
		r.Runs[i].offlineTracer = tracer
	}
}

func (t *offlineTracer) command(ctx context.Context, path, executable string, args ...string) *exec.Cmd {
	header := []string{traceCommand, path, t.socket, executable}
	return exec.CommandContext(ctx, t.executable, append(header, args...)...)
}

func scannerCommand(ctx context.Context, r *versionResult, scanner, out string) (*exec.Cmd, string) {
	args := []string{"run", "--config", "-"}
	if r.offlineTracer == nil {
		return exec.CommandContext(ctx, scanner, args...), ""
	}
	path := filepath.Join(out, r.Version+".offline-attempts.json")
	return r.offlineTracer.command(ctx, path, scanner, args...), path
}

func readOfflineTrace(path string, helper processResult) (processResult, *offlineAttemptResult) {
	var trace traceEnvelope
	if raw, err := os.ReadFile(path); helper.succeeded() && err == nil && json.Unmarshal(raw, &trace) == nil &&
		(trace.Attempts.Status == "passed" || trace.Attempts.Status == "failed") {
		return trace.Scanner, &trace.Attempts
	}
	return processResult{State: "offline-trace-error"}, &offlineAttemptResult{
		Status: incomplete, Reason: "process-tree tracing did not complete after calibration",
	}
}
