package main

import (
	"bytes"
	"context"
	"debug/buildinfo"
	"fmt"
	gobuild "go/build"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type processResult struct {
	State string `json:"state"`
	Exit  *int   `json:"exitCode,omitempty"`
}

func (p processResult) succeeded() bool {
	return p.State == "exited" && p.Exit != nil && *p.Exit == 0
}

type scannerCapture struct {
	stdout, stderr bytes.Buffer
}

func execute(cmd *exec.Cmd, ctx context.Context, stdoutPath, stderrPath string) processResult {
	return executeMeasured(cmd, ctx, stdoutPath, stderrPath, nil)
}

func executeMeasured(cmd *exec.Cmd, ctx context.Context, stdoutPath, stderrPath string, measurement *benchmarkMeasurement) processResult {
	stdout, err := os.Create(stdoutPath)
	if err != nil {
		return processResult{State: "output-error"}
	}
	defer func() { _ = stdout.Close() }()
	stderr := stdout
	if stderrPath != "" {
		stderr, err = os.Create(stderrPath)
		if err != nil {
			return processResult{State: "output-error"}
		}
		defer func() { _ = stderr.Close() }()
	}
	result := executeCommand(cmd, ctx, stdout, stderr, measurement)
	if measurement != nil && cmd.ProcessState != nil {
		if info, err := stdout.Stat(); err == nil {
			measurement.BOMBytes = new(info.Size())
		}
	}
	return result
}

func executeCommand(cmd *exec.Cmd, ctx context.Context, stdout, stderr io.Writer, measurement *benchmarkMeasurement) processResult {
	cmd.Stdout, cmd.Stderr = stdout, stderr
	var start time.Time
	if measurement != nil {
		start = time.Now()
	}
	err := cmd.Run()
	if measurement != nil && cmd.ProcessState != nil {
		measurement.WallNanoseconds = new(time.Since(start).Nanoseconds())
		measurement.PeakRSSBytes, measurement.Reason = benchmarkPeakRSS(cmd.ProcessState)
	}
	if cmd.ProcessState != nil {
		exit := cmd.ProcessState.ExitCode()
		state := "exited"
		if ctx.Err() != nil && err != nil {
			state = "timed-out"
		}
		return processResult{state, &exit}
	}
	return processResult{State: "failed-to-start"}
}

func scannerEnv(coverDir string) []string {
	env := []string{"CBOMLENSCONFIG=-", "GOTELEMETRY=off"}
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		switch strings.ToUpper(name) {
		case "PATH", "TMP", "TEMP", "TMPDIR", "SYSTEMROOT", "WINDIR",
			"HOME", "XDG_CONFIG_HOME", "APPDATA", "USERPROFILE":
			env = append(env, entry)
		}
	}
	if coverDir != "" {
		env = append(env, "GOCOVERDIR="+coverDir)
	}
	return env
}

func build(repo, pkg, executable, log string, cover bool) processResult {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	args := []string{"build", "-mod=readonly", "-buildvcs=true", "-trimpath"}
	if cover {
		args = append(args, "-cover")
	}
	goCommand := "go"
	if root := gobuild.Default.GOROOT; root != "" {
		candidate := executablePath(filepath.Join(root, "bin"), "go")
		if _, err := os.Stat(candidate); err == nil {
			goCommand = candidate
		}
	}
	cmd := exec.CommandContext(ctx, goCommand, append(args, "-o", executable, pkg)...)
	cmd.Dir = repo
	cmd.Env = append(cmd.Environ(), "GOPROXY=off", "GOSUMDB=off", "GOVCS=*:off",
		"GONOPROXY=none", "GOTOOLCHAIN=local", "GOTELEMETRY=off", "GOWORK=off", "GOFLAGS=",
		"GOOS="+runtime.GOOS, "GOARCH="+runtime.GOARCH)
	return execute(cmd, ctx, log, "")
}

type provenance struct {
	Revision string `json:"revision"`
	Dirty    bool   `json:"dirty"`
}

type scannerBuild struct {
	provenance
	Toolchain string `json:"toolchain"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
}

func readScannerBuild(executable string) (scannerBuild, error) {
	info, err := buildinfo.ReadFile(executable)
	if err != nil {
		return scannerBuild{}, fmt.Errorf("read scanner build settings")
	}
	settings := make(map[string]string, len(info.Settings))
	for _, entry := range info.Settings {
		settings[entry.Key] = entry.Value
	}
	if settings["vcs.revision"] == "" || settings["vcs.modified"] == "" || settings["GOOS"] == "" || settings["GOARCH"] == "" {
		return scannerBuild{}, fmt.Errorf("scanner build settings are incomplete")
	}
	return scannerBuild{
		provenance{settings["vcs.revision"], settings["vcs.modified"] == "true"},
		info.GoVersion, settings["GOOS"], settings["GOARCH"],
	}, nil
}

func corpusProvenance(repo string) (provenance, error) {
	gitPath, err := exec.LookPath("git")
	if err != nil || !filepath.IsAbs(gitPath) {
		return provenance{}, fmt.Errorf("locate Git executable for corpus provenance")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	revision := exec.CommandContext(ctx, gitPath, "rev-parse", "HEAD")
	revision.Dir = repo
	head, err := revision.Output()
	if err != nil {
		return provenance{}, fmt.Errorf("read corpus revision")
	}
	status := exec.CommandContext(ctx, gitPath, "status", "--porcelain=v1", "--untracked-files=normal", "--", corpusDir)
	status.Dir = repo
	dirty, err := status.Output()
	if err != nil {
		return provenance{}, fmt.Errorf("read corpus worktree state")
	}
	return provenance{strings.TrimSpace(string(head)), len(dirty) != 0}, nil
}
