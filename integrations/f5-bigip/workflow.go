//go:build darwin || linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/integrations/f5-bigip/internal/f5"
	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"golang.org/x/sys/unix"
)

const (
	snapshotName = "observations.json"
	maxCBOMBytes = 4 << 20
	scanTimeout  = time.Minute
)

func updateCBOM(ctx context.Context, opt options) (string, error) {
	if err := os.MkdirAll(opt.stateDir, 0700); err != nil {
		return "", errors.New("cannot create the F5 workflow state directory")
	}
	state, err := os.Lstat(opt.stateDir)
	if err != nil || !state.IsDir() || state.Mode().Perm()&0077 != 0 {
		return "", errors.New("F5 workflow state must be a private directory")
	}
	base := filepath.Join(opt.stateDir, string(opt.appliance.Alias))
	lock, err := os.OpenFile(base+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return "", errors.New("cannot open the F5 workflow lock")
	}
	defer func() { _ = lock.Close() }()
	switch err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); {
	case errors.Is(err, unix.EWOULDBLOCK):
		return "coalesced", nil
	case err != nil:
		return "", errors.New("cannot acquire the F5 workflow lock")
	}

	snapshot, err := f5.Collect(ctx, opt.appliance)
	if err != nil {
		return "", fmt.Errorf("F5 collection failed: %w", err)
	}
	claim, err := snapshotClaim(snapshot)
	if err != nil {
		return "", errors.New("cannot prepare the collected F5 evidence")
	}
	spec := cdx.SpecVersion1_7
	if opt.version == "1.6" {
		spec = cdx.SpecVersion1_6
	}
	validator, err := bom.NewValidator(spec)
	if err != nil {
		return "", errors.New("cannot prepare the requested CycloneDX schema")
	}
	path := base + ".cbom.json"
	if prior := readCBOM(path); matchingCBOM(prior, claim, validator) {
		return "unchanged", nil
	}

	staging, err := os.MkdirTemp(opt.stateDir, ".f5-")
	if err != nil {
		return "", errors.New("cannot create a temporary F5 workspace")
	}
	defer func() { _ = os.RemoveAll(staging) }()
	if err := os.WriteFile(filepath.Join(staging, snapshotName), snapshot, 0600); err != nil {
		return "", errors.New("cannot stage the F5 observation file")
	}
	document, err := runLens(ctx, staging, opt)
	if err != nil {
		return "", err
	}
	if !matchingCBOM(document, claim, validator) {
		return "", errors.New("CBOM Lens returned an invalid CycloneDX document or different F5 evidence")
	}
	pending := filepath.Join(staging, "pending.cbom.json")
	if err := os.WriteFile(pending, document, 0600); err != nil {
		return "", errors.New("cannot stage the generated CBOM")
	}
	if ctx.Err() != nil {
		return "", errors.New("F5 workflow was interrupted before publication")
	}
	if err := os.Rename(pending, path); err != nil {
		return "", errors.New("cannot replace the local F5 CBOM")
	}
	return "updated", nil
}

func snapshotClaim(data []byte) (string, error) {
	// The importer projects the same v1 envelope fields without the version member.
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		return "", err
	}
	delete(members, "version")
	claim, err := json.Marshal(members)
	return string(claim), err
}

func readCBOM(path string) []byte {
	stat, err := os.Lstat(path)
	if err != nil || !stat.Mode().IsRegular() || stat.Size() > maxCBOMBytes {
		return nil
	}
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxCBOMBytes+1))
	if err != nil || len(data) > maxCBOMBytes {
		return nil
	}
	return data
}

func matchingCBOM(data []byte, claim string, validator bom.Validator) bool {
	var document struct {
		Metadata struct {
			Properties []cdx.Property `json:"properties"`
		} `json:"metadata"`
	}
	if json.Unmarshal(data, &document) != nil {
		return false
	}
	matches := 0
	for _, property := range document.Metadata.Properties {
		if property.Name != model.ExternalObservationTLSConfigurationProperty {
			continue
		}
		if property.Value != claim {
			return false
		}
		matches++
	}
	return matches == 1 && validator.ValidateBytes(data) == nil
}

func runLens(ctx context.Context, staging string, opt options) ([]byte, error) {
	lens, err := exec.LookPath(opt.lens)
	if err != nil {
		return nil, errors.New("cannot find the CBOM Lens executable")
	}
	lens, err = filepath.Abs(lens)
	if err != nil {
		return nil, errors.New("cannot resolve the CBOM Lens executable")
	}
	ctx, cancel := context.WithTimeout(ctx, scanTimeout)
	defer cancel()

	settings := fmt.Sprintf("service:\n  mode: manual\nexternal_observations:\n  paths: [%s]\ncbom:\n  version: %q\n", snapshotName, opt.version)
	var output cbomOutput
	cmd := exec.CommandContext(ctx, lens, "run", "--config", "-")
	// Lens workers inherit the process group created for this invocation.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Cancel = func() error {
		err := unix.Kill(-cmd.Process.Pid, unix.SIGKILL)
		if errors.Is(err, unix.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.Dir = staging
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	for _, name := range []string{"HOME", "XDG_CONFIG_HOME"} {
		if value, ok := os.LookupEnv(name); ok {
			cmd.Env = append(cmd.Env, name+"="+value)
		}
	}
	cmd.Stdin = strings.NewReader(settings)
	cmd.Stdout = &output
	cmd.Stderr = io.Discard
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil {
		return nil, errors.New("CBOM Lens failed to generate the offline F5 CBOM")
	}
	return output.buffer.Bytes(), nil
}

type cbomOutput struct {
	buffer bytes.Buffer
}

func (out *cbomOutput) Write(data []byte) (int, error) {
	if len(data) > maxCBOMBytes-out.buffer.Len() {
		return 0, errors.New("CBOM exceeds the output size limit")
	}
	return out.buffer.Write(data)
}
