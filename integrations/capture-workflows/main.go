package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const usage = "Usage: cbom-lens-capture --format capture|zeek --input FILE --listener tcp://IP:PORT --side client-facing|backend --output FILE [--version 1.6|1.7] [--cbom-lens PATH]"

const (
	sourceCoverage = "cbom-lens:scan:coverage:v1"
	inputVariable  = "CBOM_LENS_CAPTURE_INPUT"
	pathVariable   = "CBOM_LENS_CAPTURE_PATH"
)

type options struct {
	format, input, listener, side, output, version, lens string
}

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}

func run(args []string, diagnostic io.Writer) int {
	var opt options
	flags := flag.NewFlagSet("cbom-lens-capture", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&opt.format, "format", "", "completed input format")
	flags.StringVar(&opt.input, "input", "", "completed input file")
	flags.StringVar(&opt.listener, "listener", "", "listener address and port")
	flags.StringVar(&opt.side, "side", "", "observed TLS side")
	flags.StringVar(&opt.output, "output", "", "new CBOM destination file")
	flags.StringVar(&opt.version, "version", "1.7", "CycloneDX version")
	flags.StringVar(&opt.lens, "cbom-lens", "cbom-lens", "CBOM Lens executable")
	err := flags.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		_, _ = fmt.Fprintln(diagnostic, usage)
		return 0
	}
	if err != nil || flags.NArg() != 0 || opt.input == "" || opt.listener == "" || opt.output == "" ||
		(opt.format != "capture" && opt.format != "zeek") ||
		(opt.side != "client-facing" && opt.side != "backend") ||
		(opt.version != "1.6" && opt.version != "1.7") {
		_, _ = fmt.Fprintln(diagnostic, usage)
		return 2
	}
	warning, err := generateCBOM(opt)
	if err != nil {
		_, _ = fmt.Fprintln(diagnostic, err)
		return 1
	}
	if warning != "" {
		_, _ = fmt.Fprintln(diagnostic, warning)
	}
	return 0
}

func generateCBOM(opt options) (string, error) {
	host, tcp := strings.CutPrefix(opt.listener, "tcp://")
	listener, err := netip.ParseAddrPort(host)
	if !tcp || err != nil || listener.Port() == 0 || listener.Addr().Zone() != "" {
		return "", errors.New("listener must be tcp://IP:PORT, with brackets around an IPv6 address")
	}
	input, err := filepath.Abs(opt.input)
	if err != nil {
		return "", errors.New("cannot resolve the completed input file")
	}
	info, err := os.Stat(input)
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("completed input must be an accessible regular file")
	}
	if _, err := os.Lstat(opt.output); !errors.Is(err, os.ErrNotExist) {
		return "", errors.New("CBOM destination is in use or inaccessible. Choose a new file")
	}

	lens, err := exec.LookPath(opt.lens)
	if err != nil {
		return "", errors.New("cannot find CBOM Lens. Set --cbom-lens to the installed executable")
	}
	pending, err := os.CreateTemp(filepath.Dir(opt.output), ".cbom-lens-*")
	if err != nil {
		return "", errors.New("cannot create output in the CBOM destination directory")
	}
	defer func() {
		_ = pending.Close()
		_ = os.Remove(pending.Name())
	}()

	cmd := exec.Command(lens, "run", "--config", "-")
	cmd.Stdout = pending
	cmd.Stderr = io.Discard
	// Lens expands environment variables when reading both the run config and the
	// scan config. Expand one reference at each stage to keep the actual path literal.
	cmd.Env = append(withoutConfigOverride(cmd.Environ()), inputVariable+"=${"+pathVariable+"}", pathVariable+"="+input)
	cfg := map[string]any{
		"version": 0,
		"service": map[string]string{"mode": "manual"},
		"tls_records": map[string]string{
			"path": "${" + inputVariable + "}", "format": opt.format, "listener": opt.listener, "side": opt.side,
		},
		"cbom": map[string]string{"version": opt.version},
	}
	var config bytes.Buffer
	if err := json.NewEncoder(&config).Encode(cfg); err != nil {
		return "", errors.New("cannot prepare the offline scan configuration")
	}
	cmd.Stdin = &config
	if err := cmd.Run(); err != nil {
		return "", errors.New("CBOM Lens could not run the offline import. Check the file format and TCP listener")
	}

	if _, err := pending.Seek(0, io.SeekStart); err != nil {
		return "", errors.New("cannot read the generated CBOM")
	}
	outcome, hasObservations, err := inspectCBOM(pending, opt.version)
	if err != nil {
		return "", err
	}
	if outcome == "failed" {
		return "", errors.New("CBOM Lens could not inspect the input. Check that the selected format matches a usable capture or Zeek JSON log")
	}
	if err := pending.Close(); err != nil {
		return "", errors.New("cannot finish writing the generated CBOM")
	}
	// The temporary file is in the destination directory. Linking publishes it
	// atomically without overwriting an input or a concurrent job's output.
	if err := os.Link(pending.Name(), opt.output); err != nil {
		return "", errors.New("cannot publish the CBOM. Choose a new destination on a filesystem that supports hard links")
	}
	switch {
	case !hasObservations:
		return "CBOM written with no matching TLS observations.", nil
	case outcome == "partial":
		return "CBOM written with partial coverage. Some input could not be inspected.", nil
	default:
		return "", nil
	}
}

func withoutConfigOverride(env []string) []string {
	var clean []string
	for _, entry := range env {
		key, _, _ := strings.Cut(entry, "=")
		if !strings.EqualFold(key, "CBOMLENSCONFIG") {
			clean = append(clean, entry)
		}
	}
	return clean
}

func inspectCBOM(r io.Reader, version string) (string, bool, error) {
	var document struct {
		Format   string            `json:"bomFormat"`
		Version  string            `json:"specVersion"`
		Services []json.RawMessage `json:"services"`
		Metadata struct {
			Properties []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"properties"`
		} `json:"metadata"`
	}
	decoder := json.NewDecoder(r)
	if err := decoder.Decode(&document); err != nil || document.Format != "CycloneDX" || document.Version != version {
		return "", false, errors.New("CBOM Lens did not produce the requested CycloneDX document")
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return "", false, errors.New("CBOM Lens produced unexpected data after the CycloneDX document")
	}
	for _, property := range document.Metadata.Properties {
		if property.Name != sourceCoverage {
			continue
		}
		var coverage struct {
			Sources []struct {
				Kind    string `json:"kind"`
				Outcome string `json:"outcome"`
			} `json:"sources"`
		}
		if err := json.Unmarshal([]byte(property.Value), &coverage); err != nil ||
			len(coverage.Sources) != 1 || coverage.Sources[0].Kind != "observation" {
			break
		}
		switch outcome := coverage.Sources[0].Outcome; outcome {
		case "complete", "excluded", "unknown", "partial", "failed":
			// A records-only scan creates TLS services only from observations.
			return outcome, len(document.Services) > 0, nil
		}
		break
	}
	return "", false, errors.New("CBOM Lens did not report recognizable offline source coverage")
}
