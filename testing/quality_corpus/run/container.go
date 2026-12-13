package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/moby/moby/client"
)

const (
	containerProfile           = "container-image"
	containerSource            = 2
	containerName              = "corpus-image"
	containerReferenceLocation = "container://corpus-image/phase6-v1/certificate.p7b"
)

type containerSpec struct {
	Version        int    `json:"version"`
	Reference      string `json:"reference"`
	Architecture   string `json:"architecture"`
	ImagePath      string `json:"imagePath"`
	Fixture        string `json:"fixture"`
	FixtureSHA256  string `json:"fixtureSha256"`
	RecipeSHA256   string `json:"recipeSha256"`
	LayerDiffID    string `json:"layerDiffId"`
	ImageID        string `json:"imageId"`
	ManifestDigest string `json:"manifestDigest"`
	ArchiveSHA256  string `json:"archiveSha256"`
}

const containerConfig = `version: 0
service:
  mode: manual
  log: stderr
filesystem:
  enabled: false
containers:
  enabled: true
  config:
    - name: %s
      type: docker
      host: %s
      images: [%s]
ports:
  enabled: false
registry:
  enabled: false
cbom:
  version: "%s"
  extensions: []
`

func readContainerSpec(truthPath string) (containerSpec, fixtureSet, error) {
	var spec containerSpec
	fixtures, err := loadFixtures(truthPath, "")
	if err != nil {
		return spec, fixtures, err
	}
	verified := make(map[string]string, len(fixtures.checksums))
	for _, expected := range fixtures.checksums {
		data, err := os.ReadFile(filepath.Join(filepath.Dir(truthPath), expected.Path))
		if err != nil || digest(data) != expected.SHA256 {
			return spec, fixtures, fmt.Errorf("container fixture %s is unreadable or has changed", expected.Path)
		}
		if expected.Path == "image.json" && json.Unmarshal(data, &spec) != nil {
			return spec, fixtures, fmt.Errorf("decode container image specification")
		}
		verified[expected.Path] = expected.SHA256
	}
	tag, err := name.NewTag(spec.Reference, name.StrictValidation)
	if err != nil || tag.RegistryStr() != "localhost" || spec.Version != 1 || spec.Architecture == "" ||
		!filepath.IsLocal(spec.Fixture) || spec.ImagePath != "/"+spec.Fixture ||
		spec.FixtureSHA256 == "" || spec.FixtureSHA256 != verified[spec.Fixture] ||
		spec.RecipeSHA256 == "" || spec.RecipeSHA256 != verified["build-image.py"] {
		return spec, fixtures, fmt.Errorf("invalid container image specification")
	}
	for _, checksum := range []string{spec.LayerDiffID, spec.ImageID, spec.ManifestDigest, spec.ArchiveSHA256} {
		hexValue, ok := strings.CutPrefix(checksum, "sha256:")
		if bytes, err := hex.DecodeString(hexValue); !ok || err != nil || len(bytes) != 32 {
			return spec, fixtures, fmt.Errorf("invalid SHA-256 digest in container specification")
		}
	}
	return spec, fixtures, nil
}

func runImageProfile(repo, out string, r *runResult, opts options, selected profile) error {
	manifest := filepath.Join(repo, corpusDir, "testdata", selected.root, selected.manifest)
	container, fingerprint, skip, err := prepareContainerProfile(r, manifest, out, os.Getenv("DOCKER_HOST"))
	if skip || err != nil {
		return err
	}
	host := r.BackendPreflight.Path
	if isPassive(opts.profile) {
		engineSocket, _ := localContainerHost(host, runtime.GOOS)
		configureOffline(r, out, engineSocket)
	}
	return buildAndScanVersions(repo, out, r, opts, manifest, func(result *versionResult, run scanRun) {
		run.containerVersion(result, container, fingerprint, host)
	})
}

func prepareContainerProfile(r *runResult, truthPath, out, host string) (containerSpec, string, bool, error) {
	spec, fixtures, err := readContainerSpec(truthPath)
	if err != nil {
		return spec, "", false, err
	}
	r.ContainerImage = &spec
	r.FixtureManifestSum, r.Fixtures = fixtures.manifestHash, fixtures.checksums
	preflight := preflightContainer(host, spec)
	r.BackendPreflight = &preflight
	for i := range r.Runs {
		result := &r.Runs[i]
		source := &result.Sources[containerSource]
		source.Scope = spec.Reference
		source.Reason = preflight.Reason
		if preflight.Status == environmentSkip {
			source.Outcome = environmentSkip
		}
		result.Truth, result.TruthSHA256 = truthPath, fixtures.manifestHash
	}
	switch preflight.Status {
	case environmentSkip:
		return spec, fixtures.sentinelDigest, true, nil
	case "passed":
		bound, checksum, err := writeContainerTruth(filepath.Join(out, "container-truth"), truthPath, spec.occurrenceLocation(), fixtures)
		if err != nil {
			return spec, fixtures.sentinelDigest, false, err
		}
		for i := range r.Runs {
			r.Runs[i].Truth, r.Runs[i].TruthSHA256 = bound, checksum
		}
		return spec, fixtures.sentinelDigest, false, nil
	default:
		return spec, fixtures.sentinelDigest, false, fmt.Errorf("container preflight: %s", preflight.Reason)
	}
}

func (spec containerSpec) occurrenceLocation() string {
	return "container://" + containerName + "/" + spec.Reference + spec.ImagePath
}

func writeContainerTruth(out, truthPath, location string, fixtures fixtureSet) (string, string, error) {
	raw, err := os.ReadFile(truthPath)
	if err != nil || digest(raw) != fixtures.manifestHash {
		return "", "", fmt.Errorf("container truth changed during fixture preparation")
	}
	var truth map[string]json.RawMessage
	var occurrences []map[string]json.RawMessage
	if json.Unmarshal(raw, &truth) != nil || json.Unmarshal(truth["occurrences"], &occurrences) != nil || len(occurrences) == 0 {
		return "", "", fmt.Errorf("decode container truth occurrences")
	}
	coordinate, err := json.Marshal(location)
	if err != nil {
		return "", "", err
	}
	for _, occurrence := range occurrences {
		var expected string
		if json.Unmarshal(occurrence["location"], &expected) != nil || expected != containerReferenceLocation {
			return "", "", fmt.Errorf("container reference truth has an unexpected coordinate")
		}
		occurrence["location"] = coordinate
	}
	truth["occurrences"], err = json.Marshal(occurrences)
	if err != nil {
		return "", "", err
	}
	raw, err = json.MarshalIndent(truth, "", "  ")
	if err != nil {
		return "", "", err
	}
	raw = append(raw, '\n')
	for _, fixture := range fixtures.checksums {
		data, err := os.ReadFile(filepath.Join(filepath.Dir(truthPath), fixture.Path))
		if err != nil || digest(data) != fixture.SHA256 {
			return "", "", fmt.Errorf("container fixture %s changed during truth preparation", fixture.Path)
		}
		destination := filepath.Join(out, fixture.Path)
		if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
			return "", "", fmt.Errorf("create container truth fixture directory: %w", err)
		}
		if err := os.WriteFile(destination, data, 0600); err != nil {
			return "", "", fmt.Errorf("write the public container fixture beside the bound truth: %w", err)
		}
	}
	path := filepath.Join(out, "truth.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		return "", "", fmt.Errorf("write container truth for the verified image: %w", err)
	}
	return path, digest(raw), nil
}

func preflightContainer(host string, spec containerSpec) preflightResult {
	result := preflightResult{Path: host, Status: environmentSkip}
	if host == "" {
		result.Reason = "dedicated local engine socket was not provided in DOCKER_HOST"
		return result
	}
	socket, local := localContainerHost(host, runtime.GOOS)
	if !local {
		result.Status, result.Reason = "failed", "DOCKER_HOST must be an absolute local Unix socket or Windows named pipe URL"
		return result
	}
	if socket != "" {
		info, err := os.Stat(socket)
		if err != nil || info.Mode()&os.ModeSocket == 0 {
			result.Reason = "dedicated Unix socket is missing or inaccessible"
			return result
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	engine, err := client.New(client.WithHost(host))
	if err != nil {
		result.Reason = "could not configure the local Docker-compatible client"
		return result
	}
	defer func() { _ = engine.Close() }()
	if _, err := engine.Ping(ctx, client.PingOptions{NegotiateAPIVersion: true}); err != nil {
		result.Reason = "local Docker-compatible engine could not be reached at preflight"
		return result
	}
	version, err := engine.ServerVersion(ctx, client.ServerVersionOptions{})
	if err != nil || version.Os != "linux" {
		result.Reason = "the local engine did not establish compatible Linux-image mode"
		return result
	}
	result.Version = fmt.Sprintf("%s (%s/%s API %s)", version.Version, version.Os, version.Arch, version.APIVersion)
	image, err := engine.ImageInspect(ctx, spec.Reference)
	if err != nil {
		result.Status, result.Reason = "failed", "reachable Linux engine could not inspect the exact preloaded fixture reference"
		return result
	}
	if err := spec.verifyImage(image); err != nil {
		result.Status, result.Reason = "failed", err.Error()
		return result
	}
	result.Status = "passed"
	return result
}

func localContainerHost(host, platform string) (string, bool) {
	if socket, ok := strings.CutPrefix(host, "unix://"); ok && filepath.IsAbs(filepath.FromSlash(socket)) {
		return socket, true
	}
	pipe, ok := strings.CutPrefix(host, "npipe:////./pipe/")
	return "", platform == "windows" && ok && pipe != "" && !strings.ContainsAny(pipe, `/\:?#`)
}

func (spec containerSpec) verifyImage(image client.ImageInspectResult) error {
	switch {
	case image.ID != spec.ImageID:
		return fmt.Errorf("preloaded fixture image ID differs from the pinned configuration digest")
	case !slices.Equal(image.RootFS.Layers, []string{spec.LayerDiffID}):
		return fmt.Errorf("preloaded fixture layer differs from the pinned layer digest")
	case !slices.Equal(image.RepoTags, []string{spec.Reference}):
		return fmt.Errorf("preloaded fixture does not have the one exact expected tag")
	case image.Os != "linux" || image.Architecture != spec.Architecture:
		return fmt.Errorf("preloaded fixture platform differs from the pinned Linux image")
	}
	if desc := image.Descriptor; desc != nil && desc.MediaType == "application/vnd.oci.image.manifest.v1+json" &&
		desc.Digest.String() != spec.ManifestDigest {
		return fmt.Errorf("preloaded fixture OCI manifest differs from the pinned manifest digest")
	}
	return nil
}

func (run scanRun) containerVersion(result *versionResult, spec containerSpec, fingerprint, host string) {
	source := &result.Sources[containerSource]
	source.Outcome, source.Reason, source.Prepared = "", "", true
	source.Sentinels = []sentinel{{
		Location: spec.occurrenceLocation(),
		SHA256:   fingerprint,
	}}
	conf := fmt.Sprintf(containerConfig, containerName, strconv.Quote(host), strconv.Quote(spec.Reference), result.Version)
	run.scanVersion(result, []*sourceResult{source}, run.out, conf, result.Truth, containerProfile, "DOCKER_HOST="+host)
}
