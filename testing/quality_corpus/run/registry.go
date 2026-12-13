package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	registryProfile           = "native-registry"
	registrySource            = 3
	registryParent            = "Software"
	registryKeyPrefix         = "CBOMLensCorpus-"
	registryValue             = "CorpusCertificate.p7b"
	registryFixtureFile       = "certificate.p7b"
	registryReferenceLocation = "registry://HKCU:64/" + registryParent + "/" + registryKeyPrefix + "reference/" + registryValue
)

const registryConfig = `version: 0
service:
  mode: manual
  log: stderr
filesystem:
  enabled: false
containers:
  enabled: false
ports:
  enabled: false
registry:
  enabled: true
  wow64: false
  paths:
    - hive: HKCU
      key: '%s'
cbom:
  version: "%s"
  extensions: []
`

type registryEvidence struct {
	Hive           string `json:"hive"`
	View           string `json:"view"`
	Key            string `json:"key"`
	Value          string `json:"value"`
	Location       string `json:"location"`
	ReadbackType   string `json:"readbackType,omitempty"`
	ReadbackSHA256 string `json:"readbackSha256,omitempty"`
	CleanupStatus  string `json:"cleanupStatus,omitempty"`
}

func withRegistryFixture(r *runResult, truthPath, out string, scan func(sample *registryEvidence, fingerprint, plantedTruth string) error) (err error) {
	fixtures, err := loadFixtures(truthPath, "")
	if err != nil {
		return err
	}
	if len(fixtures.checksums) != 1 || fixtures.checksums[0].Path != registryFixtureFile {
		return fmt.Errorf("registry fixture manifest must pin %s", registryFixtureFile)
	}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(truthPath), registryFixtureFile))
	if err != nil || digest(data) != fixtures.checksums[0].SHA256 {
		return fmt.Errorf("registry fixture %s is unreadable or has changed", registryFixtureFile)
	}
	r.FixtureManifestSum, r.Fixtures = fixtures.manifestHash, fixtures.checksums
	preflight := &preflightResult{Path: `HKCU\` + registryParent, Status: "failed"}
	r.BackendPreflight = preflight
	if reason := registryHostProblem(); reason != "" {
		markRegistryUnavailable(r, unsupported, reason)
		return nil
	}

	leaf := registryKeyPrefix + rand.Text()
	key := registryParent + `\` + leaf
	location := "registry://HKCU:64/" + strings.ReplaceAll(key, `\`, "/") + "/" + registryValue
	preflight.Path = `HKCU\` + key
	r.Registry = &registryEvidence{Hive: "HKCU", View: "64", Key: key, Value: registryValue, Location: location}
	for i := range r.Runs {
		source := &r.Runs[i].Sources[registrySource]
		source.Scope = location
	}
	remove, err := plantRegistryValue(leaf, data)
	if remove != nil {
		defer func() {
			if cleanupErr := remove(); cleanupErr != nil {
				r.Registry.CleanupStatus = "failed"
				for i := range r.Runs {
					source := &r.Runs[i].Sources[registrySource]
					source.Outcome, source.Reason = incomplete, "could not verify removal of the disposable Registry key"
				}
				err = errors.Join(err, fmt.Errorf("registry cleanup: %w", cleanupErr))
				return
			}
			r.Registry.CleanupStatus = "verified-absent"
		}()
	}
	if err != nil {
		if remove == nil && errors.Is(err, os.ErrPermission) {
			markRegistryUnavailable(r, environmentSkip, "permission to create a disposable HKCU key in the 64-bit view is unavailable")
			return nil
		}
		preflight.Reason = "could not plant the disposable Registry value"
		return fmt.Errorf("registry preflight: %w", err)
	}
	readback, err := readRegistryValue(key)
	if err != nil {
		preflight.Reason = "could not independently read the disposable REG_BINARY value"
		return fmt.Errorf("registry preflight: %w", err)
	}
	if !bytes.Equal(readback, data) {
		preflight.Reason = "Registry readback differs from the checksummed public fixture"
		return errors.New(preflight.Reason)
	}
	r.Registry.ReadbackType, r.Registry.ReadbackSHA256 = "REG_BINARY", digest(readback)
	preflight.Status = "passed"

	rawTruth, err := os.ReadFile(truthPath)
	if err != nil || digest(rawTruth) != fixtures.manifestHash {
		return fmt.Errorf("Registry truth changed during fixture preparation")
	}
	plantedTruth, truthSHA256, err := writeRegistryTruth(out, location, rawTruth, data)
	if err != nil {
		return err
	}
	for i := range r.Runs {
		r.Runs[i].Truth, r.Runs[i].TruthSHA256 = plantedTruth, truthSHA256
		source := &r.Runs[i].Sources[registrySource]
		source.Prepared, source.Reason = true, "scanner build or run did not complete"
	}
	return scan(r.Registry, fixtures.sentinelDigest, plantedTruth)
}

func markRegistryUnavailable(r *runResult, status, reason string) {
	r.BackendPreflight.Status, r.BackendPreflight.Reason = status, reason
	for i := range r.Runs {
		source := &r.Runs[i].Sources[registrySource]
		source.Outcome, source.Reason = status, reason
	}
}

func writeRegistryTruth(out, location string, raw, fixture []byte) (string, string, error) {
	var truth map[string]json.RawMessage
	var occurrences []map[string]json.RawMessage
	if json.Unmarshal(raw, &truth) != nil || json.Unmarshal(truth["occurrences"], &occurrences) != nil || len(occurrences) == 0 {
		return "", "", fmt.Errorf("decode Registry truth occurrences")
	}
	coordinate, err := json.Marshal(location)
	if err != nil {
		return "", "", err
	}
	for _, occurrence := range occurrences {
		var expected string
		if json.Unmarshal(occurrence["location"], &expected) != nil || expected != registryReferenceLocation {
			return "", "", fmt.Errorf("Registry truth has an unexpected value coordinate")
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
	if err := os.WriteFile(filepath.Join(out, registryFixtureFile), fixture, 0600); err != nil {
		return "", "", fmt.Errorf("write the public Registry fixture beside the sampled truth: %w", err)
	}
	path := filepath.Join(out, "registry.truth.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		return "", "", fmt.Errorf("write Registry truth for the sampled key: %w", err)
	}
	return path, digest(raw), nil
}

func runRegistryVersion(result *versionResult, sample *registryEvidence, fingerprint, out, coverDir, scanner, checker string) {
	source := &result.Sources[registrySource]
	source.Outcome, source.Reason, source.Prepared = "", "", true
	source.ExpectedCounters = &counters{SourcesTotal: 1, FilesTotal: 1}
	source.Sentinels = []sentinel{{Location: sample.Location, SHA256: fingerprint}}
	conf := fmt.Sprintf(registryConfig, sample.Key, result.Version)
	scanVersion(result, []*sourceResult{source}, out, out, coverDir, scanner, checker, conf, result.Truth, registryProfile)
}
