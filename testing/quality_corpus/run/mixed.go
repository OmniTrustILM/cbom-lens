package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	mixedRoot        = "mixed-fixture"
	mixedCertificate = "shared.der"
	mixedTruthFile   = "mixed-filesystem.json"
)

func prepareMixedFilesystem(r *runResult, fixtureDir, out, fingerprint string) (string, error) {
	public, err := os.ReadFile(filepath.Join(out, mixedCertificate))
	if err != nil || digest(public) != fingerprint {
		return "", fmt.Errorf("validate public listener DER before planting the mixed filesystem fixture")
	}
	root := filepath.Join(out, mixedRoot)
	if err := os.Mkdir(root, 0700); err != nil {
		return "", fmt.Errorf("create mixed filesystem fixture root: %w", err)
	}
	if err := os.WriteFile(filepath.Join(root, mixedCertificate), public, 0600); err != nil {
		return "", fmt.Errorf("plant mixed filesystem certificate: %w", err)
	}
	if err := verifyFixtures(root, []fixture{{Path: mixedCertificate, SHA256: fingerprint}}); err != nil {
		return "", err
	}
	additions, err := os.ReadFile(filepath.Join(fixtureDir, mixedTruthFile))
	if err != nil {
		return "", fmt.Errorf("read mixed filesystem truth: %w", err)
	}
	r.FilesystemRoot = root
	r.Fixtures = append(r.Fixtures, fixture{Path: mixedRoot + "/" + mixedCertificate, SHA256: fingerprint})
	return strings.ReplaceAll(string(additions), "@certificate-sha256@", fingerprint), nil
}

type mixedTruth struct {
	Version       int                          `json:"version"`
	SpecVersion   string                       `json:"specVersion"`
	Profiles      map[string][]string          `json:"profiles"`
	Assets        []map[string]json.RawMessage `json:"assets"`
	Fixtures      []json.RawMessage            `json:"fixtures"`
	Occurrences   []json.RawMessage            `json:"occurrences"`
	Relationships []json.RawMessage            `json:"relationships"`
	Prohibited    []json.RawMessage            `json:"prohibited"`
	Skips         []json.RawMessage            `json:"skips"`
}

func combineMixedTruth(portTruth, filesystemTruth string) (string, error) {
	var ports, filesystem mixedTruth
	if json.Unmarshal([]byte(portTruth), &ports) != nil || json.Unmarshal([]byte(filesystemTruth), &filesystem) != nil {
		return "", fmt.Errorf("decode mixed source truth")
	}
	// The file and listeners independently attest the same certificate,
	// key and algorithms. Retain each selector once.
	var observed struct {
		Asset string `json:"asset"`
	}
	shared := make(map[string]bool)
	for _, raw := range filesystem.Occurrences {
		observed.Asset = ""
		if err := json.Unmarshal(raw, &observed); err != nil || observed.Asset == "" {
			return "", fmt.Errorf("invalid mixed filesystem occurrence")
		}
		shared[observed.Asset] = true
	}
	for _, asset := range ports.Assets {
		var id string
		if err := json.Unmarshal(asset["id"], &id); err != nil {
			return "", fmt.Errorf("invalid listener asset")
		}
		if shared[id] {
			asset["sources"] = json.RawMessage(`["filesystem","ports"]`)
		}
	}
	ports.Profiles = map[string][]string{mixedProfile: {"filesystem", "ports"}}
	ports.Fixtures = append(ports.Fixtures, filesystem.Fixtures...)
	ports.Occurrences = append(ports.Occurrences, filesystem.Occurrences...)
	ports.Relationships = append(ports.Relationships, filesystem.Relationships...)
	ports.Prohibited = append(ports.Prohibited, filesystem.Prohibited...)
	raw, err := json.MarshalIndent(ports, "", "  ")
	if err != nil {
		return "", fmt.Errorf("encode mixed source manifest")
	}
	return string(raw) + "\n", nil
}
