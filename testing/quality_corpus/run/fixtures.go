package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const corpusDir = "testing/quality_corpus"

type profile struct {
	root, manifest      string
	certificateEvidence string
	members             int
	excluded            int
	sentinelPath        string
}

var expandedFilesystem = profile{root: "expanded-filesystem", manifest: "expanded-filesystem-truth.json", certificateEvidence: "expanded-filesystem-certificate-evidence.json", members: 3, excluded: 2, sentinelPath: "shared.pem"}

var profiles = map[string]profile{
	"filesystem":          {root: "filesystem", manifest: "truth.json", certificateEvidence: "filesystem-certificate-evidence.json", sentinelPath: "shared.pem"},
	"expanded-filesystem": expandedFilesystem,
	benchmarkProfile:      expandedFilesystem,
	"empty-filesystem":    {root: "empty-fixture"},
	listenerProfile:       {root: "listeners", manifest: "scenario.json"},
	mixedProfile:          {root: "listeners", manifest: "scenario.json"},
	containerProfile:      {root: "container", manifest: "truth.json"},
	registryProfile:       {root: "registry", manifest: "truth.json"},
	passiveFilesystem:     {root: "filesystem", manifest: "truth.json", certificateEvidence: "filesystem-certificate-evidence.json", sentinelPath: "shared.pem"},
	passiveImage:          {root: "container", manifest: "truth.json"},
	passiveRegistry:       {root: "registry", manifest: "truth.json"},
	disclosureProfile:     {},
}

type fixture struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type fixtureSet struct {
	checksums      []fixture
	manifestHash   string
	sentinelDigest string

	certificateEvidence *fixture
}

func loadFixtures(manifest, directory string) (fixtureSet, error) {
	var selected fixtureSet
	raw, err := os.ReadFile(manifest)
	if err != nil {
		return selected, fmt.Errorf("read fixture manifest: %w", err)
	}
	var truth struct {
		Fixtures []fixture `json:"fixtures"`
		Assets   []struct {
			ID     string `json:"id"`
			Kind   string `json:"kind"`
			SHA256 string `json:"sha256"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(raw, &truth); err != nil {
		return selected, fmt.Errorf("decode fixture manifest")
	}
	selected.manifestHash = digest(raw)
	for _, file := range truth.Fixtures {
		relative := file.Path
		if directory != "" {
			var inScope bool
			relative, inScope = strings.CutPrefix(relative, directory+"/")
			if !inScope {
				continue
			}
		}
		if !filepath.IsLocal(filepath.FromSlash(relative)) || len(file.SHA256) != sha256.Size*2 {
			return selected, fmt.Errorf("invalid fixture entry in manifest")
		}
		selected.checksums = append(selected.checksums, fixture{relative, file.SHA256})
	}
	for _, asset := range truth.Assets {
		if asset.ID == "shared-certificate" && asset.Kind == "certificate" {
			selected.sentinelDigest = asset.SHA256
		}
	}
	if len(selected.checksums) == 0 || len(selected.sentinelDigest) != sha256.Size*2 {
		return selected, fmt.Errorf("fixture manifest has no scoped inputs or sentinel identity")
	}
	return selected, nil
}

func verifyFixtures(root string, expected []fixture) error {
	pending := make(map[string]string, len(expected))
	for _, file := range expected {
		if _, exists := pending[file.Path]; exists {
			return fmt.Errorf("duplicate fixture path in manifest")
		}
		pending[file.Path] = file.SHA256
	}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("fixture root has inaccessible entries")
		}
		if path == root {
			if !entry.IsDir() {
				return fmt.Errorf("fixture root is not a directory")
			}
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return fmt.Errorf("resolve fixture location")
		}
		name := filepath.ToSlash(relative)
		if entry.IsDir() && len(expected) != 0 {
			return nil
		}
		want, known := pending[name]
		if !known || !entry.Type().IsRegular() {
			return fmt.Errorf("fixture root contains an unexpected entry")
		}
		data, err := os.ReadFile(path)
		if err != nil || digest(data) != want {
			return fmt.Errorf("fixture %s is unreadable or has changed", name)
		}
		delete(pending, name)
		return nil
	})
	if err != nil {
		return err
	}
	if len(pending) != 0 {
		return fmt.Errorf("fixture root is missing %d expected file(s)", len(pending))
	}
	return nil
}

func digest(data []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(data))
}
