package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type manifest struct {
	Version       int                  `json:"version"`
	SpecVersion   string               `json:"specVersion,omitempty"`
	Profiles      map[string][]string  `json:"profiles"`
	Fixtures      []fixture            `json:"fixtures"`
	Assets        []expectedAsset      `json:"assets"`
	Occurrences   []expectedOccurrence `json:"occurrences"`
	Relationships []expectedRelation   `json:"relationships"`
	Prohibited    []prohibition        `json:"prohibited"`
	Skips         []skip               `json:"skips"`

	ProxyEventsPath string `json:"proxyEvents,omitempty"`
	proxyEvents     *proxyEvents
}

type fixture struct {
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
	Provenance string `json:"provenance"`
	License    string `json:"license"`
}

type expectedAsset struct {
	ID           string   `json:"id"`
	Kind         string   `json:"kind"`
	SHA256       string   `json:"sha256"`
	MaterialType string   `json:"materialType"`
	OID          string   `json:"oid"`
	Protocol     string   `json:"protocol"`
	Version      string   `json:"version"`
	Target       string   `json:"target"`
	Sources      []string `json:"sources"`
}

type expectedOccurrence struct {
	Asset      string `json:"asset"`
	Source     string `json:"source"`
	Location   string `json:"location"`
	Method     string `json:"method"`
	Target     string `json:"target"`
	Line       *int   `json:"line"`
	Offset     *int   `json:"offset"`
	Side       string `json:"side"`
	ObservedAt string `json:"observedAt"`
}

type expectedRelation struct {
	Type   string `json:"type"`
	From   string `json:"from"`
	To     string `json:"to"`
	Target string `json:"target"`
	Suite  string `json:"suite"`
	Source string `json:"source"`
}

type prohibition struct {
	expectedRelation
	Asset  string   `json:"asset"`
	Fields []string `json:"fields"`
	Reason string   `json:"reason"`
}

type skip struct {
	Source string `json:"source"`
	Case   string `json:"case"`
	Reason string `json:"reason"`
	Status string `json:"status,omitempty"`
}

func loadManifest(path string) (manifest, error) {
	var truth manifest
	raw, err := os.ReadFile(path)
	if err != nil {
		return truth, fmt.Errorf("read truth manifest: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&truth); err != nil {
		return truth, fmt.Errorf("decode truth manifest: %w", err)
	}
	if decoder.Decode(new(any)) != io.EOF {
		return truth, fmt.Errorf("truth manifest must contain one JSON document")
	}
	if err := truth.validate(); err != nil {
		return truth, err
	}
	for _, entry := range truth.Fixtures {
		if !filepath.IsLocal(entry.Path) || entry.Provenance == "" || entry.License == "" {
			return truth, fmt.Errorf("invalid fixture entry %q", entry.Path)
		}
		data, err := os.ReadFile(filepath.Join(filepath.Dir(path), entry.Path))
		if err != nil {
			return truth, fmt.Errorf("read fixture %q: %w", entry.Path, err)
		}
		if fmt.Sprintf("%x", sha256.Sum256(data)) != entry.SHA256 {
			return truth, fmt.Errorf("fixture checksum mismatch: %s", entry.Path)
		}
		if entry.Path == truth.ProxyEventsPath {
			truth.proxyEvents, err = decodeProxyEvents(data)
			if err != nil {
				return truth, err
			}
		}
	}
	if truth.ProxyEventsPath != "" && truth.proxyEvents == nil {
		return truth, fmt.Errorf("proxy event document must be a checksummed fixture")
	}
	return truth, nil
}

func (m manifest) validate() error {
	if m.Version != 1 || len(m.Fixtures) == 0 || len(m.Assets) == 0 || len(m.Profiles) == 0 {
		return fmt.Errorf("truth manifest requires version 1, fixtures, assets, and profiles")
	}
	switch m.SpecVersion {
	case "", "1.6", "1.7":
	default:
		return fmt.Errorf("invalid CycloneDX version in truth manifest")
	}
	assets, sources, err := m.indexAssets()
	if err != nil {
		return err
	}
	if err := m.validateProfiles(sources); err != nil {
		return err
	}
	for _, occurrence := range m.Occurrences {
		if occurrence.Location == "" || !slices.Contains(assets[occurrence.Asset].Sources, occurrence.Source) {
			return fmt.Errorf("invalid occurrence for %q in source %q", occurrence.Asset, occurrence.Source)
		}
	}
	for _, link := range m.Relationships {
		if err := link.validate(assets); err != nil {
			return err
		}
	}
	for _, rule := range m.Prohibited {
		if err := rule.validate(assets); err != nil {
			return err
		}
	}
	return nil
}

func (m manifest) indexAssets() (map[string]expectedAsset, map[string]bool, error) {
	assets := make(map[string]expectedAsset, len(m.Assets))
	selectors := make(map[assetKey]bool, len(m.Assets))
	knownSources := make(map[string]bool)
	for _, asset := range m.Assets {
		key := asset.key()
		unscopedProtocol := asset.Kind == "protocol" && key.target == "" && m.SpecVersion != "1.6"
		if asset.ID == "" || assets[asset.ID].ID != "" || !key.valid() || selectors[key] || len(asset.Sources) == 0 || unscopedProtocol {
			return nil, nil, fmt.Errorf("invalid or duplicate asset selector for %q", asset.ID)
		}
		assets[asset.ID] = asset
		selectors[key] = true
		for _, source := range asset.Sources {
			if source == "" {
				return nil, nil, fmt.Errorf("empty source for asset %q", asset.ID)
			}
			knownSources[source] = true
		}
	}
	return assets, knownSources, nil
}

func (m manifest) validateProfiles(knownSources map[string]bool) error {
	for _, name := range slices.Sorted(maps.Keys(m.Profiles)) {
		sources := m.Profiles[name]
		if name == "" || len(sources) == 0 {
			return fmt.Errorf("empty profile name or source selection")
		}
		seen := make(map[string]bool)
		for _, source := range sources {
			if !knownSources[source] || seen[source] {
				return fmt.Errorf("unknown or duplicate source %q in profile %q", source, name)
			}
			seen[source] = true
		}
	}
	return nil
}

func (rule prohibition) validate(assets map[string]expectedAsset) error {
	if rule.Type != "unsupported-platform" {
		return rule.expectedRelation.validate(assets)
	}
	if !slices.Contains(assets[rule.Asset].Sources, rule.Source) || len(rule.Fields) == 0 {
		return fmt.Errorf("invalid platform prohibition for %q", rule.Asset)
	}
	for _, field := range rule.Fields {
		if field != "executionEnvironment" && field != "implementationPlatform" {
			return fmt.Errorf("unknown platform field %q", field)
		}
	}
	return nil
}

func (link expectedRelation) validate(assets map[string]expectedAsset) error {
	from := assets[link.From]
	if !slices.Contains(from.Sources, link.Source) {
		return fmt.Errorf("invalid relationship source for %q", link.From)
	}
	if link.Target != from.Target {
		return fmt.Errorf("relationship target must match %q", link.From)
	}
	switch link.Type {
	case "cipher-suite":
		if link.Suite != "" && link.To == "" {
			return nil
		}
	case "suite-algorithm":
		if from.Kind == "protocol" && assets[link.To].Kind == "algorithm" && link.Suite != "" {
			return nil
		}
	case "signature-algorithm", "subject-public-key", "material-algorithm", "depends-on", "protocol-certificate":
		if assets[link.To].ID != "" && link.Suite == "" {
			return nil
		}
	}
	return fmt.Errorf("invalid %q relationship from %q to %q", link.Type, link.From, link.To)
}

type assetKey struct {
	kind, value, version, target string
}

func (a expectedAsset) key() assetKey {
	switch a.Kind {
	case "certificate":
		return assetKey{kind: a.Kind, value: strings.ToLower(a.SHA256)}
	case "algorithm":
		return assetKey{kind: a.Kind, value: a.OID}
	case "related-crypto-material":
		return assetKey{kind: a.Kind, value: strings.ToLower(a.SHA256), version: a.MaterialType}
	case "protocol":
		return assetKey{kind: a.Kind, value: a.Protocol, version: a.Version, target: a.Target}
	}
	return assetKey{}
}

func (key assetKey) valid() bool {
	switch key.kind {
	case "certificate", "related-crypto-material":
		digest, err := hex.DecodeString(key.value)
		return err == nil && len(digest) == sha256.Size &&
			(key.kind == "certificate" || key.version == "public-key")
	case "algorithm":
		return key.value != ""
	case "protocol":
		return key.value != "" && key.version != "" && (key.target != "" || key.value == "tls")
	}
	return false
}
