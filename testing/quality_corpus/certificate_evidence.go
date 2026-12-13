package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

type certificateEvidenceGroup struct {
	Certificate string   `json:"certificate"`
	Locations   []string `json:"locations"`
	Assets      []string `json:"assets"`
}

func applyCertificateEvidence(truth *manifest, path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read certificate evidence: %w", err)
	}
	var groups []certificateEvidenceGroup
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&groups); err != nil || len(groups) == 0 {
		return fmt.Errorf("certificate evidence must contain a nonempty array of groups")
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("certificate evidence must contain one JSON document")
	}

	kinds := make(map[string]string, len(truth.Assets))
	for _, asset := range truth.Assets {
		kinds[asset.ID] = asset.Kind
	}
	type assetLocation struct{ asset, location string }
	at := make(map[assetLocation][]int)
	for i, occurrence := range truth.Occurrences {
		if occurrence.Source == "filesystem" {
			key := assetLocation{occurrence.Asset, occurrence.Location}
			at[key] = append(at[key], i)
		}
	}
	replacements := make(map[int][]expectedOccurrence)
	for _, group := range groups {
		if kinds[group.Certificate] != "certificate" || len(group.Assets) == 0 || len(group.Locations) == 0 {
			return fmt.Errorf("certificate evidence group requires a known certificate, asset list and locations")
		}
		for _, location := range group.Locations {
			anchors := at[assetLocation{group.Certificate, location}]
			if len(anchors) == 0 {
				return fmt.Errorf("no certificate evidence for %q at %q", group.Certificate, location)
			}
			for _, asset := range group.Assets {
				indices := at[assetLocation{asset, location}]
				if len(indices) != 1 || (kinds[asset] != "algorithm" && kinds[asset] != "related-crypto-material") {
					return fmt.Errorf("certificate evidence requires one derived occurrence for %q at %q", asset, location)
				}
				index := indices[0]
				derived := truth.Occurrences[index]
				if derived.Line != nil || derived.Offset != nil || replacements[index] != nil {
					return fmt.Errorf("certificate evidence cannot replace an already positioned occurrence for %q at %q", asset, location)
				}
				for _, anchorIndex := range anchors {
					anchor := truth.Occurrences[anchorIndex]
					if anchor.Method != derived.Method || anchor.Target != derived.Target || (anchor.Line == nil && anchor.Offset == nil) {
						return fmt.Errorf("certificate evidence lacks a matching position for %q at %q", group.Certificate, location)
					}
					derived.Line, derived.Offset = anchor.Line, anchor.Offset
					replacements[index] = append(replacements[index], derived)
				}
			}
		}
	}

	occurrences := make([]expectedOccurrence, 0, len(truth.Occurrences))
	for i, occurrence := range truth.Occurrences {
		if positioned := replacements[i]; positioned != nil {
			occurrences = append(occurrences, positioned...)
		} else {
			occurrences = append(occurrences, occurrence)
		}
	}
	truth.Occurrences = occurrences
	return nil
}
