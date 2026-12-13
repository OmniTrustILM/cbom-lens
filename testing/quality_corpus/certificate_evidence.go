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

type certificateOccurrenceKey struct{ asset, location string }

func readCertificateEvidence(path string) ([]certificateEvidenceGroup, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read certificate evidence: %w", err)
	}
	var groups []certificateEvidenceGroup
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&groups); err != nil || len(groups) == 0 {
		return nil, fmt.Errorf("certificate evidence must contain a nonempty array of groups")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return nil, fmt.Errorf("certificate evidence must contain one JSON document")
	}
	return groups, nil
}

func applyCertificateEvidence(truth *manifest, path string) error {
	groups, err := readCertificateEvidence(path)
	if err != nil {
		return err
	}
	kinds := make(map[string]string, len(truth.Assets))
	for _, asset := range truth.Assets {
		kinds[asset.ID] = asset.Kind
	}
	at := make(map[certificateOccurrenceKey][]int)
	for i, occurrence := range truth.Occurrences {
		if occurrence.Source == "filesystem" {
			key := certificateOccurrenceKey{occurrence.Asset, occurrence.Location}
			at[key] = append(at[key], i)
		}
	}
	replacements := make(map[int][]expectedOccurrence)
	for _, group := range groups {
		if err := group.positionOccurrences(truth.Occurrences, kinds, at, replacements); err != nil {
			return err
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

func (group certificateEvidenceGroup) positionOccurrences(occurrences []expectedOccurrence, kinds map[string]string, at map[certificateOccurrenceKey][]int, replacements map[int][]expectedOccurrence) error {
	if kinds[group.Certificate] != "certificate" || len(group.Assets) == 0 || len(group.Locations) == 0 {
		return fmt.Errorf("certificate evidence group requires a known certificate, asset list and locations")
	}
	for _, location := range group.Locations {
		if err := group.positionAt(location, occurrences, kinds, at, replacements); err != nil {
			return err
		}
	}
	return nil
}

func (group certificateEvidenceGroup) positionAt(location string, occurrences []expectedOccurrence, kinds map[string]string, at map[certificateOccurrenceKey][]int, replacements map[int][]expectedOccurrence) error {
	anchors := at[certificateOccurrenceKey{group.Certificate, location}]
	if len(anchors) == 0 {
		return fmt.Errorf("no certificate evidence for %q at %q", group.Certificate, location)
	}
	for _, asset := range group.Assets {
		indices := at[certificateOccurrenceKey{asset, location}]
		kind := kinds[asset]
		if len(indices) != 1 || (kind != "algorithm" && kind != "related-crypto-material") {
			return fmt.Errorf("certificate evidence requires one derived occurrence for %q at %q", asset, location)
		}
		index := indices[0]
		derived := occurrences[index]
		if derived.Line != nil || derived.Offset != nil || replacements[index] != nil {
			return fmt.Errorf("certificate evidence cannot replace an already positioned occurrence for %q at %q", asset, location)
		}
		positioned, ok := certificatePositions(derived, anchors, occurrences)
		if !ok {
			return fmt.Errorf("certificate evidence lacks a matching position for %q at %q", group.Certificate, location)
		}
		replacements[index] = positioned
	}
	return nil
}

func certificatePositions(derived expectedOccurrence, anchors []int, occurrences []expectedOccurrence) ([]expectedOccurrence, bool) {
	positioned := make([]expectedOccurrence, 0, len(anchors))
	for _, index := range anchors {
		anchor := occurrences[index]
		if anchor.Method != derived.Method || anchor.Target != derived.Target || (anchor.Line == nil && anchor.Offset == nil) {
			return nil, false
		}
		derived.Line, derived.Offset = anchor.Line, anchor.Offset
		positioned = append(positioned, derived)
	}
	return positioned, true
}
