package model

import (
	"errors"
	"regexp"
)

// SourceID is a public identifier for a source namespace.
type SourceID string

var sourceIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// Valid reports whether the identifier can label a source namespace.
func (s SourceID) Valid() bool {
	return sourceIDPattern.MatchString(string(s))
}

func (p Ports) validateNetworkID() error {
	if p.NetworkID != "" && !p.NetworkID.Valid() {
		return errors.New("ports.network_id must start with an ASCII letter or digit and use at most 128 letters, digits, dots, underscores or hyphens")
	}
	return nil
}

// ValidateEvidenceConfig checks the public evidence settings before a discovery job is started.
func (s Scan) ValidateEvidenceConfig() error {
	if err := s.CBOM.Validate(); err != nil {
		return err
	}
	return s.Ports.validateNetworkID()
}
