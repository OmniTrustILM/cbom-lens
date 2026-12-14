package model

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// DetectorName is a stable identifier for a built-in analysis.
type DetectorName string

const (
	DetectorX509  DetectorName = "x509"
	DetectorPEM   DetectorName = "pem"
	DetectorLeaks DetectorName = "leaks"
	// DetectorTLSConfig is enabled through filesystem.tls_config.
	DetectorTLSConfig DetectorName = "tls_config"
	DetectorJVMPolicy DetectorName = "jvm_policy"
)

// ContentDetectorNames returns the byte detectors in dispatch order.
func ContentDetectorNames() []DetectorName {
	return []DetectorName{DetectorX509, DetectorPEM, DetectorLeaks}
}

// DetectorSelection is the explicit list of detectors for a source.
// A nil pointer inherits the enclosing selection or uses the legacy default.
type DetectorSelection []DetectorName

// Or inherits fallback when the source has no explicit selection.
func (s *DetectorSelection) Or(fallback *DetectorSelection) *DetectorSelection {
	if s == nil {
		return fallback
	}
	return s
}

// Effective returns the permitted detectors in dispatch order.
func (s *DetectorSelection) Effective() []DetectorName {
	names := ContentDetectorNames()
	if s == nil {
		return names
	}
	return slices.DeleteFunc(append(names, DetectorJVMPolicy), func(name DetectorName) bool {
		return !slices.Contains(*s, name)
	})
}

func (s *DetectorSelection) validate(field string, allowJVMPolicy bool) error {
	if s == nil {
		return nil
	}
	for i, name := range *s {
		if message := detectorNameError(name, allowJVMPolicy); message != "" {
			return fmt.Errorf("%s[%d]: %s", field, i, message)
		}
		if slices.Contains((*s)[:i], name) {
			return fmt.Errorf("%s[%d]: detector %q is selected more than once", field, i, name)
		}
	}
	return nil
}

func detectorNameError(name DetectorName, allowJVMPolicy bool) string {
	switch name {
	case DetectorTLSConfig, "tls-config":
		return "TLS configuration analysis uses filesystem.tls_config"
	case DetectorJVMPolicy:
		if !allowJVMPolicy {
			return "JVM policy analysis requires a filesystem or container source"
		}
	default:
		if !slices.Contains(ContentDetectorNames(), name) {
			if allowJVMPolicy {
				return "unknown detector name; use x509, pem, leaks or jvm_policy"
			}
			return "unknown detector name; use x509, pem or leaks"
		}
	}
	return ""
}

// ValidateDetectorSelections checks source policies before scanner initialization.
func (s Scan) ValidateDetectorSelections() error {
	if s.Filesystem.Roots != nil {
		if len(s.Filesystem.Roots) == 0 {
			return errors.New("filesystem.roots must be a nonempty list of filesystem roots")
		}
		if s.Filesystem.Paths != nil {
			return errors.New("filesystem.paths and filesystem.roots cannot be set together; use roots for per-directory selection")
		}
	}
	if err := s.Filesystem.Detectors.validate("filesystem.detectors", true); err != nil {
		return err
	}
	for i, root := range s.Filesystem.Roots {
		if strings.TrimSpace(root.Path) == "" {
			return fmt.Errorf("filesystem.roots[%d].path must be a nonblank directory path", i)
		}
		if err := root.Detectors.validate(fmt.Sprintf("filesystem.roots[%d].detectors", i), true); err != nil {
			return err
		}
	}
	if err := s.Containers.Detectors.validate("containers.detectors", true); err != nil {
		return err
	}
	for i, config := range s.Containers.Config {
		if err := config.Detectors.validate(fmt.Sprintf("containers.config[%d].detectors", i), true); err != nil {
			return err
		}
	}
	return s.Registry.Detectors.validate("registry.detectors", false)
}
