package model

import (
	"fmt"
	"path/filepath"
	"strings"
)

// MaxObservationInputs bounds the number of files imported in one scan.
const MaxObservationInputs = 16

// ExternalObservations selects local external observation files.
type ExternalObservations struct {
	Paths []string `json:"paths" yaml:"paths"`
}

func (e *ExternalObservations) Validate() error {
	if e == nil {
		return nil
	}
	if len(e.Paths) == 0 || len(e.Paths) > MaxObservationInputs {
		return fmt.Errorf("external_observations.paths requires 1 to %d local file paths", MaxObservationInputs)
	}
	for i, path := range e.Paths {
		if strings.TrimSpace(path) == "" || path == "-" || strings.Contains(path, "://") ||
			strings.HasPrefix(path, "//") || strings.HasPrefix(path, "\\\\") || strings.ContainsRune(path, 0) {
			return fmt.Errorf("external_observations.paths input %d requires a local file path", i+1)
		}
	}
	return nil
}

func (e *ExternalObservations) resolvePaths(root string) {
	for index, path := range e.Paths {
		if !filepath.IsAbs(path) {
			e.Paths[index] = filepath.Join(root, path)
		}
	}
}
