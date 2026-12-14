package model

import (
	"errors"
	"strings"
)

// ApplianceTLS selects one local appliance TLS configuration snapshot.
type ApplianceTLS struct {
	Path string `json:"path" yaml:"path"`
}

func (a *ApplianceTLS) Validate() error {
	if a == nil {
		return nil
	}
	path := a.Path
	if strings.TrimSpace(path) == "" || path == "-" || strings.Contains(path, "://") ||
		strings.HasPrefix(path, `\\`) || strings.HasPrefix(path, "//") || strings.ContainsRune(path, 0) {
		return errors.New("appliance_tls.path must be a local file path")
	}
	return nil
}
