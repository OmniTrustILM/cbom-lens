package model

import (
	"fmt"
	"path/filepath"
	"strings"
)

// LocalImageConfig selects one image from a local layout or archive.
type LocalImageConfig struct {
	Path      string `json:"path,omitempty" yaml:"path,omitempty"`
	Reference string `json:"reference,omitempty" yaml:"reference,omitempty"`
	Platform  string `json:"platform,omitempty" yaml:"platform,omitempty"`
}

// ValidateLocalImages checks required paths and prevents mixing local and daemon selections.
func (c Containers) ValidateLocalImages() error {
	for i, source := range c.Config {
		if source.Type != ContainerTypeLocal {
			if source.LocalImageConfig != (LocalImageConfig{}) {
				return fmt.Errorf("containers.config[%d]: path, reference and platform require type local", i)
			}
			continue
		}
		if strings.TrimSpace(source.Path) == "" {
			return fmt.Errorf("containers.config[%d].path must be a nonblank local image path", i)
		}
		if source.Host != "" || len(source.Images) != 0 {
			return fmt.Errorf("containers.config[%d]: local image inputs use path, reference and platform instead of host and images", i)
		}
	}
	return nil
}

func (c ContainersConfig) resolveLocalPaths(root string) {
	for i, source := range c {
		if source.Type == ContainerTypeLocal && !filepath.IsAbs(source.Path) {
			c[i].Path = filepath.Join(root, source.Path)
		}
	}
}
