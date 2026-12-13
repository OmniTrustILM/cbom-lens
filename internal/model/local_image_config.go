package model

import (
	"fmt"
	"path/filepath"
	"strings"
)

// LocalImageConfig holds selectors for single-image inputs. Path applies to local inputs.
type LocalImageConfig struct {
	Path      string `json:"path,omitempty" yaml:"path,omitempty"`
	Reference string `json:"reference,omitempty" yaml:"reference,omitempty"`
	Platform  string `json:"platform,omitempty" yaml:"platform,omitempty"`
}

// ValidateImageInputs checks the selectors for local, registry and engine sources.
func (c Containers) ValidateImageInputs() error {
	for i, source := range c.Config {
		switch source.Type {
		case ContainerTypeLocal:
			if strings.TrimSpace(source.Path) == "" {
				return fmt.Errorf("containers.config[%d].path must be a nonblank local image path", i)
			}
			if source.Host != "" || len(source.Images) != 0 {
				return fmt.Errorf("containers.config[%d]: local image inputs use path, reference and platform instead of host and images", i)
			}
		case ContainerTypeRegistry:
			if strings.TrimSpace(source.Reference) == "" {
				return fmt.Errorf("containers.config[%d].reference must be a nonblank registry image reference", i)
			}
			if source.Path != "" || source.Host != "" || len(source.Images) != 0 {
				return fmt.Errorf("containers.config[%d]: registry image inputs use reference and platform instead of path, host and images", i)
			}
		default:
			if source.LocalImageConfig != (LocalImageConfig{}) {
				return fmt.Errorf("containers.config[%d]: path, reference and platform require a single-image source", i)
			}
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
