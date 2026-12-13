//go:build !windows

package registry

import (
	"context"
	"iter"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
)

// Walk yields a single error on non-Windows platforms when the registry
// scanner is enabled, because the Windows registry is not available.
func Walk(_ context.Context, _ *stats.Stats, cfg model.Registry) iter.Seq2[model.Entry, error] {
	return func(yield func(model.Entry, error) bool) {
		if cfg.Enabled {
			yield(nil, ErrUnavailable)
		}
	}
}

// Scopes reports unavailable capability for each selected subtree and view.
func Scopes(_ context.Context, _ *stats.Stats, cfg model.Registry) iter.Seq2[Scope, error] {
	return func(yield func(Scope, error) bool) {
		if !cfg.Enabled {
			return
		}
		views := selectViews(cfg, 0, 0)
		for range cfg.Paths {
			for range views {
				if !yield(nil, ErrUnavailable) {
					return
				}
			}
		}
	}
}
