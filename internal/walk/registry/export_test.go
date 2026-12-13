package registry

import (
	"context"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

// Export unexported symbols for white-box testing in package registry_test.
// This file is only compiled during tests.

var Compile = compile
var WalkAll = walkAll
var WalkScopes = walkScopes
var SelectViews = selectViews
var BuildLocation = buildLocation

type Compiled = compiled

type WalkKeyOptions struct {
	KeyPath, Hive, View string
	Depth               int
}

func WalkKey(ctx context.Context, key RegistryKey, opts WalkKeyOptions, cfg model.Registry, filters Compiled, yield func(model.Entry, error) bool) bool {
	walk := registryTraversal{ctx: ctx, cfg: cfg, filters: filters, hive: opts.Hive, view: opts.View, yield: yield}
	return walk.walk(key, opts.KeyPath, opts.Depth)
}
