package registry

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
)

// Windows REG_* type constants. These are fixed Windows API values.
const (
	regSZ       uint32 = 1
	regExpandSZ uint32 = 2
	regBinary   uint32 = 3
	regMultiSZ  uint32 = 7
)

// compiled holds pre-compiled regex filters.
type compiled struct {
	includeKeys   []*regexp.Regexp
	excludeKeys   []*regexp.Regexp
	includeValues []*regexp.Regexp
	excludeValues []*regexp.Regexp
}

// compile pre-compiles all regex patterns in the Registry config.
// Returns an error immediately if any pattern is invalid.
func compile(cfg model.Registry) (compiled, error) {
	var c compiled
	var err error
	if c.includeKeys, err = compileAll(cfg.Include.Keys); err != nil {
		return c, fmt.Errorf("registry include.keys: %w", err)
	}
	if c.excludeKeys, err = compileAll(cfg.Exclude.Keys); err != nil {
		return c, fmt.Errorf("registry exclude.keys: %w", err)
	}
	if c.includeValues, err = compileAll(cfg.Include.Values); err != nil {
		return c, fmt.Errorf("registry include.values: %w", err)
	}
	if c.excludeValues, err = compileAll(cfg.Exclude.Values); err != nil {
		return c, fmt.Errorf("registry exclude.values: %w", err)
	}
	return c, nil
}

func compileAll(patterns []string) ([]*regexp.Regexp, error) {
	out := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		r, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("invalid pattern %q: %w", p, err)
		}
		out = append(out, r)
	}
	return out, nil
}

// matchesAny reports whether s matches any of the compiled patterns.
func matchesAny(s string, patterns []*regexp.Regexp) bool {
	for _, p := range patterns {
		if p.MatchString(s) {
			return true
		}
	}
	return false
}

// valueAllowed reports whether a value name passes the include/exclude value filters.
func valueAllowed(name string, c compiled) bool {
	if len(c.includeValues) > 0 && !matchesAny(name, c.includeValues) {
		return false
	}
	if len(c.excludeValues) > 0 && matchesAny(name, c.excludeValues) {
		return false
	}
	return true
}

// normaliseKey converts backslash separators to forward slashes for URI embedding.
func normaliseKey(keyPath string) string {
	return strings.ReplaceAll(keyPath, `\`, "/")
}

type registryTraversal struct {
	cfg     model.Registry
	filters compiled
	hive    string
	view    string
	observe func(stats.CoverageReason)
	yield   func(model.Entry, error) bool
}

func (w registryTraversal) walk(ctx context.Context, key RegistryKey, keyPath string, depth int) bool {
	if ctx.Err() != nil {
		return false
	}
	normPath := normaliseKey(keyPath)
	if matchesAny(normPath, w.filters.excludeKeys) {
		return true
	}

	// Include filters select values while allowing descent to matching subkeys.
	if (len(w.filters.includeKeys) == 0 || matchesAny(normPath, w.filters.includeKeys)) &&
		!w.walkValues(ctx, key, keyPath, normPath) {
		return false
	}
	if w.cfg.MaxDepth > 0 && depth >= w.cfg.MaxDepth {
		return true
	}
	return w.walkSubkeys(ctx, key, keyPath, normPath, depth)
}

func (w registryTraversal) walkValues(ctx context.Context, key RegistryKey, keyPath, normPath string) bool {
	names, err := key.ReadValueNames()
	if err != nil && !w.yield(nil, fmt.Errorf("registry: ReadValueNames %s:%s/%s: %w", w.hive, w.view, normPath, err)) {
		return false
	}
	for _, name := range names {
		if ctx.Err() != nil {
			return false
		}
		if valueAllowed(name, w.filters) && !w.walkValue(key, keyPath, normPath, name) {
			return false
		}
	}
	return true
}

func (w registryTraversal) walkValue(key RegistryKey, keyPath, normPath, name string) bool {
	maxSize := w.cfg.MaxValueSize
	if maxSize > 0 {
		// Read metadata before allocating a value's payload.
		size, err := key.ReadValueSize(name)
		if err != nil {
			return w.yield(nil, fmt.Errorf("%s:%s/%s: %w", w.hive, w.view, normPath, err))
		}
		if size > int64(maxSize) {
			w.observeOversizedValue(key, name)
			return true
		}
	}
	data, ok, err := convertValue(key, name)
	if err != nil {
		return w.yield(nil, fmt.Errorf("%s:%s/%s: %w", w.hive, w.view, normPath, err))
	}
	if !ok {
		return true
	}
	// The stored byte count can differ from the converted UTF-8 length.
	if maxSize > 0 && len(data) > maxSize {
		if w.observe != nil {
			w.observe(stats.ReasonSizeLimit)
		}
		return true
	}
	statName := name
	if statName == "" {
		statName = "(Default)"
	}
	return w.yield(registryEntry{
		location: buildLocation(w.hive, w.view, keyPath, name),
		scope:    w.hive + ":" + w.view,
		name:     statName,
		data:     data,
	}, nil)
}

func (w registryTraversal) observeOversizedValue(key RegistryKey, name string) {
	if w.observe == nil {
		return
	}
	valType, err := key.ReadValueType(name)
	switch {
	case err != nil:
		w.observe(stats.ReasonReadError)
	case contentValueType(valType) != 0:
		w.observe(stats.ReasonSizeLimit)
	}
}

func (w registryTraversal) walkSubkeys(ctx context.Context, key RegistryKey, keyPath, normPath string, depth int) bool {
	names, err := key.ReadSubKeyNames()
	if err != nil {
		return w.yield(nil, fmt.Errorf("registry: ReadSubKeyNames %s:%s/%s: %w", w.hive, w.view, normPath, err))
	}
	for _, name := range names {
		if ctx.Err() != nil {
			return false
		}
		subPath := name
		if keyPath != "" {
			subPath = keyPath + "\\" + name
		}
		normSubPath := normaliseKey(subPath)
		if matchesAny(normSubPath, w.filters.excludeKeys) {
			continue
		}
		if !w.walkSubkey(ctx, key, name, subPath, normSubPath, depth+1) {
			return false
		}
	}
	return true
}

func (w registryTraversal) walkSubkey(ctx context.Context, key RegistryKey, name, subPath, normSubPath string, depth int) bool {
	subKey, err := key.OpenSubKey(name)
	if err != nil {
		return w.yield(nil, fmt.Errorf("registry: OpenSubKey %s:%s/%s: %w", w.hive, w.view, normSubPath, err))
	}
	defer func() { _ = subKey.Close() }()
	return w.walk(ctx, subKey, subPath, depth)
}

func contentValueType(valType uint32) uint32 {
	switch valType {
	case regSZ, regExpandSZ:
		return regSZ
	case regBinary, regMultiSZ:
		return valType
	default:
		return 0
	}
}

// convertValue reads and converts a registry value to bytes.
// Returns (bytes, true, nil) for supported types on success.
// Returns (nil, false, nil) for unsupported types (silently skipped).
// Returns (nil, false, err) when a read error occurs — the caller should propagate the error.
func convertValue(key RegistryKey, name string) ([]byte, bool, error) {
	valType, err := key.ReadValueType(name)
	if err != nil {
		return nil, false, fmt.Errorf("registry: ReadValueType %s: %w", name, err)
	}
	switch contentValueType(valType) {
	case regBinary:
		b, err := key.ReadBinaryValue(name)
		if err != nil {
			return nil, false, fmt.Errorf("registry: ReadBinaryValue %s: %w", name, err)
		}
		return b, true, nil
	case regSZ:
		s, err := key.ReadStringValue(name)
		if err != nil {
			return nil, false, fmt.Errorf("registry: ReadStringValue %s: %w", name, err)
		}
		return []byte(s), true, nil
	case regMultiSZ:
		ss, err := key.ReadStringsValue(name)
		if err != nil {
			return nil, false, fmt.Errorf("registry: ReadStringsValue %s: %w", name, err)
		}
		return []byte(strings.Join(ss, "\n")), true, nil
	default:
		return nil, false, nil // unsupported type — silently skip
	}
}

// buildLocation renders the registry:// URI for a value. keyPath is the raw
// backslash-separated key path; it is split on the backslash separator and each
// segment — plus the value name — is percent-escaped. Splitting before escaping
// (rather than after backslash→slash normalisation) keeps a literal '/' inside a
// name distinct from the '\' nesting separator. The synthetic "(Default)" label
// for the unnamed default value is emitted verbatim.
func buildLocation(hive, view, keyPath, name string) string {
	var sb strings.Builder
	sb.WriteString("registry://")
	sb.WriteString(hive)
	sb.WriteByte(':')
	sb.WriteString(view)
	if keyPath != "" {
		for _, seg := range strings.Split(keyPath, `\`) {
			sb.WriteByte('/')
			sb.WriteString(url.PathEscape(seg))
		}
	}
	sb.WriteByte('/')
	if name == "" {
		sb.WriteString("(Default)")
	} else {
		sb.WriteString(url.PathEscape(name))
	}
	return sb.String()
}

// regView identifies a registry view to scan. access holds the platform's
// KEY_WOW64_* access mask; label is the URI token ("64" or "32").
type regView struct {
	access uint32
	label  string
}

// selectViews returns the registry views to scan. The 64-bit view is always
// included; the 32-bit view is appended only when WOW64 dual scanning is
// enabled. The access masks are passed in so this stays platform-neutral and
// unit-testable.
func selectViews(cfg model.Registry, access64, access32 uint32) []regView {
	views := []regView{{access: access64, label: "64"}}
	if cfg.WOW64 {
		views = append(views, regView{access: access32, label: "32"})
	}
	return views
}

// ErrUnavailable means the Registry scanner is unavailable on this platform.
var ErrUnavailable = errors.New("registry scanner is only supported on Windows")

// Scope visits one configured Registry subtree and view. The optional observer
// receives coverage reasons for omitted values and failures to identify their types.
type Scope func(observe func(stats.CoverageReason)) iter.Seq2[model.Entry, error]

type openRegistryKey func(hive, key string, access uint32) (RegistryKey, error)

// walkAll preserves the flat walker for callers that do not track scopes.
func walkAll(ctx context.Context, counter *stats.Stats, cfg model.Registry, views []regView, open openRegistryKey, yield func(model.Entry, error) bool) {
	for scope, err := range walkScopes(ctx, counter, cfg, views, open) {
		if err != nil {
			yield(nil, err)
			return
		}
		if ctx.Err() != nil {
			return
		}
		for entry, err := range scope(nil) {
			if !yield(entry, err) {
				return
			}
		}
	}
}

// walkScopes keeps the Registry opener injectable so views and failures can
// be exercised on any host.
func walkScopes(ctx context.Context, counter *stats.Stats, cfg model.Registry, views []regView, open openRegistryKey) iter.Seq2[Scope, error] {
	return func(yield func(Scope, error) bool) {
		if !cfg.Enabled {
			return
		}
		filters, err := compile(cfg)
		if err != nil {
			yieldInvalidScopes(cfg.Paths, views, err, yield)
			return
		}
		for _, path := range cfg.Paths {
			for _, view := range views {
				walk := registryTraversal{cfg: cfg, filters: filters, hive: path.Hive, view: view.label}
				if !yield(func(observe func(stats.CoverageReason)) iter.Seq2[model.Entry, error] {
					return walk.entries(ctx, counter, path.Key, view.access, open, observe)
				}, nil) {
					return
				}
			}
		}
	}
}

func yieldInvalidScopes(paths []model.RegistryPath, views []regView, err error, yield func(Scope, error) bool) {
	if len(paths) == 0 {
		yield(nil, err)
		return
	}
	for range paths {
		for range views {
			if !yield(nil, err) {
				return
			}
		}
	}
}

func (w registryTraversal) entries(ctx context.Context, counter *stats.Stats, keyPath string, access uint32, open openRegistryKey, observe func(stats.CoverageReason)) iter.Seq2[model.Entry, error] {
	return func(yield func(model.Entry, error) bool) {
		if ctx.Err() != nil {
			return
		}
		counter.IncSources()
		key, err := open(w.hive, keyPath, access)
		if err != nil {
			counter.IncErrSources()
			yield(nil, fmt.Errorf("registry: open %s\\%s: %w", w.hive, keyPath, err))
			return
		}
		defer func() { _ = key.Close() }()
		walk := w
		walk.observe = observe
		walk.yield = func(entry model.Entry, err error) bool {
			if err != nil {
				counter.IncErrFiles()
			} else {
				counter.IncFiles()
			}
			return yield(entry, err)
		}
		walk.walk(ctx, key, keyPath, 0)
	}
}

// registryEntry implements model.Entry for a single registry value.
type registryEntry struct {
	location string
	scope    string
	name     string // raw value name ("(Default)" for the unnamed default value)
	data     []byte
}

func (e registryEntry) Location() string { return e.location }

func (e registryEntry) Observation() model.Observation {
	return model.Observation{
		Location: e.location,
		Context:  model.ObservationContext{Origin: model.ObservationOrigin{Kind: model.OriginRegistry, Scope: e.scope}},
	}
}

func (e registryEntry) Open() (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(e.data)), nil
}

func (e registryEntry) Stat() (fs.FileInfo, error) {
	return registryStat{name: e.name, size: int64(len(e.data))}, nil
}

// registryStat is a minimal fs.FileInfo for a registry value.
type registryStat struct {
	name string
	size int64
}

func (s registryStat) Name() string       { return s.name }
func (s registryStat) Size() int64        { return s.size }
func (s registryStat) Mode() fs.FileMode  { return 0 }
func (s registryStat) ModTime() time.Time { return time.Time{} }
func (s registryStat) IsDir() bool        { return false }
func (s registryStat) Sys() any           { return nil }
