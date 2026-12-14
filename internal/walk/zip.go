package walk

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
)

const maxZIPScanEntries = 256

var zipSignatures = zipGlobs{include: []string{"*.RSA", "*.DSA", "*.EC", "*.PK7"}}

type zipGlobs struct {
	include          []string
	exclude          []string
	observeArchive   func(stats.CoverageReason)
	filesystemBudget *filesystemBudget
}

// Option configures a filesystem or container image walk.
type Option func(*zipGlobs)

// WithZIPGlobs replaces the default ZIP member filters. Patterns are case-insensitive
// [path.Match] globs. Slashless patterns match the base name at any depth.
// An empty include list allows all members. Exclusions take precedence.
func WithZIPGlobs(include, exclude []string) Option {
	globs := zipGlobs{include: slices.Clone(include), exclude: slices.Clone(exclude)}
	return func(target *zipGlobs) {
		target.include, target.exclude = globs.include, globs.exclude
	}
}

// WithArchiveCoverage reports a processed ZIP container with an empty reason
// and each eligible member omitted by the archive budget with a size reason.
func WithArchiveCoverage(observe func(stats.CoverageReason)) Option {
	return func(target *zipGlobs) { target.observeArchive = observe }
}

func resolveZIPGlobs(opts []Option) zipGlobs {
	globs := zipSignatures
	for _, option := range opts {
		option(&globs)
	}
	return globs
}

func (g zipGlobs) matches(name string) bool {
	name = strings.ToUpper(name)
	return !matchesZIPGlob(name, g.exclude) && (len(g.include) == 0 || matchesZIPGlob(name, g.include))
}

func (g zipGlobs) reportArchive(reason stats.CoverageReason) {
	if g.observeArchive != nil {
		g.observeArchive(reason)
	}
}

// Slashless patterns match the base name at any depth. Patterns with a slash match the full archive path.
func matchesZIPGlob(name string, patterns []string) bool {
	for _, pattern := range patterns {
		candidate := name
		if !strings.ContainsRune(pattern, '/') {
			candidate = path.Base(name)
		}
		if matched, _ := path.Match(strings.ToUpper(pattern), candidate); matched {
			return true
		}
	}
	return false
}

type zipScanBudget struct {
	selectedBytes   uint64
	selectedEntries int
}

func (b *zipScanBudget) reserve(size uint64) bool {
	if b.selectedEntries >= maxZIPScanEntries || size > model.MaxScanFileSize-b.selectedBytes {
		return false
	}
	b.selectedBytes += size
	b.selectedEntries++
	return true
}

func yieldWithZIP(ctx context.Context, counter *stats.Stats, globs zipGlobs, entry model.Entry, err error, yield func(model.Entry, error) bool) bool {
	if err != nil {
		return yield(entry, err)
	}
	reader := readZIP(entry)
	if reader == nil {
		return yield(entry, nil)
	}
	globs.reportArchive("")
	location := entry.Location()
	observation := zipArchiveObservation(entry)
	// The archive snapshot owns the member data, even after the underlying image is cleaned up.
	if r, ok := entry.(model.Releaser); ok {
		r.Release()
	}
	var budget zipScanBudget
	for _, member := range reader.File {
		if ctx.Err() != nil {
			return false
		}
		info := member.FileInfo()
		if info.IsDir() {
			continue
		}
		counter.IncFiles()
		if !info.Mode().IsRegular() || !fs.ValidPath(member.Name) || strings.ContainsAny(member.Name, "\\\x00") ||
			!globs.matches(member.Name) {
			counter.IncExcludedFiles()
			continue
		}
		if !budget.reserve(member.UncompressedSize64) {
			counter.IncExcludedFiles()
			globs.reportArchive(stats.ReasonSizeLimit)
			continue
		}
		evidence := observation
		evidence.Context.Origin.Member = member.Name
		memberPath := url.URL{Path: member.Name}
		evidence.Location += "!/" + memberPath.EscapedPath()
		if !yield(zipEntry{File: member, location: location + "!/" + member.Name, observation: evidence}, nil) {
			return false
		}
	}
	return true
}

func zipArchiveObservation(entry model.Entry) model.Observation {
	observed, ok := entry.(model.ObservedEntry)
	if !ok {
		return model.Observation{}
	}
	observation := observed.Observation()
	if observation.Context.Origin.Kind == model.OriginFile {
		observation.Context.Origin.Kind = model.OriginArchive
	}
	return observation
}

// readZIP snapshots a ZIP so members remain readable after the walker advances.
// Entries over the scan size limit or with invalid ZIP data follow the regular-file path.
func readZIP(entry model.Entry) *zip.Reader {
	info, err := entry.Stat()
	if err != nil || info.Size() < 4 || info.Size() > model.MaxScanFileSize {
		return nil
	}
	input, err := entry.Open()
	if err != nil {
		return nil
	}
	defer func() { _ = input.Close() }()

	var magic [4]byte
	if _, err := io.ReadFull(input, magic[:]); err != nil {
		return nil
	}
	if string(magic[:]) != "PK\x03\x04" && string(magic[:]) != "PK\x05\x06" {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(io.MultiReader(bytes.NewReader(magic[:]), input), model.MaxScanFileSize+1))
	if err != nil || len(data) > model.MaxScanFileSize {
		return nil
	}
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		return nil
	}
	return reader
}

type zipEntry struct {
	*zip.File
	location    string
	observation model.Observation
}

func (e zipEntry) Location() string { return e.location }

func (e zipEntry) Observation() model.Observation { return e.observation }

func (e zipEntry) Stat() (fs.FileInfo, error) { return e.FileInfo(), nil }
