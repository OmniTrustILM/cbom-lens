//go:build !sensor_minimal

package walk

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"net/url"

	"github.com/OmniTrustILM/cbom-lens/internal/imagesource"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
)

// ErrLocalImageInput indicates that no files could be walked for a local image.
var ErrLocalImageInput = errors.New("opening local image")

// ErrRegistryImageInput indicates that a registry image could not be opened.
var ErrRegistryImageInput = errors.New("opening registry image")

// LocalImage walks the final filesystem of one selected local image.
func LocalImage(ctx context.Context, counter *stats.Stats, config model.LocalImageConfig, observe func(model.ImageIdentity), opts ...Option) iter.Seq2[model.Entry, error] {
	return LocalImageWithCoverage(ctx, counter, config, observe, nil, opts...)
}

// LocalImageWithCoverage also reports visible files excluded by size or type.
func LocalImageWithCoverage(ctx context.Context, counter *stats.Stats, config model.LocalImageConfig, observe func(model.ImageIdentity), observeExcluded func(stats.CoverageReason), opts ...Option) iter.Seq2[model.Entry, error] {
	return inspectImage(ctx, counter, func() (*imagesource.Image, error) {
		return imagesource.Open(ctx, config.Path, config.Reference, config.Platform, model.MaxScanFileSize)
	}, ErrLocalImageInput, observe, observeExcluded, opts)
}

// RegistryImageWithCoverage walks the verified filesystem of one registry image.
func RegistryImageWithCoverage(ctx context.Context, counter *stats.Stats, reference, platform string, observe func(model.ImageIdentity), observeExcluded func(stats.CoverageReason), opts ...Option) iter.Seq2[model.Entry, error] {
	return inspectImage(ctx, counter, func() (*imagesource.Image, error) {
		return imagesource.OpenRegistry(ctx, reference, platform, model.MaxScanFileSize)
	}, ErrRegistryImageInput, observe, observeExcluded, opts)
}

func inspectImage(ctx context.Context, counter *stats.Stats, open func() (*imagesource.Image, error), failure error, observe func(model.ImageIdentity), observeExcluded func(stats.CoverageReason), opts []Option) iter.Seq2[model.Entry, error] {
	globs := resolveZIPGlobs(opts)
	return func(yield func(model.Entry, error) bool) {
		image := openImage(ctx, counter, open, failure, yield)
		if image == nil {
			return
		}
		refs := newImageRefs(func() { _ = image.Close() })
		defer refs.release()

		origin := snapshotImageOrigin(image)
		if observe != nil && origin.Image.Repository != "" {
			observe(origin.Image)
		}

		recordImageExclusions(counter, observeExcluded, image.OversizedFiles, stats.ReasonSizeLimit)
		recordImageExclusions(counter, observeExcluded, image.SpecialFiles, stats.ReasonUnsupported)

		for _, file := range image.Files {
			if ctx.Err() != nil {
				return
			}
			counter.IncFiles()
			refs.acquire()
			entry := snapshotImageEntry{file: file, refs: refs, origin: origin}
			if !yieldWithZIP(ctx, counter, globs, entry, nil, yield) {
				return
			}
		}
	}
}

func openImage(ctx context.Context, counter *stats.Stats, open func() (*imagesource.Image, error), failure error, yield func(model.Entry, error) bool) *imagesource.Image {
	counter.IncSources()
	image, err := open()
	if err == nil {
		return image
	}
	if ctx.Err() == nil {
		counter.IncErrSources()
		yield(nil, fmt.Errorf("%w: %w", failure, err))
	}
	return nil
}

func snapshotImageOrigin(image *imagesource.Image) model.ObservationOrigin {
	origin := model.ObservationOrigin{
		Kind: model.OriginImage, Source: image.Source, Scope: image.Reference, Digest: image.ManifestDigest,
		ConfigDigest: image.ConfigDigest, Platform: image.Platform,
	}
	if image.Repository != "" && image.ManifestDigest != "" {
		origin.Image = model.ImageIdentity{Repository: image.Repository, Digest: image.ManifestDigest}
	}
	return origin
}

func recordImageExclusions(counter *stats.Stats, observe func(stats.CoverageReason), count int, reason stats.CoverageReason) {
	for range count {
		counter.IncFiles()
		counter.IncExcludedFiles()
		if observe != nil {
			observe(reason)
		}
	}
}

type snapshotImageEntry struct {
	file   imagesource.File
	refs   *imageRefs
	origin model.ObservationOrigin
}

func (e snapshotImageEntry) Release() { e.refs.release() }

func (e snapshotImageEntry) Location() string {
	authority := e.origin.Source
	if authority == "" {
		authority = "local"
	}
	uri := url.URL{Scheme: "container", Host: authority, Path: "/" + e.origin.Scope + "/" + e.file.Path}
	return uri.String()
}

func (e snapshotImageEntry) Observation() model.Observation {
	origin := e.origin
	origin.LayerDiffID = e.file.DiffID
	return model.Observation{Location: e.Location(), Context: model.ObservationContext{Origin: origin}}
}

func (e snapshotImageEntry) Open() (io.ReadCloser, error) { return e.file.Open(), nil }
func (e snapshotImageEntry) Stat() (fs.FileInfo, error)   { return e.file.Info, nil }
