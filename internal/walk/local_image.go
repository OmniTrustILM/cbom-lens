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

// LocalImage walks the final filesystem of one selected local image.
func LocalImage(ctx context.Context, counter *stats.Stats, config model.LocalImageConfig, observe func(model.ImageIdentity), opts ...Option) iter.Seq2[model.Entry, error] {
	return LocalImageWithCoverage(ctx, counter, config, observe, nil, opts...)
}

// LocalImageWithCoverage also reports visible files excluded by size or type.
func LocalImageWithCoverage(ctx context.Context, counter *stats.Stats, config model.LocalImageConfig, observe func(model.ImageIdentity), observeExcluded func(stats.CoverageReason), opts ...Option) iter.Seq2[model.Entry, error] {
	globs := resolveZIPGlobs(opts)
	return func(yield func(model.Entry, error) bool) {
		image := openLocalImage(ctx, counter, config, yield)
		if image == nil {
			return
		}
		refs := newImageRefs(func() { _ = image.Close() })
		defer refs.release()

		origin := localImageOrigin(image)
		if observe != nil && origin.Image.Repository != "" {
			observe(origin.Image)
		}

		recordLocalImageExclusions(counter, observeExcluded, image.OversizedFiles, stats.ReasonSizeLimit)
		recordLocalImageExclusions(counter, observeExcluded, image.SpecialFiles, stats.ReasonUnsupported)

		for _, file := range image.Files {
			if ctx.Err() != nil {
				return
			}
			counter.IncFiles()
			refs.acquire()
			entry := localImageEntry{file: file, refs: refs, origin: origin}
			if !yieldWithZIP(ctx, counter, globs, entry, nil, yield) {
				return
			}
		}
	}
}

func openLocalImage(ctx context.Context, counter *stats.Stats, config model.LocalImageConfig, yield func(model.Entry, error) bool) *imagesource.Image {
	counter.IncSources()
	image, err := imagesource.Open(ctx, config.Path, config.Reference, config.Platform, model.MaxScanFileSize)
	if err == nil {
		return image
	}
	if ctx.Err() == nil {
		counter.IncErrSources()
		yield(nil, fmt.Errorf("%w: %w", ErrLocalImageInput, err))
	}
	return nil
}

func localImageOrigin(image *imagesource.Image) model.ObservationOrigin {
	origin := model.ObservationOrigin{
		Kind: model.OriginImage, Scope: image.Reference, Digest: image.ManifestDigest,
		ConfigDigest: image.ConfigDigest, Platform: image.Platform,
	}
	if image.Repository != "" && image.ManifestDigest != "" {
		origin.Image = model.ImageIdentity{Repository: image.Repository, Digest: image.ManifestDigest}
	}
	return origin
}

func recordLocalImageExclusions(counter *stats.Stats, observe func(stats.CoverageReason), count int, reason stats.CoverageReason) {
	for range count {
		counter.IncFiles()
		counter.IncExcludedFiles()
		if observe != nil {
			observe(reason)
		}
	}
}

type localImageEntry struct {
	file   imagesource.File
	refs   *imageRefs
	origin model.ObservationOrigin
}

func (e localImageEntry) Release() { e.refs.release() }

func (e localImageEntry) Location() string {
	uri := url.URL{Scheme: "container", Host: "local", Path: "/" + e.origin.Scope + "/" + e.file.Path}
	return uri.String()
}

func (e localImageEntry) Observation() model.Observation {
	origin := e.origin
	origin.LayerDiffID = e.file.DiffID
	return model.Observation{Location: e.Location(), Context: model.ObservationContext{Origin: origin}}
}

func (e localImageEntry) Open() (io.ReadCloser, error) { return e.file.Open(), nil }
func (e localImageEntry) Stat() (fs.FileInfo, error)   { return e.file.Info, nil }
