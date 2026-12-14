//go:build !sensor_minimal

package walk

import (
	"archive/tar"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"log/slog"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/OmniTrustILM/cbom-lens/internal/log"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"

	"github.com/anchore/stereoscope/pkg/file"
	"github.com/anchore/stereoscope/pkg/filetree"
	"github.com/anchore/stereoscope/pkg/filetree/filenode"
	"github.com/anchore/stereoscope/pkg/image"
	"github.com/anchore/stereoscope/pkg/image/docker"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"

	"github.com/moby/moby/client"
)

// Images traverse through all defined containers and their images and all files inside
func Images(parentContext context.Context, counter *stats.Stats, configs model.ContainersConfig, opts ...Option) iter.Seq2[model.Entry, error] {
	return ImagesWithObserver(parentContext, counter, configs, "", nil, opts...)
}

// ImagesWithObserver reports verified images before walking their files.
func ImagesWithObserver(parentContext context.Context, counter *stats.Stats, configs model.ContainersConfig, sourceID string, observe func(model.ImageIdentity), opts ...Option) iter.Seq2[model.Entry, error] {
	return func(yield func(model.Entry, error) bool) {
		for _, config := range configs {
			for scope, err := range ImageScopes(parentContext, counter, config, sourceID, observe) {
				if !yieldImageEntries(scope, err, yield, opts...) {
					return
				}
			}
		}
	}
}

func yieldImageEntries(scope ImageScope, err error, yield func(model.Entry, error) bool, opts ...Option) bool {
	if err != nil {
		return yield(nil, err)
	}

	keepGoing := true
	_, err = scope(func(entries iter.Seq2[model.Entry, error]) {
		for entry, err := range entries {
			if !yield(entry, err) {
				keepGoing = false
				return
			}
		}
	}, nil, opts...)
	return keepGoing && (err == nil || yield(nil, err))
}

// ImageScope loads a selected image and visits its merged filesystem while
// the engine is open. The boolean reports whether an image was loaded.
type ImageScope func(visit func(iter.Seq2[model.Entry, error]), observeWalkError func(error), opts ...Option) (bool, error)

// ImageScopes yields each selected image in one engine. An iterator error
// means the engine was inaccessible or its image list could not be obtained.
// Call each scope before advancing the iterator.
func ImageScopes(parentContext context.Context, counter *stats.Stats, config model.ContainerConfig, sourceID string, observe func(model.ImageIdentity)) iter.Seq2[ImageScope, error] {
	return func(yield func(ImageScope, error) bool) {
		counter.IncSources()
		source := containerSource(config, sourceID)
		ctx := log.ContextAttrs(parentContext, slog.String("container_source", source))
		cli, err := newClient(ctx, config)
		if err != nil {
			counter.IncErrSources()
			slog.WarnContext(ctx, "can't connect to container host, skipping", "error", err)
			yield(nil, err)
			return
		}
		slog.DebugContext(ctx, "connected to container host")
		defer func() { _ = cli.Close() }()

		names, err := imageNames(ctx, cli, config)
		if err != nil {
			counter.IncErrSources()
			slog.WarnContext(ctx, "can't list images on container host, skipping", "error", err)
			yield(nil, err)
			return
		}
		for _, reference := range names {
			scope := newImageScope(ctx, counter, config, cli, source, reference, observe)
			if !yield(scope, nil) {
				return
			}
		}
	}
}

func newImageScope(ctx context.Context, counter *stats.Stats, config model.ContainerConfig, cli *client.Client, source, reference string, observe func(model.ImageIdentity)) ImageScope {
	return func(visit func(iter.Seq2[model.Entry, error]), observeWalkError func(error), opts ...Option) (bool, error) {
		img, err := loadImage(ctx, cli, reference)
		if err != nil {
			counter.IncErrFiles()
			slog.DebugContext(ctx, "can't load image, skipping", "image", reference, "error", err)
			return false, err
		}
		if img == nil {
			slog.DebugContext(ctx, "img is nil skipping")
			return false, nil
		}

		ident := img.Metadata.ID
		if len(img.Metadata.Tags) != 0 {
			ident = img.Metadata.Tags[0].String()
		}
		slog.DebugContext(ctx, "scanning", "image", ident)
		origin := resolvedImageOrigin(ctx, cli, img.Metadata, reference, len(config.Images) == 0)
		origin.Source = source
		if observe != nil && origin.Image.Repository != "" {
			observe(origin.Image)
		}
		visit(image1(ctx, counter, config.Name, img, origin, resolveZIPGlobs(opts), observeWalkError))
		return true, nil
	}
}

// image1 walks regular files and supported ZIP members in an OCI image's squashed layers.
func image1(ctx context.Context, counter *stats.Stats, name string, image *image.Image, origin model.ObservationOrigin, globs zipGlobs, observeWalkError func(error)) iter.Seq2[model.Entry, error] {
	if image == nil {
		return func(yield func(model.Entry, error) bool) {
			yield(nil, errors.New("image is nil"))
		}
	}

	return func(yield func(model.Entry, error) bool) {
		refs := newImageRefs(func() {
			if err := image.Cleanup(); err != nil {
				slog.DebugContext(ctx, "can't clean up image", "error", err)
			}
		})
		defer refs.release()
		done := make(chan struct{})
		fn := func(path file.Path, node filenode.FileNode) error {
			counter.IncFiles()
			if node.FileType != file.TypeRegular || isHardLink(image, node) {
				counter.IncExcludedFiles()
				return nil
			}
			refs.acquire()
			entry := dentry{name: name, node: node, image: image, refs: refs, origin: origin}
			if !yieldWithZIP(ctx, counter, globs, entry, nil, yield) {
				close(done)
			}
			return nil
		}
		cond := filetree.WalkConditions{
			ShouldTerminate: func(_ file.Path, _ filenode.FileNode) bool {
				select {
				case <-ctx.Done():
					return true
				case <-done:
					return true
				default:
					return false
				}
			},
			ShouldVisit: func(path file.Path, node filenode.FileNode) bool {
				return !node.IsLink()
			},
			ShouldContinueBranch: func(_ file.Path, node filenode.FileNode) bool {
				return !node.IsLink()
			},
			LinkOptions: nil,
		}
		if err := image.SquashedTree().Walk(fn, &cond); err != nil && observeWalkError != nil {
			observeWalkError(err)
		}
	}
}

func imageOrigin(metadata image.Metadata, requested string) model.ObservationOrigin {
	origin := model.ObservationOrigin{Kind: model.OriginImage, Scope: metadata.ID, Digest: metadata.ManifestDigest}
	if ref, err := name.ParseReference(requested); err == nil && !isImageID(metadata, requested, ref.Name()) {
		origin.Scope = ref.Name()
	}
	return origin
}

func isImageID(metadata image.Metadata, requested, normalizedRef string) bool {
	if _, err := v1.NewHash(requested); err == nil {
		return true
	}
	prefix := strings.TrimPrefix(requested, "sha256:")
	if prefix == "" || !strings.HasPrefix(strings.TrimPrefix(metadata.ID, "sha256:"), prefix) {
		return false
	}
	return !slices.ContainsFunc(metadata.Tags, func(tag name.Tag) bool { return tag.Name() == normalizedRef })
}

// isHardLink reports whether the layer tar recorded node as a hardlink. Since
// stereoscope v0.3.1 such a node carries the type and contents of the file it
// names, which is walked on its own; the original tar header is kept as Sys().
func isHardLink(img *image.Image, node filenode.FileNode) bool {
	if node.Reference == nil {
		return false
	}
	entry, err := img.FileCatalog.Get(*node.Reference)
	if err != nil {
		return false
	}
	hdr, ok := entry.Sys().(*tar.Header)
	return ok && hdr.Typeflag == tar.TypeLink
}

// imageRefs cleans an image up once the walk over it and the scan of every
// entry it yielded have finished. Stereoscope keeps a descriptor open for each
// layer, and the unpacked layers on disk, until Image.Cleanup.
type imageRefs struct {
	cleanup func()
	refs    atomic.Int64
}

// newImageRefs returns imageRefs holding the walker's own reference.
func newImageRefs(cleanup func()) *imageRefs {
	r := &imageRefs{cleanup: cleanup}
	r.refs.Store(1)
	return r
}

func (r *imageRefs) acquire() {
	r.refs.Add(1)
}

func (r *imageRefs) release() {
	if r.refs.Add(-1) == 0 {
		r.cleanup()
	}
}

func newClient(ctx context.Context, cfg model.ContainerConfig) (*client.Client, error) {
	var options []client.Opt
	if cfg.Host != "" && cfg.Host == os.Getenv("DOCKER_HOST") {
		options = append(options, client.WithTLSClientConfigFromEnv(), client.WithAPIVersionFromEnv())
	}
	cli, err := client.New(append(options, client.WithHost(cfg.Host))...)
	if err != nil {
		return nil, err
	}

	// client.New starts at the client's maximum API version and negotiates
	// lazily inside the first request, where the negotiation error is
	// discarded — an unreachable or too old daemon would then fail with a
	// confusing "client version is too new" instead of a connection error.
	// Negotiate here so an unusable host is reported as one.
	//
	// A daemon answering the ping without an Api-Version header (a proxy,
	// typically) keeps the client at its maximum version: the moby client
	// offers no way to detect that, so such a host is treated as usable.
	if _, err := cli.Ping(ctx, client.PingOptions{NegotiateAPIVersion: true}); err != nil {
		_ = cli.Close()
		return nil, fmt.Errorf("ping container engine: %w", err)
	}
	return cli, nil
}

// The provider closes its client after export. The walker owns this client
// and still needs it to inspect the loaded image and reach the next target.
type borrowedDockerClient struct{ client.APIClient }

func (borrowedDockerClient) Close() error { return nil }

func loadImage(ctx context.Context, cli *client.Client, reference string) (*image.Image, error) {
	tempDirs := file.NewTempDirGenerator("cbom-lens-image")
	provider := docker.NewAPIClientProvider(image.DockerDaemonSource, tempDirs, reference, nil, func() (client.APIClient, error) {
		return borrowedDockerClient{cli}, nil
	})
	img, err := provider.Provide(ctx)
	if img == nil || err != nil {
		return nil, errors.Join(err, img.Cleanup(), tempDirs.Cleanup())
	}
	return img, nil
}

// imageNames returns the images to scan on the host: the configured ones, or
// everything the daemon reports when none are configured.
func imageNames(ctx context.Context, cli *client.Client, cfg model.ContainerConfig) ([]string, error) {
	if len(cfg.Images) > 0 {
		return cfg.Images, nil
	}

	res, err := cli.ImageList(ctx, client.ImageListOptions{All: false})
	if err != nil {
		return nil, fmt.Errorf("listing images: %w", err)
	}

	names := make([]string, 0, len(res.Items))
	for _, dimg := range res.Items {
		names = append(names, dimg.ID)
	}
	return names, nil
}

// dentry implements model.Entry for an image file node
// uses OpenReference and FileCatalog.Get for Open/Stat operations
type dentry struct {
	name   string
	node   filenode.FileNode
	image  *image.Image
	refs   *imageRefs
	origin model.ObservationOrigin
}

// Release tells the image that this entry has been scanned.
func (e dentry) Release() {
	e.refs.release()
}

func (e dentry) Location() string {
	var imageRef string

	if len(e.image.Metadata.Tags) >= 1 {
		imageRef = e.image.Metadata.Tags[0].Identifier()
	} else {
		imageRef = e.image.Metadata.ManifestDigest
	}

	return "container://" + e.name + "/" + imageRef + string(e.node.RealPath)
}

func (e dentry) Observation() model.Observation {
	host := cmp.Or(e.name, "image")
	if strings.Trim(host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") != "" {
		host = "image"
	}
	location := url.URL{Scheme: "container", Host: host, Path: "/" + e.origin.Scope + string(e.node.RealPath)}
	origin := e.origin
	if e.image != nil && e.image.FileCatalog != nil && e.node.Reference != nil {
		if layer := e.image.FileCatalog.Layer(*e.node.Reference); layer != nil {
			origin.LayerDiffID = layer.Metadata.Digest
		}
	}
	return model.Observation{Location: location.String(), Context: model.ObservationContext{Origin: origin}}
}

func (e dentry) Open() (io.ReadCloser, error) {
	return e.image.OpenReference(*e.node.Reference)
}

func (e dentry) Stat() (fs.FileInfo, error) {
	entry, err := e.image.FileCatalog.Get(*e.node.Reference)
	if err != nil {
		return nil, err
	}
	return entry.FileInfo, nil
}
