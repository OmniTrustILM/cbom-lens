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
	"strings"
	"sync/atomic"

	"github.com/OmniTrustILM/cbom-lens/internal/log"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"

	"github.com/anchore/stereoscope"
	"github.com/anchore/stereoscope/pkg/file"
	"github.com/anchore/stereoscope/pkg/filetree"
	"github.com/anchore/stereoscope/pkg/filetree/filenode"
	"github.com/anchore/stereoscope/pkg/image"
	"github.com/google/go-containerregistry/pkg/name"

	"github.com/moby/moby/client"
)

// Images traverse through all defined containers and their images and all files inside
func Images(parentContext context.Context, counter *stats.Stats, configs model.ContainersConfig, opts ...Option) iter.Seq2[model.Entry, error] {
	globs := resolveZIPGlobs(opts)
	return func(yield func(model.Entry, error) bool) {
		for _, cc := range configs {
			counter.IncSources()
			ctx := log.ContextAttrs(parentContext,
				slog.Group("container",
					slog.String("name", cc.Name),
					slog.String("host", cc.Host),
				),
			)
			cli, err := newClient(ctx, cc)
			if err != nil {
				counter.IncErrSources()
				slog.WarnContext(ctx, "can't connect to container host, skipping", "error", err)
				if !yield(nil, err) {
					return
				}
				continue
			}
			slog.DebugContext(ctx, "connected to container host")
			defer func() {
				if cli != nil {
					_ = cli.Close()
				}
			}()

			// Failing to enumerate the images makes the whole host
			// unusable, so it counts as a source failure, like a refused
			// connection.
			names, err := imageNames(ctx, cli, cc)
			if err != nil {
				counter.IncErrSources()
				slog.WarnContext(ctx, "can't list images on container host, skipping", "error", err)
				if !yield(nil, err) {
					return
				}
				continue
			}

			for _, name := range names {
				img, err := stereoscope.GetImageFromSource(ctx, name, image.DockerDaemonSource, nil)
				if err != nil {
					// One unreadable image does not invalidate the
					// host, the remaining images are still scanned.
					counter.IncErrFiles()
					slog.DebugContext(ctx, "can't load image, skipping", "image", name, "error", err)
					if !yield(nil, err) {
						return
					}
					continue
				}
				if img == nil {
					slog.DebugContext(ctx, "img is nil skipping")
					continue
				}

				var ident string
				if len(img.Metadata.Tags) >= 1 {
					ident = img.Metadata.Tags[0].String()
				} else {
					ident = img.Metadata.ID
				}

				slog.DebugContext(ctx, "scanning", "image", ident)
				for entry, err := range image1(ctx, counter, cc.Name, name, img, globs) {
					if !yield(entry, err) {
						return
					}
				}
			}
		}
	}
}

// image1 walks regular files and supported ZIP members in an OCI image's squashed layers.
func image1(ctx context.Context, counter *stats.Stats, name, requested string, image *image.Image, globs zipGlobs) iter.Seq2[model.Entry, error] {
	if image == nil {
		return func(yield func(model.Entry, error) bool) {
			yield(nil, errors.New("image is nil"))
		}
	}

	origin := imageOrigin(image.Metadata, requested)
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
		_ = image.SquashedTree().Walk(fn, &cond)
	}
}

func imageOrigin(metadata image.Metadata, requested string) model.ObservationOrigin {
	origin := model.ObservationOrigin{Kind: model.OriginImage, Digest: metadata.ManifestDigest}
	if digest, err := name.NewDigest(requested); err == nil {
		origin.Scope, origin.Digest = digest.Name(), digest.DigestStr()
		return origin
	}
	origin.Scope = imageTagScope(metadata.Tags, requested)
	for _, value := range metadata.RepoDigests {
		ref, err := name.NewDigest(value)
		if err != nil {
			continue
		}
		if origin.Scope == "" {
			origin.Scope = ref.Name()
		}
		if strings.HasPrefix(origin.Scope, ref.Context().Name()+":") || origin.Scope == ref.Name() {
			origin.Digest = ref.DigestStr()
			break
		}
	}
	origin.Scope = cmp.Or(origin.Scope, origin.Digest, metadata.ID)
	return origin
}

func imageTagScope(tags []name.Tag, requested string) string {
	if len(tags) == 0 {
		return ""
	}
	if requestedTag, err := name.NewTag(requested); err == nil {
		for _, tag := range tags {
			if tag.Name() == requestedTag.Name() {
				return tag.Name()
			}
		}
	}
	return tags[0].Name()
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
	cli, err := client.New(client.WithHost(cfg.Host))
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
		return nil, fmt.Errorf("ping %s: %w", cfg.Host, err)
	}
	return cli, nil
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
	return model.Observation{Location: location.String(), Context: model.ObservationContext{Origin: e.origin}}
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
