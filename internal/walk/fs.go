package walk

import (
	"context"
	"io"
	"io/fs"
	"iter"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
)

// Roots is a convenience wrapper around FS for os.Root. See FS for details.
func Roots(ctx context.Context, counter *stats.Stats, roots ...*os.Root) iter.Seq2[model.Entry, error] {
	return func(yield func(model.Entry, error) bool) {
		for _, root := range roots {
			for entry, err := range Root(ctx, counter, root) {
				if !yield(entry, err) {
					return
				}
			}
		}
	}
}

// WithFilesystemVisit counts visits before inspecting directory entries. Returning false ends the walk.
func WithFilesystemVisit(visit func() bool) Option {
	return func(options *zipGlobs) { options.visitFilesystem = visit }
}

// Root walks a borrowed filesystem root with the supplied options.
func Root(ctx context.Context, counter *stats.Stats, root *os.Root, opts ...Option) iter.Seq2[model.Entry, error] {
	scope := root.Name()
	if absolute, err := filepath.Abs(scope); err == nil {
		scope = absolute
	}
	return walkFS(ctx, counter, root.FS(), root.Name(), scope, root, opts...)
}

// FS walks regular files and supported ZIP members in the filesystem rooted at root.
// Locations are prefixed with the filesystem name. The walk does not follow symlinks.
func FS(ctx context.Context, counter *stats.Stats, root fs.FS, name string, opts ...Option) iter.Seq2[model.Entry, error] {
	return walkFS(ctx, counter, root, name, name, nil, opts...)
}

func walkFS(ctx context.Context, counter *stats.Stats, root fs.FS, name, scope string, source *os.Root, opts ...Option) iter.Seq2[model.Entry, error] {
	if root == nil {
		slog.WarnContext(ctx, "root is nil: not iterating")
		return nil
	}
	globs := resolveZIPGlobs(opts)

	return func(yield func(model.Entry, error) bool) {
		fn := func(path string, d fs.DirEntry, err error) error {
			if ctx.Err() != nil || globs.visitFilesystem != nil && !globs.visitFilesystem() {
				return fs.SkipAll
			}
			entry := fsEntry{
				root:    root,
				source:  source,
				abspath: filepath.Join(name, path),
				path:    path,
				scope:   scope,
			}
			eligible, yieldErr := entry.inspect(d, err, counter)
			if !eligible {
				return nil
			}

			if !yieldWithZIP(ctx, counter, globs, entry, yieldErr, yield) {
				return fs.SkipAll
			}
			return nil
		}
		_ = fs.WalkDir(root, ".", fn)
	}
}

// fsEntry implements model.Entry for a filesystem
// it uses root.Open to open the file
type fsEntry struct {
	root    fs.FS
	source  *os.Root
	abspath string
	path    string
	scope   string
	info    fs.FileInfo
	infoErr error
}

// inspect records file metadata and reports whether the walk should yield the entry or its error.
func (e *fsEntry) inspect(d fs.DirEntry, walkErr error, counter *stats.Stats) (bool, error) {
	if d != nil && !d.IsDir() {
		counter.IncFiles()
	}
	if walkErr != nil {
		return true, walkErr
	}
	info, err := d.Info()
	if err != nil {
		counter.IncErrFiles()
		e.infoErr = err
		return true, err
	}
	if info.Mode().IsRegular() {
		e.info = info
		return true, nil
	}
	if !info.IsDir() {
		counter.IncExcludedFiles()
	}
	return false, nil
}

// returns the filesystem:///absolute/path/to/the/file
func (e fsEntry) Location() string {
	return "filesystem://" + e.abspath
}

func (e fsEntry) Observation() model.Observation {
	return model.FilesystemObservation(e.scope, e.path)
}

// FilesystemSource returns the borrowed root and slash-separated name for
// entries from Roots. Generic filesystems have no trusted root.
func (e fsEntry) FilesystemSource() (*os.Root, string) {
	return e.source, e.path
}

func (e fsEntry) Open() (io.ReadCloser, error) {
	if e.infoErr != nil {
		return nil, e.infoErr
	}
	return e.root.Open(e.path)
}

func (e fsEntry) Stat() (fs.FileInfo, error) {
	return e.info, e.infoErr
}
