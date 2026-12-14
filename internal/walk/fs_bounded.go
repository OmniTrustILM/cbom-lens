package walk

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"
)

const filesystemBatchSize = 64

type filesystemBudget struct {
	remaining int
	onLimit   func()
}

// WithFilesystemEntryLimit bounds directory enumeration before buffering entries.
// Reuse the option for sequential walks that share one limit. Each root counts
// as one entry. onLimit is called before the walk stops on overflow.
func WithFilesystemEntryLimit(limit int, onLimit func()) Option {
	budget := &filesystemBudget{remaining: max(limit, 0), onLimit: onLimit}
	return func(options *zipGlobs) { options.filesystemBudget = budget }
}

func (b *filesystemBudget) wrapRoot(ctx context.Context, root fs.FS) fs.FS {
	if b == nil {
		return root
	}
	if ctx.Err() != nil || !b.reserve(1) {
		return nil
	}
	return boundedDirFS{FS: root, done: ctx.Done(), budget: b}
}

func (b *filesystemBudget) reserve(entries int) bool {
	if entries > b.remaining {
		b.remaining = 0
		b.onLimit()
		return false
	}
	b.remaining -= entries
	return true
}

// boundedDirFS lets WalkDir keep its lexical traversal and error handling
// while charging buffered siblings against one budget across the whole scan.
type boundedDirFS struct {
	fs.FS
	done   <-chan struct{}
	budget *filesystemBudget
}

func (f boundedDirFS) Stat(name string) (fs.FileInfo, error) {
	return fs.Stat(f.FS, name)
}

func (f boundedDirFS) ReadDir(name string) ([]fs.DirEntry, error) {
	file, err := f.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	dir, ok := file.(fs.ReadDirFile)
	if !ok {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: errors.New("not implemented")}
	}

	var entries []fs.DirEntry
	for {
		select {
		case <-f.done:
			return nil, fs.SkipAll
		default:
		}
		// Request one extra entry near exhaustion to distinguish a directory
		// that ends exactly at the limit from one that exceeds it.
		batch, readErr := dir.ReadDir(min(f.budget.remaining, filesystemBatchSize-1) + 1)
		if !f.budget.reserve(len(batch)) {
			return nil, fs.SkipAll
		}
		entries = append(entries, batch...)
		if readErr == nil {
			continue
		}
		slices.SortFunc(entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
		if errors.Is(readErr, io.EOF) {
			readErr = nil
		}
		return entries, readErr
	}
}
