package walk_test

import (
	"context"
	"fmt"
	"io/fs"
	"slices"
	"testing"
	"testing/fstest"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/OmniTrustILM/cbom-lens/internal/walk"
	"github.com/stretchr/testify/require"
)

func TestFilesystemEntryLimitStopsDirectoryEnumeration(t *testing.T) {
	root := recordDirectoryReads(numberedFiles(100))
	exceeded := false
	limit := walk.WithFilesystemEntryLimit(3, func() { exceeded = true })

	for _, err := range walk.FS(t.Context(), stats.NewLocal(t.Name()), root, ".", limit) {
		t.Fatalf("a directory exceeding the budget yielded entries (walk error: %v)", err)
	}

	require.True(t, exceeded)
	// Two entries fit after the root. One lookahead entry detects overflow.
	require.Equal(t, []int{3}, root.reads["."])
}

func TestFilesystemEntryLimitSharesBudgetAcrossDirectoriesAndRoots(t *testing.T) {
	fixture := fstest.MapFS{"b/one.pem": {Data: []byte("one")}, "z.pem": {Data: []byte("two")}}
	t.Run("nested directory shares allowance with buffered siblings", func(t *testing.T) {
		root := recordDirectoryReads(fixture)
		exceeded := false
		limit := walk.WithFilesystemEntryLimit(3, func() { exceeded = true })
		for _, err := range walk.FS(t.Context(), stats.NewLocal(t.Name()), root, ".", limit) {
			t.Fatalf("a nested directory exceeding the budget yielded entries (walk error: %v)", err)
		}
		require.True(t, exceeded)
		require.Equal(t, []int{1}, root.reads["b"])
	})
	t.Run("exact allowance preserves order and provenance", func(t *testing.T) {
		root := recordDirectoryReads(fixture)
		exceeded := false
		limit := walk.WithFilesystemEntryLimit(4, func() { exceeded = true })
		var expected, actual []model.Observation
		for entry, err := range walk.FS(t.Context(), stats.NewLocal(t.Name()), fixture, "fixture") {
			require.NoError(t, err)
			expected = append(expected, entry.(model.ObservedEntry).Observation())
		}
		for entry, err := range walk.FS(t.Context(), stats.NewLocal(t.Name()), root, "fixture", limit) {
			require.NoError(t, err)
			actual = append(actual, entry.(model.ObservedEntry).Observation())
		}
		require.Len(t, expected, 2)
		require.Equal(t, expected, actual)
		require.False(t, exceeded)

		second := recordDirectoryReads(fixture)
		for _, err := range walk.FS(t.Context(), stats.NewLocal(t.Name()), second, "second", limit) {
			t.Fatalf("the second root exceeded the shared budget (walk error: %v)", err)
		}
		require.True(t, exceeded)
		require.Empty(t, second.reads)
	})
}

func TestFilesystemEntryLimitPreservesReadErrors(t *testing.T) {
	root := recordDirectoryReads(fstest.MapFS{"a": {Mode: fs.ModeDir}, "z.pem": {}})
	root.onRead = func(name string) error {
		if name == "a" {
			return fs.ErrPermission
		}
		return nil
	}
	limit := walk.WithFilesystemEntryLimit(3, func() { t.Fatal("directory error must not consume a second entry") })
	var failures []error
	var entries []string
	for entry, err := range walk.FS(t.Context(), stats.NewLocal(t.Name()), root, ".", limit) {
		if err != nil {
			failures = append(failures, err)
		} else {
			entries = append(entries, entry.Location())
		}
	}
	require.Len(t, failures, 1)
	require.ErrorIs(t, failures[0], fs.ErrPermission)
	require.Equal(t, []string{"filesystem://z.pem"}, entries)
}

func TestFilesystemEntryLimitStopsReadingOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	root := recordDirectoryReads(numberedFiles(100))
	root.onRead = func(string) error { cancel(); return nil }
	limit := walk.WithFilesystemEntryLimit(100, func() { t.Fatal("walk should have stopped on cancellation") })
	for _, err := range walk.FS(ctx, stats.NewLocal(t.Name()), root, ".", limit) {
		t.Fatalf("cancelled walk yielded entries (walk error: %v)", err)
	}
	require.Len(t, root.reads["."], 1)
	require.Positive(t, root.reads["."][0])
	require.Less(t, root.reads["."][0], 100)
}

func numberedFiles(count int) fstest.MapFS {
	files := make(fstest.MapFS, count)
	for i := range count {
		files[fmt.Sprintf("file-%03d", i)] = &fstest.MapFile{}
	}
	return files
}

type recordingDirectoryFS struct {
	fs.FS
	reads  map[string][]int
	onRead func(string) error
}

func recordDirectoryReads(root fs.FS) *recordingDirectoryFS {
	return &recordingDirectoryFS{FS: root, reads: make(map[string][]int)}
}

func (f *recordingDirectoryFS) Open(name string) (fs.File, error) {
	file, err := f.FS.Open(name)
	if dir, ok := file.(fs.ReadDirFile); ok {
		return recordingDirectory{ReadDirFile: dir, name: name, fs: f}, err
	}
	return file, err
}

type recordingDirectory struct {
	fs.ReadDirFile
	name string
	fs   *recordingDirectoryFS
}

func (d recordingDirectory) ReadDir(n int) ([]fs.DirEntry, error) {
	d.fs.reads[d.name] = append(d.fs.reads[d.name], n)
	if d.fs.onRead != nil {
		if err := d.fs.onRead(d.name); err != nil {
			return nil, err
		}
	}
	entries, err := d.ReadDirFile.ReadDir(n)
	slices.Reverse(entries)
	return entries, err
}
