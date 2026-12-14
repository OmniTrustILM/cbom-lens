package service_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/scanner/tlsconfig"
	scan "github.com/OmniTrustILM/cbom-lens/internal/service"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/OmniTrustILM/cbom-lens/internal/walk"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestScanner_Do(t *testing.T) {
	t.Parallel()

	root := fstest.MapFS{
		"is-script": &fstest.MapFile{
			Data:    []byte("#!/bin/sh"),
			Mode:    0644,
			ModTime: time.Now(),
		},
		"dir": &fstest.MapFile{
			Mode:    0755 | fs.ModeDir,
			ModTime: time.Now(),
		},
		"dir/not-a-script": &fstest.MapFile{
			Data:    []byte("not a script"),
			Mode:    0644,
			ModTime: time.Now(),
		},
	}

	isScript := NewMockDetector(t)
	noMatch := NewMockDetector(t)

	isScript.On("Detect", mock.Anything, []byte("#!/bin/sh"), "filesystem:///is-script").
		Return([]model.Detection{{Location: "filesystem:///is-script"}}, nil).
		Once()
	isScript.On("Detect", mock.Anything, []byte("not a script"), "filesystem:///dir/not-a-script").
		Return(nil, model.ErrNoMatch).
		Once()

	noMatch.On("Detect", mock.Anything, mock.Anything, mock.Anything).
		Return(nil, model.ErrNoMatch).
		Times(2)

	detectors := []scan.Detector{noMatch, isScript}
	counter := stats.New(t.Name())
	scanner := scan.New(4, counter, detectors)
	detections := make([]model.Detection, 0, 10)
	for detection, err := range scanner.Do(t.Context(), walk.FS(t.Context(), counter, root, "/")) {
		if errors.Is(err, model.ErrNoMatch) {
			continue
		}
		require.NoError(t, err)
		detections = append(detections, detection...)
	}

	require.Len(t, detections, 1)
	require.Equal(t, "filesystem:///is-script", detections[0].Location)
	istats := scanner.Stats()
	require.NotNil(t, istats)
	stats := maps.Collect(counter.Stats())
	t.Logf("stats=%+v", stats)

	for key, value := range counter.Stats() {
		var exp = "0"
		switch {
		case strings.HasSuffix(key, "files_total"):
			exp = "2"
		}
		require.Equal(t, exp, value, key)
	}
}

func TestScanner_Do_EntryAndByteDetections(t *testing.T) {
	t.Parallel()

	const config = "openssl_conf=init\n[init]\nssl_conf=profiles\n[profiles]\nsite=selected\n[selected]\nMinProtocol=TLSv1.2\n"
	dir := t.TempDir()
	filename := filepath.Join(dir, "tls.cnf")
	require.NoError(t, os.WriteFile(filename, []byte(config), 0o600))
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, root.Close()) })

	location := "filesystem://" + filename
	expected := model.Detection{Source: "byte-detector", Location: location}
	byteDetector := NewMockDetector(t)
	byteDetector.On("Detect", mock.Anything, []byte(config), location).
		Return([]model.Detection{expected}, nil).Once()
	unreached := NewMockDetector(t)
	counter := stats.New(t.Name())
	scanner := scan.New(1, counter, []scan.Detector{byteDetector, unreached}).
		WithEntryDetector(tlsconfig.DetectEntry)
	var got []model.Detection
	for detections, err := range scanner.Do(t.Context(), walk.Roots(t.Context(), counter, root)) {
		require.NoError(t, err)
		got = append(got, detections...)
	}
	require.Len(t, got, 2)
	require.Equal(t, expected, got[0])
	require.Equal(t, "TLS-CONFIG", got[1].Source)
	require.Equal(t, location, got[1].Location)
}

func TestScanner_Do_KeepsEntryDetectionsOnContentError(t *testing.T) {
	t.Parallel()

	var released atomic.Int32
	entry := releasingEntry{size: model.MaxScanFileSize + 1, released: &released}
	seq := func(yield func(model.Entry, error) bool) { yield(entry, nil) }
	expected := []model.Detection{{Source: "entry-detector", Location: entry.Location()}}
	scanner := scan.New(1, stats.New(t.Name()), nil).
		WithEntryDetector(func(context.Context, model.Entry) []model.Detection { return expected })
	count := 0
	for detections, err := range scanner.Do(t.Context(), seq) {
		require.ErrorIs(t, err, model.ErrTooBig)
		require.Equal(t, expected, detections)
		count++
	}
	require.Equal(t, 1, count)
	require.EqualValues(t, 1, released.Load())
}

func TestScanner_Do_LimitsBytesReadFromEntry(t *testing.T) {
	const limit = model.MaxScanFileSize
	cases := []struct {
		name           string
		statSize       int64
		inputSize      int
		wantRead       int
		wantDetections int
		wantErr        error
	}{
		{name: "exact ceiling", statSize: limit, inputSize: limit, wantRead: limit, wantDetections: 1},
		{name: "stream exceeds reported size", statSize: limit - 1, inputSize: limit + 64, wantRead: limit + 1, wantErr: model.ErrTooBig},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var released atomic.Int32
			input := &generatedScanInput{remaining: tc.inputSize}
			entry := streamingScanEntry{
				releasingEntry: releasingEntry{size: tc.statSize, released: &released},
				input:          input,
			}
			detector := NewMockDetector(t)
			detector.On("Detect", mock.Anything, mock.Anything, entry.Location()).
				Run(func(args mock.Arguments) { require.Len(t, args.Get(1).([]byte), limit) }).
				Return([]model.Detection{{Location: entry.Location()}}, nil).Maybe()
			scanner := scan.New(1, stats.NewLocal(t.Name()), []scan.Detector{detector})
			seq := func(yield func(model.Entry, error) bool) { yield(entry, nil) }
			results := 0
			for detections, err := range scanner.Do(t.Context(), seq) {
				require.ErrorIs(t, err, tc.wantErr)
				require.Len(t, detections, tc.wantDetections)
				results++
			}
			require.Equal(t, 1, results)
			detector.AssertNumberOfCalls(t, "Detect", tc.wantDetections)
			require.Equal(t, tc.wantRead, tc.inputSize-input.remaining)
			require.Equal(t, 1, input.closes)
			require.EqualValues(t, 1, released.Load())
		})
	}
}

type streamingScanEntry struct {
	releasingEntry
	input io.ReadCloser
}

func (e streamingScanEntry) Open() (io.ReadCloser, error) { return e.input, nil }

type generatedScanInput struct {
	remaining int
	closes    int
}

func (r *generatedScanInput) Read(p []byte) (int, error) {
	if r.remaining == 0 {
		return 0, io.EOF
	}
	n := min(len(p), r.remaining)
	clear(p[:n])
	r.remaining -= n
	return n, nil
}

func (r *generatedScanInput) Close() error {
	r.closes++
	return nil
}

// releasingEntry is an in-memory model.Entry that counts its releases.
type releasingEntry struct {
	data     []byte
	size     int64
	statErr  error
	released *atomic.Int32
}

func (e releasingEntry) Location() string { return "test:///entry" }

func (e releasingEntry) Open() (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(e.data)), nil
}

func (e releasingEntry) Stat() (fs.FileInfo, error) {
	if e.statErr != nil {
		return nil, e.statErr
	}
	return sizeInfo(e.size), nil
}

func (e releasingEntry) Release() { e.released.Add(1) }

type sizeInfo int64

func (s sizeInfo) Name() string       { return "entry" }
func (s sizeInfo) Size() int64        { return int64(s) }
func (s sizeInfo) Mode() fs.FileMode  { return 0o644 }
func (s sizeInfo) ModTime() time.Time { return time.Time{} }
func (s sizeInfo) IsDir() bool        { return false }
func (s sizeInfo) Sys() any           { return nil }

func TestScanner_Do_ReleasesEntries(t *testing.T) {
	t.Parallel()

	var released atomic.Int32
	entries := []releasingEntry{
		{data: []byte("scanned"), size: 7, released: &released},
		{statErr: errors.New("stat failed"), released: &released},
		{size: 11 * 1024 * 1024, released: &released},
	}
	seq := func(yield func(model.Entry, error) bool) {
		for _, e := range entries {
			if !yield(e, nil) {
				return
			}
		}
	}

	noMatch := NewMockDetector(t)
	noMatch.On("Detect", mock.Anything, []byte("scanned"), "test:///entry").
		Return(nil, model.ErrNoMatch).
		Once()
	scanner := scan.New(2, stats.New(t.Name()), []scan.Detector{noMatch})
	var errs []error
	for _, err := range scanner.Do(t.Context(), seq) {
		if err != nil {
			errs = append(errs, err)
		}
	}
	require.Len(t, errs, 2, "the stat error and the too big entry")

	require.EqualValues(t, len(entries), released.Load())
}

func TestScanner_Do_ReleasesYieldedEntryOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var released atomic.Int32
	entry := releasingEntry{data: []byte("not scanned"), size: 11, released: &released}
	seq := func(yield func(model.Entry, error) bool) {
		cancel()
		yield(entry, nil)
	}

	detector := NewMockDetector(t)
	scanner := scan.New(1, stats.NewLocal(t.Name()), []scan.Detector{detector})
	for _, err := range scanner.Do(ctx, seq) {
		t.Fatalf("cancelled scan yielded a result (scan error: %v)", err)
	}
	detector.AssertNumberOfCalls(t, "Detect", 0)
	require.EqualValues(t, 1, released.Load())
}

func TestScanner_Do_Permissions(t *testing.T) {
	tempdir := t.TempDir()
	root, err := os.OpenRoot(tempdir)
	require.NoError(t, err)

	err = root.Mkdir("a", 0o755)
	require.NoError(t, err)
	aTXT, err := root.Create("a/a.txt")
	require.NoError(t, err)
	_, err = aTXT.Write([]byte("hello a.txt\n"))
	require.NoError(t, err)
	err = root.Mkdir("a/b", 0o755)
	require.NoError(t, err)
	err = root.Mkdir("a/X", 0o755)
	require.NoError(t, err)
	xTXT, err := root.Create("a/X/X.txt")
	require.NoError(t, err)
	_, err = xTXT.Write([]byte("X.txt is not accessible\n"))
	require.NoError(t, err)

	// simulate permission denied error on a/X
	err = os.Chmod(filepath.Join(tempdir, "a", "X", "X.txt"), 0x000)
	require.NoError(t, err)
	t.Cleanup(
		func() {
			err = os.Chmod(filepath.Join(tempdir, "a", "X", "X.txt"), 0o755)
			require.NoError(t, err)
		})

	counter := stats.New(t.Name())
	noMatch := NewMockDetector(t)
	noMatch.On("Detect", mock.Anything, mock.Anything, mock.Anything).
		Return(nil, model.ErrNoMatch).
		Times(1)
	scanner := scan.New(1, counter, []scan.Detector{noMatch})
	require.NotNil(t, scanner)

	seq := walk.Roots(t.Context(), counter, root)
	// this is needed to process results
	for detections, err := range scanner.Do(t.Context(), seq) {
		t.Logf("detections: %+v", detections)
		t.Logf("err=%+v", err)
	}

	for key, value := range counter.Stats() {
		var exp = "0"
		switch {
		case strings.HasSuffix(key, "files_total"):
			exp = "2"
		case strings.HasSuffix(key, "files_errors"):
			exp = "1"
		}
		require.Equal(t, exp, value, key)
	}
}

type MockDetector struct {
	mock.Mock
}

func NewMockDetector(t *testing.T) *MockDetector {
	d := new(MockDetector)
	t.Cleanup(func() { d.AssertExpectations(t) })
	return d
}

func (d *MockDetector) Detect(ctx context.Context, b []byte, path string) ([]model.Detection, error) {
	args := d.Called(ctx, b, path)
	var ret []model.Detection
	if x, ok := args.Get(0).([]model.Detection); ok {
		ret = x
	}
	return ret, args.Error(1)
}
