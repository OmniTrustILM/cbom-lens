package imagesource

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/klauspost/compress/zstd"
	digest "github.com/opencontainers/go-digest"
	"github.com/stretchr/testify/require"
)

func TestImageInputTarPaths(t *testing.T) {
	t.Parallel()
	for _, name := range []string{
		"/", "/absolute", "C:/absolute", "../parent", "dir/../parent", "dir//name", "dir\\name",
		"dir\x00name", strings.Repeat("a", maxPathBytes+1), strings.Repeat("a/", maxPathDepth) + "b",
	} {
		_, err := tarPath(name, true)
		require.Error(t, err, "%q", name)
	}
	for name, want := range map[string]string{"./": ".", ".": ".", "./dir/": "dir", "dir/name": "dir/name"} {
		got, err := tarPath(name, true)
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
}

func TestImageLayerBudgets(t *testing.T) {
	t.Parallel()
	raw := testTar(t, "dir/file", "test data")
	layer := layerSource{path: "a.tar", size: int64(len(raw)), diffID: digest.FromBytes(raw)}
	for _, tc := range []struct {
		name   string
		budget layerBudget
		nodes  int
		want   string
	}{
		{name: "encoded size", budget: layerBudget{encoded: maxLayerBytes - 1}, want: "encoded size limit"},
		{name: "decoded size", budget: layerBudget{decoded: maxLayerBytes - 1}, want: "decoded size limit"},
		{name: "entry count", budget: layerBudget{entries: maxLayerEntries}, want: "entry or path limit"},
		{name: "path bytes", budget: layerBudget{pathBytes: maxPathTotal}, want: "entry or path limit"},
		{name: "node count", nodes: maxOverlayNodes, want: "node limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree := newOverlay()
			tree.nodes = tc.nodes
			store := testStore(t, 1024)
			err := readLayer(t.Context(), memoryInput(raw), layer, store, &tc.budget, &tree)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestImageLayerGlobalPAXBudget(t *testing.T) {
	t.Parallel()
	var output bytes.Buffer
	writer := tar.NewWriter(&output)
	require.NoError(t, writer.WriteHeader(&tar.Header{
		Name: "metadata", Typeflag: tar.TypeXGlobalHeader, PAXRecords: map[string]string{"comment": "global metadata"},
	}))
	require.NoError(t, writer.Close())
	for _, budget := range []layerBudget{{entries: maxLayerEntries}, {pathBytes: maxPathTotal}} {
		_, _, err := readLayerTar(bytes.NewReader(output.Bytes()), "", testStore(t, 1024), &budget, false)
		require.ErrorContains(t, err, "entry or path limit")
	}
}

func TestImageLayerRejectsSparseEntries(t *testing.T) {
	t.Parallel()
	var output bytes.Buffer
	writer := tar.NewWriter(&output)
	header := &tar.Header{
		Name: "sparse", Typeflag: tar.TypeReg, Format: tar.FormatPAX,
		PAXRecords: map[string]string{"Lens.budget.foo": "1"},
	}
	require.NoError(t, writer.WriteHeader(header))
	require.NoError(t, writer.Close())

	// The writer omits sparse records, so set the sparse marker in the PAX body.
	raw := bytes.Replace(output.Bytes(), []byte("Lens.budget.foo"), []byte("GNU.sparse.test"), 1)
	store := testStore(t, 1024)
	_, _, err := readLayerTar(bytes.NewReader(raw), "", store, &layerBudget{}, false)
	require.ErrorContains(t, err, "sparse image layer")
	require.Zero(t, store.offset)
}

func TestImageLayerOversizedReplacement(t *testing.T) {
	t.Parallel()
	store := testStore(t, 5)
	tree := newOverlay()
	budget := layerBudget{}
	for _, raw := range [][]byte{testTar(t, "dir/file", "keep"), testTar(t, "dir", "oversized replacement")} {
		layer := layerSource{size: int64(len(raw)), diffID: digest.FromBytes(raw)}
		require.NoError(t, readLayer(t.Context(), memoryInput(raw), layer, store, &budget, &tree))
	}
	files, oversized, special := tree.files()
	require.Empty(t, files)
	require.Equal(t, 1, oversized)
	require.Zero(t, special)
	require.EqualValues(t, 4, store.offset)

	raw := testTar(t, ".wh.dir", "")
	layer := layerSource{size: int64(len(raw)), diffID: digest.FromBytes(raw)}
	require.NoError(t, readLayer(t.Context(), memoryInput(raw), layer, store, &budget, &tree))
	files, oversized, special = tree.files()
	require.Empty(t, files)
	require.Zero(t, oversized)
	require.Zero(t, special)
}

func TestImageLayerDigestVerification(t *testing.T) {
	t.Parallel()
	raw := testTar(t, "file", "test data")
	for _, tc := range []struct {
		name      string
		digest    digest.Digest
		diffID    digest.Digest
		mediaType string
		size      int64
		want      string
	}{
		{name: "size", size: int64(len(raw)) - 1, diffID: digest.FromBytes(raw), want: "unexpected size"},
		{name: "digest", size: int64(len(raw)), diffID: digest.FromBytes(raw), digest: digest.FromBytes([]byte("other")), want: "blob digest mismatch"},
		{name: "diff ID", size: int64(len(raw)), diffID: digest.FromBytes(nil), digest: digest.FromBytes(raw), want: "DiffID mismatch"},
		{name: "media type", size: int64(len(raw)), diffID: digest.FromBytes(raw), mediaType: "invalid", want: "unsupported image layer media type"},
		{name: "empty tar", size: 0, diffID: digest.FromBytes(nil), want: "no tar data"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := raw
			if tc.size == 0 {
				data = nil
			}
			store, tree := testStore(t, 1024), newOverlay()
			layer := layerSource{size: tc.size, digest: tc.digest, diffID: tc.diffID, mediaType: tc.mediaType}
			err := readLayer(t.Context(), memoryInput(data), layer, store, &layerBudget{}, &tree)
			require.ErrorContains(t, err, tc.want)
			files, oversized, special := tree.files()
			require.Empty(t, files)
			require.Zero(t, oversized)
			require.Zero(t, special)
		})
	}
}

func TestImageLayerEncodings(t *testing.T) {
	t.Parallel()
	raw := testTar(t, "nested/file", "test data")
	var compressed bytes.Buffer
	gzipWriter := gzip.NewWriter(&compressed)
	_, err := gzipWriter.Write(raw)
	require.NoError(t, err)
	require.NoError(t, gzipWriter.Close())
	encoder, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
	require.NoError(t, err)
	defer func() { _ = encoder.Close() }()
	packed := encoder.EncodeAll(raw, nil)
	for _, tc := range []struct {
		mediaType types.MediaType
		bytes     []byte
	}{
		{types.OCIUncompressedLayer, raw}, {types.OCILayer, compressed.Bytes()}, {types.OCILayerZStd, packed},
		{ociRestrictedLayerZstd, packed}, {"", raw}, {"", compressed.Bytes()}, {"", packed},
	} {
		decoder, err := layerDecoder(bufio.NewReader(bytes.NewReader(tc.bytes)), string(tc.mediaType))
		require.NoError(t, err)
		actual, err := io.ReadAll(decoder)
		require.NoError(t, err)
		require.NoError(t, decoder.Close())
		require.Equal(t, raw, actual)
	}
}

func TestImageArchiveGzip(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "image.tar.gz")
	output, err := os.Create(path)
	require.NoError(t, err)
	writer := gzip.NewWriter(output)
	_, err = writer.Write(testTar(t, "image.json", "{}"))
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	require.NoError(t, output.Close())
	src, err := openInput(t.Context(), path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, src.close()) })
	file, err := src.open("image.json")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, file.Close()) })
	body, err := io.ReadAll(file)
	require.NoError(t, err)
	require.Equal(t, "{}", string(body))

	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = Open(canceled, path, "", "", 1024)
	require.ErrorIs(t, err, context.Canceled)
}

func testStore(t *testing.T, maxSize int64) *layerStore {
	t.Helper()
	output, err := os.CreateTemp(t.TempDir(), "image-source-*")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, output.Close()) })
	return &layerStore{File: output, maxFileSize: maxSize}
}

func memoryInput(data []byte) input {
	return input{open: func(string) (inputFile, error) {
		return inputFile{ReadCloser: io.NopCloser(bytes.NewReader(data)), size: int64(len(data))}, nil
	}}
}

func testTar(t *testing.T, name, content string) []byte {
	t.Helper()
	var output bytes.Buffer
	writer := tar.NewWriter(&output)
	require.NoError(t, writer.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Size: int64(len(content))}))
	_, err := io.WriteString(writer, content)
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	return output.Bytes()
}
