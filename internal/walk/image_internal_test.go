package walk

import (
	"archive/tar"
	"bytes"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/anchore/stereoscope/pkg/file"
	"github.com/anchore/stereoscope/pkg/filetree/filenode"
	"github.com/anchore/stereoscope/pkg/image"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/stretchr/testify/require"
)

func TestImageZIPMembers(t *testing.T) {
	t.Parallel()
	archive := zipFixture(t,
		zipFixtureMember{name: "META-INF/CERT.PEM", data: "certificate"},
		zipFixtureMember{name: "META-INF/LEGACY.RSA", data: "ignored"},
		zipFixtureMember{name: "META-INF/readme.txt", data: "ignored"},
	)
	img, cacheDir := provenanceFixtureImage(t, "fixture:v1", "app.apk", archive)
	var entries []model.Entry
	globs := resolveZIPGlobs([]Option{WithZIPGlobs(nil, []string{"*.RSA", "*.txt"})})
	for entry, err := range image1(t.Context(), stats.New(t.Name()), "podman", "fixture:v1", img, globs) {
		require.NoError(t, err)
		entries = append(entries, entry)
	}
	require.Len(t, entries, 1)
	require.NoDirExists(t, cacheDir)
	require.Equal(t, "container://podman/v1/app.apk!/META-INF/CERT.PEM", entries[0].Location())
	require.Equal(t, "certificate", entryText(t, entries[0]))
}

func provenanceFixtureImage(t *testing.T, tag, filename string, data []byte) (*image.Image, string) {
	t.Helper()
	var layerData bytes.Buffer
	tw := tar.NewWriter(&layerData)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: filename, Mode: 0o644, Size: int64(len(data))}))
	_, err := tw.Write(data)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(layerData.Bytes())), nil
	})
	require.NoError(t, err)
	container, err := mutate.AppendLayers(empty.Image, layer)
	require.NoError(t, err)
	cacheDir := t.TempDir()
	digest, err := container.Digest()
	require.NoError(t, err)
	img := image.New(container, file.NewTempDirGenerator("image-test"), cacheDir,
		image.WithTags(tag), image.WithManifestDigest(digest.String()))
	t.Cleanup(func() { require.NoError(t, img.Cleanup()) })
	require.NoError(t, img.Read(t.Context()))

	return img, cacheDir
}

func TestIsHardLink(t *testing.T) {
	t.Parallel()

	catalog := image.NewFileCatalog()
	add := func(name string, typeflag byte) filenode.FileNode {
		ref := file.NewFileReference(file.Path("/" + name))
		catalog.Add(*ref, file.NewMetadata(tar.Header{Name: name, Typeflag: typeflag}, strings.NewReader("")), nil, nil)
		return filenode.FileNode{RealPath: ref.RealPath, FileType: file.TypeRegular, Reference: ref}
	}
	img := &image.Image{FileCatalog: catalog}

	require.True(t, isHardLink(img, add("bin/ash", tar.TypeLink)), "a tar hardlink")
	require.False(t, isHardLink(img, add("bin/busybox", tar.TypeReg)), "a regular file")
	require.False(t, isHardLink(img, filenode.FileNode{}), "a node without a reference")
	require.False(t, isHardLink(img, filenode.FileNode{Reference: file.NewFileReference("/missing")}),
		"a reference missing from the catalog")
}

func TestImageRefs(t *testing.T) {
	t.Parallel()

	t.Run("cleans up after the walk and every entry", func(t *testing.T) {
		t.Parallel()
		var cleanups atomic.Int32
		refs := newImageRefs(func() { cleanups.Add(1) })
		refs.acquire()
		refs.acquire()

		refs.release()
		refs.release()
		require.Zero(t, cleanups.Load(), "an entry is still being scanned")

		refs.release()
		require.EqualValues(t, 1, cleanups.Load())
	})
}
