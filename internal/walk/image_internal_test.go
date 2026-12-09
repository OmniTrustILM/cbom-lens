package walk

import (
	"archive/tar"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/anchore/stereoscope/pkg/file"
	"github.com/anchore/stereoscope/pkg/filetree/filenode"
	"github.com/anchore/stereoscope/pkg/image"
	"github.com/stretchr/testify/require"
)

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
		refs := newImageRefs(t.Context(), func() error {
			cleanups.Add(1)
			return nil
		})
		refs.acquire()
		refs.acquire()

		refs.release()
		refs.release()
		require.Zero(t, cleanups.Load(), "an entry is still being scanned")

		refs.release()
		require.EqualValues(t, 1, cleanups.Load())
	})

	t.Run("a cleanup error is not fatal", func(t *testing.T) {
		t.Parallel()
		refs := newImageRefs(t.Context(), func() error { return errors.New("busy") })
		require.NotPanics(t, refs.release)
	})
}
