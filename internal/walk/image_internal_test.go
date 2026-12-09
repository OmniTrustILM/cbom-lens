package walk

import (
	"archive/tar"
	"strings"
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
