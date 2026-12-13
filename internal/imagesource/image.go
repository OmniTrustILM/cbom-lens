// Package imagesource reads final filesystems from container images.
package imagesource

import (
	"context"
	"fmt"
	"io/fs"
	"os"
)

// Image contains verified identity metadata and the snapshot of its visible files.
type Image struct {
	Reference, Repository        string
	ManifestDigest, ConfigDigest string
	Platform, Source             string
	Files                        []File
	OversizedFiles, SpecialFiles int

	store *os.File
}

// File is a regular file retained from an image layer.
type File struct {
	Path, DiffID string
	Info         fs.FileInfo
	store        *os.File
	offset       int64
}

// Open resolves one local image and snapshots regular files up to maxFileSize bytes.
func Open(ctx context.Context, path, reference, platform string, maxFileSize int64) (*Image, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	source, err := openInput(ctx, path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = source.close() }()
	selected, err := selectImage(ctx, source, reference, platform)
	if err != nil {
		return nil, err
	}
	return snapshotImage(ctx, source, selected, maxFileSize)
}

func snapshotImage(ctx context.Context, source input, selected selection, maxFileSize int64) (*Image, error) {
	file, err := os.CreateTemp("", "cbom-lens-image-files-*")
	if err != nil {
		return nil, err
	}
	store := layerStore{File: file, maxFileSize: maxFileSize}
	budget := layerBudget{}
	tree := newOverlay()
	for i, layer := range selected.layers {
		if err := readLayer(ctx, source, layer, &store, &budget, &tree); err != nil {
			_ = closeTemp(file)
			return nil, fmt.Errorf("read image layer %d: %w", i+1, err)
		}
	}
	files, oversized, special := tree.files()
	return &Image{
		Reference: selected.reference, Repository: selected.repository,
		ManifestDigest: selected.manifest.String(), ConfigDigest: selected.config.String(),
		Platform: selected.platform, Files: files, OversizedFiles: oversized, SpecialFiles: special, store: file,
	}, nil
}

// Close releases the filesystem snapshot after all readers finish.
func (i *Image) Close() error {
	return closeTemp(i.store)
}
