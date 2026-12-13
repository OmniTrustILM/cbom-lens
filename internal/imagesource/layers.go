package imagesource

import (
	"archive/tar"
	"bufio"
	"cmp"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/klauspost/compress/zstd"
	"github.com/opencontainers/go-digest"
)

const (
	maxLayerBytes   = 8 << 30
	maxLayerEntries = 500_000
	maxOverlayNodes = 500_000
	maxZstdWindow   = 64 << 20

	whiteoutPrefix         = ".wh."
	legacyWhiteoutPrefix   = whiteoutPrefix + whiteoutPrefix
	opaqueWhiteout         = legacyWhiteoutPrefix + ".opq"
	ociRestrictedLayerZstd = "application/vnd.oci.image.layer.nondistributable.v1.tar+zstd"
)

type layerBudget struct {
	encoded, decoded int64
	entries          int
	pathBytes        int
}

type layerStore struct {
	*os.File
	offset      int64
	maxFileSize int64
}

// Open returns the visible content backed by the image snapshot.
func (f File) Open() io.ReadCloser {
	return io.NopCloser(io.NewSectionReader(f.store, f.offset, f.Info.Size()))
}

func (s *layerStore) save(reader io.Reader, header *tar.Header, name, diffID string) (*File, error) {
	if header.Typeflag != tar.TypeReg {
		return nil, nil
	}
	if header.Size > s.maxFileSize {
		// Retain the node so later replacements and whiteouts affect its coverage.
		return &File{}, nil
	}
	info := (&tar.Header{
		Name: path.Base(name), Typeflag: tar.TypeReg, Size: header.Size,
		Mode: header.Mode, ModTime: header.ModTime,
	}).FileInfo()
	file := &File{Path: name, DiffID: diffID, Info: info, store: s.File, offset: s.offset}
	size, err := io.Copy(s.File, reader)
	s.offset += size
	return file, err
}

type layerChange struct {
	name string
	file *File
	dir  bool
}

type whiteout struct {
	name   string
	opaque bool
}

func openLayer(source input, layer layerSource) (inputFile, error) {
	if source.openBlob != nil {
		return source.openBlob(layer.digest, layer.size)
	}
	return source.open(layer.path)
}

func readLayer(ctx context.Context, source input, layer layerSource, store *layerStore, budget *layerBudget, tree *overlay) error {
	file, err := openLayer(source, layer)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	if layer.size >= 0 && file.size != layer.size {
		return errors.New("layer blob has an unexpected size")
	}
	if file.size > maxLayerBytes-budget.encoded {
		return errors.New("image layers exceed encoded size limit")
	}
	limited := &io.LimitedReader{R: contextReader(ctx, file), N: file.size + 1}
	encoded := digest.SHA256.Digester()
	if layer.digest != "" {
		encoded = layer.digest.Algorithm().Digester()
	}
	decoder, err := layerDecoder(bufio.NewReader(io.TeeReader(limited, encoded.Hash())), layer.mediaType)
	if err != nil {
		return err
	}
	defer func() { _ = decoder.Close() }()
	budget.encoded += file.size

	unpacked := &io.LimitedReader{R: contextReader(ctx, decoder), N: maxLayerBytes - budget.decoded + 1}
	diff := layer.diffID.Algorithm().Digester()
	decoded := io.TeeReader(unpacked, diff.Hash())
	contents, err := readLayerTar(decoded, layer.diffID.String(), store, budget, layer.legacyWhiteouts)
	if err == nil {
		// Tar reads through its end marker. The DiffID includes the entire uncompressed stream.
		_, err = io.Copy(io.Discard, decoded)
	}
	if unpacked.N == 0 {
		return errors.New("image layers exceed decoded size limit")
	}
	if err != nil {
		return err
	}
	size := maxLayerBytes - budget.decoded + 1 - unpacked.N
	if size < 512 {
		return errors.New("layer has no tar data")
	}
	budget.decoded += size
	if limited.N != 1 {
		return errors.New("layer blob changed size while reading")
	}
	if layer.digest != "" && layer.digest != encoded.Digest() {
		return errors.New("layer blob digest mismatch")
	}
	if layer.diffID != diff.Digest() {
		return errors.New("layer DiffID mismatch")
	}
	return tree.applyLayer(contents)
}

func layerDecoder(reader *bufio.Reader, mediaType string) (io.ReadCloser, error) {
	if mediaType == "" {
		// Saved archives name layer members but do not declare their encoding.
		magic, _ := reader.Peek(4)
		mediaType = string(types.OCIUncompressedLayer)
		switch {
		case len(magic) >= 2 && magic[0] == 0x1f && magic[1] == 0x8b:
			mediaType = string(types.OCILayer)
		case len(magic) == 4 && magic[0] == 0x28 && magic[1] == 0xb5 && magic[2] == 0x2f && magic[3] == 0xfd:
			mediaType = string(types.OCILayerZStd)
		}
	}
	switch types.MediaType(mediaType) {
	case types.OCIUncompressedLayer, types.OCIUncompressedRestrictedLayer, types.DockerUncompressedLayer:
		return io.NopCloser(reader), nil
	case types.OCILayer, types.OCIRestrictedLayer, types.DockerLayer, types.DockerForeignLayer:
		return gzip.NewReader(reader)
	case types.OCILayerZStd, ociRestrictedLayerZstd:
		decoder, err := zstd.NewReader(reader, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(maxZstdWindow))
		if err != nil {
			return nil, err
		}
		return decoder.IOReadCloser(), nil
	default:
		return nil, fmt.Errorf("unsupported image layer media type %q", mediaType)
	}
}

type layerContents struct {
	changes   []layerChange
	whiteouts []whiteout
}

func readLayerTar(decoded io.Reader, diffID string, store *layerStore, budget *layerBudget, legacy bool) (layerContents, error) {
	reader := tar.NewReader(decoded)
	var contents layerContents
	for {
		header, err := reader.Next()
		if err == io.EOF {
			return contents, nil
		}
		if err != nil {
			return layerContents{}, err
		}
		budget.entries++
		budget.pathBytes += len(header.Name)
		if budget.entries > maxLayerEntries || budget.pathBytes > maxPathTotal {
			return layerContents{}, errors.New("image layers exceed entry or path limit")
		}
		if header.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		if err := contents.readEntry(reader, header, diffID, store, legacy); err != nil {
			return layerContents{}, err
		}
	}
}

func (c *layerContents) readEntry(reader io.Reader, header *tar.Header, diffID string, store *layerStore, legacy bool) error {
	if isSparse(header) {
		return errors.New("sparse image layer entries are unsupported")
	}
	directory := header.Typeflag == tar.TypeDir
	name, err := tarPath(header.Name, directory)
	if err != nil || name == "." {
		return err
	}
	parent, base := path.Dir(name), path.Base(name)
	metadata, err := layerWhiteoutMetadata(parent, base, legacy)
	if err != nil || metadata {
		return err
	}
	if target, ok := strings.CutPrefix(base, whiteoutPrefix); ok {
		return c.addWhiteout(header, parent, base, target)
	}
	file, err := store.save(reader, header, name, diffID)
	if err != nil {
		return err
	}
	c.changes = append(c.changes, layerChange{name, file, directory})
	return nil
}

func (c *layerContents) addWhiteout(header *tar.Header, parent, base, target string) error {
	if header.Typeflag != tar.TypeReg || header.Size != 0 || target == "" || target == "." || target == ".." {
		return errors.New("invalid image layer whiteout")
	}
	if base == opaqueWhiteout {
		c.whiteouts = append(c.whiteouts, whiteout{name: parent, opaque: true})
	} else {
		c.whiteouts = append(c.whiteouts, whiteout{name: path.Join(parent, target)})
	}
	return nil
}

func layerWhiteoutMetadata(parent, base string, legacy bool) (bool, error) {
	for part := range strings.SplitSeq(parent, "/") {
		if legacy && legacyWhiteoutMetadata(part) {
			return true, nil
		}
		if strings.HasPrefix(part, whiteoutPrefix) {
			return false, errors.New("invalid image layer whiteout path")
		}
	}
	return legacy && legacyWhiteoutMetadata(base), nil
}

func legacyWhiteoutMetadata(name string) bool {
	return name != opaqueWhiteout && len(name) > len(legacyWhiteoutPrefix) && strings.HasPrefix(name, legacyWhiteoutPrefix)
}

type overlayNode struct {
	children map[string]*overlayNode
	file     *File
	special  bool
}

type overlay struct {
	root  overlayNode
	nodes int
}

func newOverlay() overlay {
	return overlay{root: overlayNode{children: make(map[string]*overlayNode)}}
}

func (t *overlay) applyLayer(contents layerContents) error {
	for _, mark := range contents.whiteouts {
		t.hide(mark)
	}
	// Materialize whiteout parents before explicit entries so they cannot mask a replacement.
	for _, mark := range contents.whiteouts {
		if parent := mark.parent(); parent != "." {
			if err := t.apply(layerChange{name: parent, dir: true}); err != nil {
				return err
			}
		}
	}
	for _, change := range contents.changes {
		if err := t.apply(change); err != nil {
			return err
		}
	}
	return nil
}

func (w whiteout) parent() string {
	if w.opaque {
		return w.name
	}
	return path.Dir(w.name)
}

func (t *overlay) hide(mark whiteout) {
	parent := mark.parent()
	node := &t.root
	if parent != "." {
		for part := range strings.SplitSeq(parent, "/") {
			node = node.children[part]
			if node == nil {
				return
			}
		}
	}
	if mark.opaque {
		clear(node.children)
	} else {
		delete(node.children, path.Base(mark.name))
	}
}

func (t *overlay) apply(change layerChange) error {
	parent := &t.root
	if dir := path.Dir(change.name); dir != "." {
		for part := range strings.SplitSeq(dir, "/") {
			node, err := t.replace(parent, part, true, nil)
			if err != nil {
				return err
			}
			parent = node
		}
	}
	_, err := t.replace(parent, path.Base(change.name), change.dir, change.file)
	return err
}

func (t *overlay) replace(parent *overlayNode, name string, directory bool, file *File) (*overlayNode, error) {
	node := parent.children[name]
	if node == nil {
		t.nodes++
		if t.nodes > maxOverlayNodes {
			return nil, errors.New("image filesystem exceeds node limit")
		}
		node = &overlayNode{}
		parent.children[name] = node
	}
	node.file = file
	node.special = !directory && file == nil
	if !directory {
		node.children = nil
	} else if node.children == nil {
		node.children = make(map[string]*overlayNode)
	}
	return node, nil
}

func (t *overlay) files() (files []File, oversized, special int) {
	var appendFiles func(*overlayNode)
	appendFiles = func(node *overlayNode) {
		if file := node.file; file != nil {
			if file.store == nil {
				oversized++
			} else {
				files = append(files, *file)
			}
		} else if node.special {
			special++
		}
		for _, child := range node.children {
			appendFiles(child)
		}
	}
	appendFiles(&t.root)
	slices.SortFunc(files, func(a, b File) int { return cmp.Compare(a.Path, b.Path) })
	return files, oversized, special
}
