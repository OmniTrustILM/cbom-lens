package imagesource

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/opencontainers/go-digest"
	oci "github.com/opencontainers/image-spec/specs-go/v1"
)

const registryRetrievalTimeout = 30 * time.Minute

// parseRegistryReference accepts an explicitly tagged or digest-pinned repository.
// Errors omit the supplied value, which may accidentally contain credentials.
func parseRegistryReference(reference string) (name.Reference, error) {
	if validLabel(reference) {
		ref, err := name.ParseReference(reference, name.StrictValidation)
		if err == nil {
			return ref, nil
		}
	}
	return nil, errors.New("registry image reference must be a registry/repository:tag or registry/repository@digest")
}

// OpenRegistry resolves a registry reference and snapshots the verified final filesystem.
func OpenRegistry(ctx context.Context, reference, platform string, maxFileSize int64) (*Image, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, registryRetrievalTimeout)
	defer cancel()

	ref, err := parseRegistryReference(reference)
	if err != nil {
		return nil, err
	}
	parts, err := parsePlatformSelector(platform)
	if err != nil {
		return nil, err
	}
	registry, err := newRegistryReader(ctx, ref.Context(), http.DefaultTransport)
	if err != nil {
		return nil, err
	}
	root, data, err := registry.root(ctx, ref)
	if err != nil {
		return nil, err
	}
	openBlob := func(d digest.Digest, size int64) (inputFile, error) {
		return registry.open(ctx, "blobs", d, size)
	}
	source := input{openBlob: openBlob}
	metadata := &metadataReader{
		input: source, remaining: maxMetadataBytes,
		openManifest: func(d digest.Digest, size int64) (inputFile, error) {
			if d == root.Digest {
				return inputFile{ReadCloser: io.NopCloser(bytes.NewReader(data)), size: root.Size}, nil
			}
			return registry.open(ctx, "manifests", d, size)
		},
	}
	selector := imageSelector{metadata: metadata, platform: parts, matches: make(map[imageKey]selection)}
	if err := selector.visitDescriptor(ctx, root, nil, nil, 0); err != nil {
		return nil, err
	}
	selected, err := selector.selected(reference, platform)
	if err != nil {
		return nil, err
	}
	selected.reference, selected.repository = reference, ref.Context().Name()
	image, err := snapshotImage(ctx, source, selected, maxFileSize)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		_ = image.Close()
		return nil, err
	}
	image.Source = ref.Context().RegistryStr()
	return image, nil
}

func (r registryReader) root(ctx context.Context, ref name.Reference) (oci.Descriptor, []byte, error) {
	response, err := r.get(ctx, "manifests", ref.Identifier())
	if err != nil {
		return oci.Descriptor{}, nil, err
	}
	defer func() { _ = response.Body.Close() }()

	mediaType, _, _ := strings.Cut(response.Header.Get("Content-Type"), ";")
	mediaType = strings.TrimSpace(mediaType)
	switch types.MediaType(mediaType) {
	case types.OCIImageIndex, types.DockerManifestList, types.OCIManifestSchema1, types.DockerManifestSchema2:
	default:
		return oci.Descriptor{}, nil, errors.New("unsupported registry manifest media type")
	}
	if response.ContentLength > maxDocumentBytes {
		return oci.Descriptor{}, nil, errors.New("image metadata exceeds size limit")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxDocumentBytes+1))
	if err != nil {
		return oci.Descriptor{}, nil, err
	}
	if len(data) > maxDocumentBytes {
		return oci.Descriptor{}, nil, errors.New("image metadata exceeds size limit")
	}
	resolved := digest.FromBytes(data)
	if header := response.Header.Get("Docker-Content-Digest"); header != "" {
		advertised, err := digest.Parse(header)
		if err != nil || advertised.Algorithm().FromBytes(data) != advertised {
			return oci.Descriptor{}, nil, errors.New("registry manifest digest mismatch")
		}
		resolved = advertised
	}
	if pin, ok := ref.(name.Digest); ok {
		expected := digest.Digest(pin.DigestStr())
		if expected.Algorithm().FromBytes(data) != expected {
			return oci.Descriptor{}, nil, errors.New("registry manifest digest mismatch")
		}
		resolved = expected
	}
	return oci.Descriptor{MediaType: mediaType, Digest: resolved, Size: int64(len(data))}, data, nil
}

func (r registryReader) open(ctx context.Context, kind string, d digest.Digest, size int64) (inputFile, error) {
	response, err := r.get(ctx, kind, d.String())
	if err != nil {
		return inputFile{}, err
	}
	if response.ContentLength >= 0 && response.ContentLength != size {
		_ = response.Body.Close()
		return inputFile{}, fmt.Errorf("registry %s response has an unexpected size", kind)
	}
	return inputFile{ReadCloser: response.Body, size: size}, nil
}
