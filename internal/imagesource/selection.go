package imagesource

import (
	"context"
	_ "crypto/sha256" // Register SHA-256 for OCI digest verification.
	_ "crypto/sha512" // Register SHA-384 and SHA-512 for OCI digest verification.
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/opencontainers/go-digest"
	oci "github.com/opencontainers/image-spec/specs-go/v1"
)

const (
	maxDocumentBytes = 4 << 20
	maxMetadataBytes = 32 << 20
	maxIndexDepth    = 8
	maxDescriptors   = 4096
	maxLayers        = 512
	maxReference     = 1024
)

type selection struct {
	reference, repository, platform string
	manifest, config                digest.Digest
	layers                          []layerSource
	rank                            referenceRank
}

type layerSource struct {
	path            string
	mediaType       string
	size            int64
	digest          digest.Digest
	diffID          digest.Digest
	legacyWhiteouts bool
}

type metadataReader struct {
	input        input
	openManifest openBlob
	remaining    int64
}

func (m *metadataReader) read(ctx context.Context, path string, expected digest.Digest, size int64, value any) (digest.Digest, error) {
	file, err := m.input.open(path)
	if err != nil {
		return "", fmt.Errorf("open image metadata %q: %w", path, err)
	}
	return m.decode(ctx, file, path, expected, size, value)
}

func (m *metadataReader) decode(ctx context.Context, file inputFile, path string, expected digest.Digest, size int64, value any) (digest.Digest, error) {
	defer func() { _ = file.Close() }()
	if size >= 0 && file.size != size {
		return "", fmt.Errorf("image metadata %q has an unexpected size", path)
	}
	if file.size > maxDocumentBytes || file.size > m.remaining {
		return "", errors.New("image metadata exceeds size limit")
	}
	data, err := io.ReadAll(io.LimitReader(contextReader(ctx, file), file.size+1))
	if err != nil {
		return "", err
	}
	if int64(len(data)) != file.size {
		return "", fmt.Errorf("image metadata %q changed size while reading", path)
	}
	m.remaining -= file.size
	actual := digest.FromBytes(data)
	if expected != "" {
		actual = expected.Algorithm().FromBytes(data)
		if actual != expected {
			return "", fmt.Errorf("image metadata %q digest mismatch", path)
		}
	}
	if err := json.Unmarshal(data, value); err != nil {
		return "", fmt.Errorf("parse image metadata %q: %w", path, err)
	}
	return actual, nil
}

func (m *metadataReader) descriptor(ctx context.Context, d oci.Descriptor, value any) error {
	return m.readDescriptor(ctx, m.input.openBlob, d, value)
}

func (m *metadataReader) manifest(ctx context.Context, d oci.Descriptor, value any) error {
	return m.readDescriptor(ctx, m.openManifest, d, value)
}

func (m *metadataReader) readDescriptor(ctx context.Context, open openBlob, d oci.Descriptor, value any) error {
	path, err := blobPath(d.Digest)
	if err != nil {
		return err
	}
	if d.Size < 0 {
		return errors.New("negative image descriptor size")
	}
	// Descriptor URLs and inline data do not determine where bytes are retrieved.
	if open == nil {
		_, err := m.read(ctx, path, d.Digest, d.Size, value)
		return err
	}
	if d.Size > maxDocumentBytes || d.Size > m.remaining {
		return errors.New("image metadata exceeds size limit")
	}
	file, err := open(d.Digest, d.Size)
	if err != nil {
		return fmt.Errorf("open image metadata %q: %w", path, err)
	}
	_, err = m.decode(ctx, file, path, d.Digest, d.Size, value)
	return err
}

func blobPath(value digest.Digest) (string, error) {
	if err := value.Validate(); err != nil {
		return "", fmt.Errorf("invalid image digest: %w", err)
	}
	return "blobs/" + value.Algorithm().String() + "/" + value.Encoded(), nil
}

type imageSelector struct {
	metadata    *metadataReader
	reference   string
	platform    []string
	descriptors int
	matches     map[imageKey]selection
}

type imageKey struct {
	digest   digest.Digest
	platform string
}

func selectImage(ctx context.Context, input input, reference, platform string) (selection, error) {
	if len(reference) > maxReference {
		return selection{}, errors.New("image reference exceeds length limit")
	}
	parts, err := parsePlatformSelector(platform)
	if err != nil {
		return selection{}, err
	}
	s := imageSelector{
		metadata:  &metadataReader{input: input, remaining: maxMetadataBytes},
		reference: reference,
		platform:  parts,
		matches:   make(map[imageKey]selection),
	}
	var layout oci.ImageLayout
	_, err = s.metadata.read(ctx, "oci-layout", "", -1, &layout)
	switch {
	case err == nil:
		if layout.Version != oci.ImageLayoutVersion {
			return selection{}, fmt.Errorf("unsupported OCI layout version %q", layout.Version)
		}
		err = s.ociLayout(ctx)
	case !input.directory && errors.Is(err, fs.ErrNotExist):
		err = s.savedArchive(ctx)
	}
	if err != nil {
		return selection{}, err
	}
	return s.selected(reference, platform)
}

func (s *imageSelector) selected(reference, platform string) (selection, error) {
	if len(s.matches) == 1 {
		for _, selected := range s.matches {
			return selected, nil
		}
	}
	if len(s.matches) == 0 {
		return selection{}, fmt.Errorf("no image matches reference %q and platform %q", reference, platform)
	}
	return selection{}, fmt.Errorf("ambiguous image selection for reference %q and platform %q: specify an image reference or digest and platform", reference, platform)
}

func parsePlatformSelector(platform string) ([]string, error) {
	if platform == "" {
		return nil, nil
	}
	parts := strings.Split(platform, "/")
	if len(parts) < 2 || len(parts) > 3 {
		return nil, errors.New("image platform must be os/architecture or os/architecture/variant")
	}
	for _, part := range parts {
		if !platformPart(part) {
			return nil, errors.New("invalid image platform")
		}
	}
	return parts, nil
}

func platformPart(value string) bool {
	return value != "" && len(value) <= 64 && strings.Trim(value, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") == ""
}

func (s *imageSelector) ociLayout(ctx context.Context) error {
	var index oci.Index
	if _, err := s.metadata.read(ctx, "index.json", "", -1, &index); err != nil {
		return err
	}
	return s.visitIndex(ctx, index, nil, nil, 1)
}

func (s *imageSelector) visitIndex(ctx context.Context, index oci.Index, labels []string, indexes []digest.Digest, depth int) error {
	if index.SchemaVersion != 2 || depth > maxIndexDepth {
		return errors.New("unsupported OCI index version or nesting depth")
	}
	for _, descriptor := range index.Manifests {
		s.descriptors++
		if s.descriptors > maxDescriptors {
			return errors.New("OCI image index exceeds descriptor limit")
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.visitDescriptor(ctx, descriptor, labels, indexes, depth); err != nil {
			return err
		}
	}
	return nil
}

func (s *imageSelector) visitDescriptor(ctx context.Context, descriptor oci.Descriptor, labels []string, indexes []digest.Digest, depth int) error {
	if p := descriptor.Platform; p != nil {
		if p.OS == "unknown" || p.Architecture == "unknown" || !s.matchesPlatform(*p, true) {
			return nil
		}
	}
	names := append(slices.Clone(labels), descriptor.Annotations["org.opencontainers.image.ref.name"], descriptor.Annotations["io.containerd.image.name"])
	switch types.MediaType(descriptor.MediaType) {
	case types.OCIImageIndex, types.DockerManifestList:
		var child oci.Index
		if err := s.metadata.manifest(ctx, descriptor, &child); err != nil {
			return err
		}
		childIndexes := append(slices.Clone(indexes), descriptor.Digest)
		return s.visitIndex(ctx, child, names, childIndexes, depth+1)
	case types.OCIManifestSchema1, types.DockerManifestSchema2:
		if s.matchesReference(names, descriptor.Digest) || slices.ContainsFunc(indexes, func(d digest.Digest) bool {
			return s.matchesReference(names, d)
		}) {
			return s.ociManifest(ctx, descriptor, names)
		}
	}
	return nil
}

func (s *imageSelector) ociManifest(ctx context.Context, descriptor oci.Descriptor, names []string) error {
	var manifest oci.Manifest
	if err := s.metadata.manifest(ctx, descriptor, &manifest); err != nil {
		return err
	}
	if manifest.ArtifactType != "" || manifest.Config.MediaType != oci.MediaTypeImageConfig &&
		manifest.Config.MediaType != string(types.DockerConfigJSON) {
		return nil
	}
	if manifest.SchemaVersion != 2 || len(manifest.Layers) > maxLayers {
		return errors.New("unsupported OCI image manifest version or layer count")
	}
	var config oci.Image
	if err := s.metadata.descriptor(ctx, manifest.Config, &config); err != nil {
		return err
	}
	if err := reconcileOCIPlatform(descriptor.Platform, &config.Platform); err != nil {
		return err
	}
	if !s.matchesPlatform(config.Platform, false) {
		return nil
	}
	if err := checkConfig(config, len(manifest.Layers)); err != nil {
		return err
	}
	layers := make([]layerSource, 0, len(manifest.Layers))
	for i, layer := range manifest.Layers {
		path, err := blobPath(layer.Digest)
		if err != nil {
			return err
		}
		if layer.Size < 0 {
			return errors.New("negative OCI layer size")
		}
		layers = append(layers, layerSource{
			path: path, mediaType: layer.MediaType, size: layer.Size,
			digest: layer.Digest, diffID: config.RootFS.DiffIDs[i],
		})
	}
	s.add(names, descriptor.Digest, manifest.Config.Digest, config.Platform, layers)
	return nil
}

func reconcileOCIPlatform(descriptor, config *oci.Platform) error {
	if descriptor == nil {
		return nil
	}
	if descriptor.OS != "" && descriptor.OS != config.OS ||
		descriptor.Architecture != "" && descriptor.Architecture != config.Architecture ||
		descriptor.Variant != "" && config.Variant != "" && descriptor.Variant != config.Variant {
		return errors.New("OCI descriptor platform disagrees with image configuration")
	}
	if config.Variant == "" {
		config.Variant = descriptor.Variant
	}
	return nil
}

type savedManifest struct {
	Config   string
	RepoTags []string
	Layers   []string
}

func (s *imageSelector) savedArchive(ctx context.Context) error {
	var images []savedManifest
	if _, err := s.metadata.read(ctx, "manifest.json", "", -1, &images); err != nil {
		return err
	}
	if len(images) > maxDescriptors {
		return errors.New("saved image archive exceeds image count limit")
	}
	for _, image := range images {
		if err := s.savedImage(ctx, image); err != nil {
			return err
		}
	}
	return nil
}

func (s *imageSelector) savedImage(ctx context.Context, image savedManifest) error {
	requestedDigest := s.reference
	if _, pin, ok := strings.Cut(s.reference, "@"); ok {
		requestedDigest = pin
	}
	if s.reference != "" && !slices.Contains(image.RepoTags, s.reference) && digest.Digest(requestedDigest).Validate() != nil {
		return nil
	}
	configPath, err := tarPath(image.Config, false)
	if err != nil {
		return err
	}
	var config oci.Image
	configDigest, err := s.metadata.read(ctx, configPath, archiveMemberDigest(configPath), -1, &config)
	if err != nil {
		return err
	}
	if !s.matchesReference(image.RepoTags, configDigest) || !s.matchesPlatform(config.Platform, false) {
		return nil
	}
	if len(image.Layers) > maxLayers {
		return errors.New("saved image exceeds layer count limit")
	}
	if err := checkConfig(config, len(image.Layers)); err != nil {
		return err
	}
	layers := make([]layerSource, 0, len(image.Layers))
	for i, member := range image.Layers {
		layerPath, err := tarPath(member, false)
		if err != nil {
			return err
		}
		layers = append(layers, layerSource{
			path: layerPath, size: -1, digest: archiveMemberDigest(layerPath),
			diffID: config.RootFS.DiffIDs[i], legacyWhiteouts: true,
		})
	}
	s.add(image.RepoTags, "", configDigest, config.Platform, layers)
	return nil
}

func archiveMemberDigest(member string) digest.Digest {
	if hex, ok := strings.CutSuffix(member, ".json"); ok {
		value := digest.NewDigestFromEncoded(digest.SHA256, hex)
		if value.Validate() == nil {
			return value
		}
	}
	if body, ok := strings.CutPrefix(member, "blobs/"); ok {
		algorithm, encoded, _ := strings.Cut(body, "/")
		value := digest.NewDigestFromEncoded(digest.Algorithm(algorithm), encoded)
		if value.Validate() == nil {
			return value
		}
	}
	return ""
}

func checkConfig(config oci.Image, layers int) error {
	if !platformPart(config.OS) || !platformPart(config.Architecture) || config.Variant != "" && !platformPart(config.Variant) {
		return errors.New("image configuration has an invalid platform")
	}
	if config.RootFS.Type != "layers" || len(config.RootFS.DiffIDs) != layers {
		return errors.New("image configuration does not match the ordered layers")
	}
	for _, diffID := range config.RootFS.DiffIDs {
		if err := diffID.Validate(); err != nil {
			return fmt.Errorf("invalid image layer DiffID: %w", err)
		}
	}
	return nil
}

func (s *imageSelector) matchesPlatform(platform oci.Platform, partial bool) bool {
	if len(s.platform) == 0 {
		return true
	}
	values := [3]string{platform.OS, platform.Architecture, platform.Variant}
	for i, want := range s.platform {
		if values[i] != want && (!partial || values[i] != "") {
			return false
		}
	}
	return true
}

func (s *imageSelector) matchesReference(names []string, value digest.Digest) bool {
	if s.reference == "" || s.reference == value.String() {
		return true
	}
	if _, pinned, ok := strings.Cut(s.reference, "@"); ok {
		if pinned != value.String() {
			return false
		}
		repository := imageRepository(s.reference)
		return repository != "" && slices.ContainsFunc(names, func(label string) bool {
			return imageRepository(label) == repository
		})
	}
	return slices.Contains(names, s.reference) && digest.Digest(s.reference).Validate() != nil
}

type referenceRank int

const (
	digestReference referenceRank = iota
	tagReference
	repositoryReference
	pinnedReference
	requestedReference
)

func (s *imageSelector) add(names []string, manifest, config digest.Digest, platform oci.Platform, layers []layerSource) {
	ref, rank := bestReference(names, s.reference)
	key := imageKey{manifest, formatPlatform(platform)}
	if key.digest == "" {
		key.digest = config
	}
	if ref == "" {
		ref = key.digest.String()
	}
	if existing, exists := s.matches[key]; exists && !preferReference(ref, rank, existing.reference, existing.rank) {
		return
	}
	s.matches[key] = selection{
		reference: ref, repository: imageRepository(ref), platform: key.platform,
		manifest: manifest, config: config, layers: layers, rank: rank,
	}
}

func bestReference(names []string, requested string) (string, referenceRank) {
	var best string
	bestRank := digestReference
	var pinnedRepository string
	if _, pin, ok := strings.Cut(requested, "@"); ok && digest.Digest(pin).Validate() == nil {
		pinnedRepository = imageRepository(requested)
	}
	for _, label := range names {
		if !validLabel(label) || digest.Digest(label).Validate() == nil {
			continue
		}
		repository := imageRepository(label)
		rank := tagReference
		switch {
		case label == requested:
			return label, requestedReference
		case repository != "" && repository == pinnedRepository:
			rank = pinnedReference
		case repository != "":
			rank = repositoryReference
		}
		if preferReference(label, rank, best, bestRank) {
			best, bestRank = label, rank
		}
	}
	return best, bestRank
}

func preferReference(candidate string, rank referenceRank, current string, currentRank referenceRank) bool {
	return rank > currentRank || rank == currentRank && candidate < current
}

func validLabel(label string) bool {
	return label != "" && label != "." && label != ".." && len(label) <= maxReference &&
		!strings.ContainsAny(label, "\\\x00\r\n\t ?#") && !strings.Contains(label, "://") &&
		path.Clean(label) == label && !strings.HasPrefix(label, "/") && !strings.HasPrefix(label, "../")
}

func imageRepository(reference string) string {
	if !validLabel(reference) || !strings.ContainsAny(reference, "/:") || digest.Digest(reference).Validate() == nil {
		return ""
	}
	if _, err := name.ParseReference(reference); err != nil {
		return ""
	}
	repository, _, _ := strings.Cut(reference, "@")
	if tag := strings.LastIndexByte(repository, ':'); tag > strings.LastIndexByte(repository, '/') {
		repository = repository[:tag]
	}
	return repository
}

func formatPlatform(platform oci.Platform) string {
	parts := [3]string{platform.OS, platform.Architecture, platform.Variant}
	if platform.Variant == "" {
		return strings.Join(parts[:2], "/")
	}
	return strings.Join(parts[:], "/")
}
