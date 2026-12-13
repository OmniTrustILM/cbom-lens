package imagesource

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	digest "github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/specs-go"
	oci "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/require"
)

var imageSchema2 = specs.Versioned{SchemaVersion: 2}

func TestOpenSavedImageFromGzipArchive(t *testing.T) {
	t.Parallel()
	const tag = "registry.example:5443/team/app:stable"
	files := selectionFiles{}
	layer := testTar(t, "etc/identity.pem", "visible evidence")
	layerDigest := digest.FromBytes(layer)
	layerName := "blobs/sha256/" + layerDigest.Encoded()
	files[layerName] = layer
	config := oci.Image{
		Platform: oci.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"},
		RootFS:   oci.RootFS{Type: "layers", DiffIDs: []digest.Digest{layerDigest}},
	}
	configBytes := selectionJSON(t, config)
	configDigest := digest.FromBytes(configBytes)
	configName := configDigest.Encoded() + ".json"
	files[configName] = configBytes
	files["manifest.json"] = selectionJSON(t, []savedManifest{
		{Config: "unused.json", RepoTags: []string{"registry.example/team/other:stable"}},
		{Config: configName, RepoTags: []string{tag}, Layers: []string{layerName}},
	})
	path := writeGzipImageArchive(t, files)
	image, err := Open(t.Context(), path, tag, "linux/arm64/v8", 1024)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, image.Close()) })
	require.Equal(t, tag, image.Reference)
	require.Equal(t, "registry.example:5443/team/app", image.Repository)
	require.Equal(t, configDigest.String(), image.ConfigDigest)
	require.Empty(t, image.ManifestDigest)
	require.Equal(t, "linux/arm64/v8", image.Platform)
	require.Len(t, image.Files, 1)
	require.Equal(t, "etc/identity.pem", image.Files[0].Path)
	require.Equal(t, layerDigest.String(), image.Files[0].DiffID)
	reader := image.Files[0].Open()
	defer func() { require.NoError(t, reader.Close()) }()
	contents, err := io.ReadAll(reader)
	require.NoError(t, err)
	require.Equal(t, "visible evidence", string(contents))
}

func TestOCISelectionFiltersNestedIndex(t *testing.T) {
	t.Parallel()
	const tag = "registry.example/team/app:stable"
	files := selectionFiles{"oci-layout": []byte(`{"imageLayoutVersion":"1.0.0"}`)}
	arm := files.ociManifest(t, oci.Platform{OS: "linux", Architecture: "arm64"})
	arm.Platform = &oci.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}
	amd := files.ociManifest(t, oci.Platform{OS: "linux", Architecture: "amd64"})
	amd.Platform = &oci.Platform{OS: "linux", Architecture: "amd64"}
	unknown := oci.Descriptor{MediaType: oci.MediaTypeImageManifest, Platform: &oci.Platform{OS: "unknown", Architecture: "unknown"}}
	nested := files.blob(t, oci.MediaTypeImageIndex, oci.Index{Versioned: imageSchema2, Manifests: []oci.Descriptor{unknown, amd, arm}})
	nested.Annotations = map[string]string{oci.AnnotationRefName: tag}
	files["index.json"] = selectionJSON(t, oci.Index{Versioned: imageSchema2, Manifests: []oci.Descriptor{nested}})

	_, err := selectImage(t.Context(), files.source(true), tag, "")
	require.ErrorContains(t, err, "ambiguous")
	got, err := selectImage(t.Context(), files.source(true), nested.Digest.String(), "linux/arm64/v8")
	require.NoError(t, err)
	require.Equal(t, tag, got.reference)
	require.Equal(t, arm.Digest, got.manifest)
	require.Equal(t, "linux/arm64/v8", got.platform)
	_, err = selectImage(t.Context(), files.source(true), tag, "linux/s390x")
	require.ErrorContains(t, err, "no image matches")
}

func TestOCISelectionRejectsInvalidMetadata(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, want string
		change     func(files selectionFiles, index *oci.Index, manifest *oci.Manifest, config *oci.Image)
	}{
		{"layout version", "unsupported OCI layout version", func(files selectionFiles, _ *oci.Index, _ *oci.Manifest, _ *oci.Image) {
			files["oci-layout"] = []byte(`{"imageLayoutVersion":"0.5.0"}`)
		}},
		{"invalid layout JSON", "parse image metadata", func(files selectionFiles, _ *oci.Index, _ *oci.Manifest, _ *oci.Image) {
			files["oci-layout"] = []byte(`{`)
		}},
		{"index version", "unsupported OCI index version", func(_ selectionFiles, index *oci.Index, _ *oci.Manifest, _ *oci.Image) {
			index.SchemaVersion = 1
		}},
		{"descriptor budget", "exceeds descriptor limit", func(_ selectionFiles, index *oci.Index, _ *oci.Manifest, _ *oci.Image) {
			index.Manifests = make([]oci.Descriptor, maxDescriptors+1)
		}},
		{"descriptor platform", "descriptor platform disagrees", func(_ selectionFiles, index *oci.Index, _ *oci.Manifest, _ *oci.Image) {
			index.Manifests[0].Platform = &oci.Platform{OS: "linux", Architecture: "s390x"}
		}},
		{"manifest version", "unsupported OCI image manifest version", func(_ selectionFiles, _ *oci.Index, manifest *oci.Manifest, _ *oci.Image) {
			manifest.SchemaVersion = 1
		}},
		{"non-image artifact", "no image matches", func(_ selectionFiles, _ *oci.Index, manifest *oci.Manifest, _ *oci.Image) {
			manifest.ArtifactType = "application/example"
		}},
		{"invalid configuration platform", "invalid platform", func(_ selectionFiles, _ *oci.Index, _ *oci.Manifest, config *oci.Image) {
			config.Architecture = ""
		}},
		{"layer count mismatch", "does not match the ordered layers", func(_ selectionFiles, _ *oci.Index, _ *oci.Manifest, config *oci.Image) {
			config.RootFS.DiffIDs = nil
		}},
		{"invalid layer diff ID", "invalid image layer DiffID", func(_ selectionFiles, _ *oci.Index, _ *oci.Manifest, config *oci.Image) {
			config.RootFS.DiffIDs = []digest.Digest{"invalid"}
		}},
		{"negative layer size", "negative OCI layer size", func(_ selectionFiles, _ *oci.Index, manifest *oci.Manifest, _ *oci.Image) {
			manifest.Layers[0].Size = -1
		}},
		{"invalid layer digest", "invalid image digest", func(_ selectionFiles, _ *oci.Index, manifest *oci.Manifest, _ *oci.Image) {
			manifest.Layers[0].Digest = "invalid"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := selectionFiles{"oci-layout": []byte(`{"imageLayoutVersion":"1.0.0"}`)}
			layer := files.blob(t, oci.MediaTypeImageLayer, map[string]string{"synthetic": "layer"})
			config := oci.Image{
				Platform: oci.Platform{OS: "linux", Architecture: "amd64"},
				RootFS:   oci.RootFS{Type: "layers", DiffIDs: []digest.Digest{layer.Digest}},
			}
			manifest := oci.Manifest{Versioned: imageSchema2, Layers: []oci.Descriptor{layer}}
			index := oci.Index{Versioned: imageSchema2, Manifests: []oci.Descriptor{{}}}
			tc.change(files, &index, &manifest, &config)
			manifest.Config = files.blob(t, oci.MediaTypeImageConfig, config)
			platform := index.Manifests[0].Platform
			index.Manifests[0] = files.blob(t, oci.MediaTypeImageManifest, manifest)
			index.Manifests[0].Platform = platform
			files["index.json"] = selectionJSON(t, index)
			_, err := selectImage(t.Context(), files.source(true), "", "")
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestSavedImageSelectionRejectsInvalidMetadata(t *testing.T) {
	t.Parallel()
	config := oci.Image{
		Platform: oci.Platform{OS: "linux", Architecture: "amd64"},
		RootFS:   oci.RootFS{Type: "layers", DiffIDs: []digest.Digest{digest.FromBytes(nil)}},
	}
	for _, tc := range []struct {
		name, config, platform, want string
		layers                       []string
	}{
		{name: "escaping config", config: "../config.json", want: "unsafe or oversized image path"},
		{name: "missing config", config: "missing.json", want: "open image metadata"},
		{name: "unmatched platform", config: "config.json", platform: "linux/arm64", want: "no image matches"},
		{name: "layer budget", config: "config.json", layers: make([]string, maxLayers+1), want: "exceeds layer count limit"},
		{name: "mismatched diff IDs", config: "config.json", want: "does not match the ordered layers"},
		{name: "escaping layer", config: "config.json", layers: []string{"../layer.tar"}, want: "unsafe or oversized image path"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := selectionFiles{
				"config.json":   selectionJSON(t, config),
				"manifest.json": selectionJSON(t, []savedManifest{{Config: tc.config, Layers: tc.layers}}),
			}
			_, err := selectImage(t.Context(), files.source(false), "", tc.platform)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestOpenRejectsInvalidImageArchives(t *testing.T) {
	t.Parallel()
	valid := testTar(t, "manifest.json", "[]")
	gzipArchive, err := os.ReadFile(writeGzipImageArchive(t, selectionFiles{"manifest.json": []byte("[]")}))
	require.NoError(t, err)
	var linked bytes.Buffer
	writer := tar.NewWriter(&linked)
	require.NoError(t, writer.WriteHeader(&tar.Header{Name: "oci-layout", Typeflag: tar.TypeSymlink, Linkname: "missing.json"}))
	require.NoError(t, writer.Close())
	for _, tc := range []struct {
		name, want string
		data       []byte
	}{
		{"missing layout and manifest", "open image metadata", testTar(t, "unrelated.json", "{}")},
		{"invalid tar header", "read image archive", bytes.Repeat([]byte("x"), 1024)},
		{"truncated tar member", "unexpected EOF", valid[:512]},
		{"unsafe tar path", "unsafe or oversized image path", testTar(t, "dir/../manifest.json", "[]")},
		{"duplicate tar member", "duplicate image archive entry", append(bytes.Clone(valid[:len(valid)-1024]), valid...)},
		{"truncated gzip header", "unexpected EOF", gzipArchive[:2]},
		{"truncated gzip payload", "unexpected EOF", gzipArchive[:len(gzipArchive)-1]},
		{"linked layout metadata", "must be a regular file", linked.Bytes()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "image.tar")
			require.NoError(t, os.WriteFile(path, tc.data, 0o600))
			_, err := Open(t.Context(), path, "", "", 1024)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestImageMetadataRejectsUnverifiedDescriptors(t *testing.T) {
	t.Parallel()
	files := selectionFiles{}
	descriptor := files.blob(t, oci.MediaTypeImageIndex, oci.Index{Versioned: imageSchema2})
	path, err := blobPath(descriptor.Digest)
	require.NoError(t, err)
	var index oci.Index
	reader := metadataReader{input: files.source(true), remaining: descriptor.Size - 1}
	require.ErrorContains(t, reader.descriptor(t.Context(), descriptor, &index), "exceeds size limit")
	reader.remaining = maxMetadataBytes
	badSize := descriptor
	badSize.Size++
	require.ErrorContains(t, reader.descriptor(t.Context(), badSize, &index), "unexpected size")
	badSize.Size = -1
	require.ErrorContains(t, reader.descriptor(t.Context(), badSize, &index), "negative image descriptor size")
	files[path] = bytes.Clone(files[path])
	files[path][0] ^= 1
	require.ErrorContains(t, reader.descriptor(t.Context(), descriptor, &index), "digest mismatch")
	delete(files, path)
	require.ErrorIs(t, reader.descriptor(t.Context(), descriptor, &index), fs.ErrNotExist)
}

func TestImageSelectionRejectsInvalidSelectors(t *testing.T) {
	t.Parallel()
	_, err := selectImage(t.Context(), input{}, strings.Repeat("a", maxReference+1), "")
	require.ErrorContains(t, err, "reference exceeds length limit")
	_, err = selectImage(t.Context(), input{}, "", "linux")
	require.ErrorContains(t, err, "must be os/architecture")
	_, err = selectImage(t.Context(), input{}, "", "linux/arm64/invalid!")
	require.ErrorContains(t, err, "invalid image platform")
}

type selectionFiles map[string][]byte

func (files selectionFiles) source(directory bool) input {
	return input{directory: directory, open: func(path string) (inputFile, error) {
		data, ok := files[path]
		if !ok {
			return inputFile{}, fs.ErrNotExist
		}
		return inputFile{ReadCloser: io.NopCloser(bytes.NewReader(data)), size: int64(len(data))}, nil
	}}
}

func (files selectionFiles) blob(t *testing.T, mediaType string, value any) oci.Descriptor {
	t.Helper()
	data := selectionJSON(t, value)
	d := digest.FromBytes(data)
	files["blobs/sha256/"+d.Encoded()] = data
	return oci.Descriptor{MediaType: mediaType, Digest: d, Size: int64(len(data))}
}

func (files selectionFiles) ociManifest(t *testing.T, platform oci.Platform) oci.Descriptor {
	t.Helper()
	config := files.blob(t, oci.MediaTypeImageConfig, oci.Image{Platform: platform, RootFS: oci.RootFS{Type: "layers"}})
	return files.blob(t, oci.MediaTypeImageManifest, oci.Manifest{Versioned: imageSchema2, Config: config})
}

func selectionJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	require.NoError(t, err)
	return data
}

func writeGzipImageArchive(t *testing.T, files selectionFiles) string {
	t.Helper()
	var output bytes.Buffer
	zipped := gzip.NewWriter(&output)
	archive := tar.NewWriter(zipped)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		data := files[name]
		require.NoError(t, archive.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Size: int64(len(data))}))
		_, err := archive.Write(data)
		require.NoError(t, err)
	}
	require.NoError(t, archive.Close())
	require.NoError(t, zipped.Close())
	path := filepath.Join(t.TempDir(), "image.tar.gz")
	require.NoError(t, os.WriteFile(path, output.Bytes(), 0o600))
	return path
}
