package walk

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/scanner/pem"
	"github.com/OmniTrustILM/cbom-lens/internal/service"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/stretchr/testify/require"
)

const (
	fixtureRepo     = "registry.example/team/app"
	fixtureTag      = fixtureRepo + ":stable"
	fixturePlatform = "linux/amd64"
	fixtureRefKey   = "org.opencontainers.image.ref.name"
	fixtureCertPath = "etc/ssl/current #1.pem"
)

type localMember struct {
	name string
	data string
	kind byte
	link string
}

type localImageFixture struct {
	files    map[string][]byte
	manifest v1.Descriptor
	config   v1.Descriptor
	layers   []v1.Descriptor
	raw      [][]byte
	diffIDs  []v1.Hash
}

func localFile(name, data string) localMember { return localMember{name: name, data: data} }

func TestLocalImageFinalFilesystemAcrossFormats(t *testing.T) {
	t.Parallel()
	cert := localCertificate(t)
	fixture := makeLocalImage(t, v1.Platform{OS: "linux", Architecture: "amd64"},
		[]localMember{
			localFile("etc/ssl/deleted.pem", cert),
			localFile("etc/ssl/keep.pem", cert),
			localFile(fixtureCertPath, "superseded"),
			localFile("opaque/deleted.pem", cert),
			localFile("formerly-dir/deleted.pem", cert),
			localFile("formerly-file", cert),
			localFile("formerly-link", cert),
			{name: "removed-special", kind: tar.TypeFifo},
		},
		[]localMember{
			localFile("opaque/new.pem", cert),
			localFile("opaque/.wh..wh..opq", ""),
			localFile(fixtureCertPath, cert),
			localFile("etc/ssl/.wh.current #1.pem", ""),
			localFile("etc/ssl/.wh.deleted.pem", ""),
			localFile("formerly-dir", "now a file"),
			localFile("formerly-dir/.wh.deleted.pem", ""),
			{name: "formerly-file", kind: tar.TypeDir},
			localFile("formerly-file/new.pem", cert),
			{name: "formerly-link", kind: tar.TypeSymlink, link: "etc/ssl/keep.pem"},
			{name: "etc/ssl/keep.pem", kind: tar.TypeXGlobalHeader},
			{name: "hardlink.pem", kind: tar.TypeLink, link: "etc/ssl/keep.pem"},
			{name: "special", kind: tar.TypeFifo},
			localFile(".wh.removed-special", ""),
		},
	)
	files := fixture.layout(t)
	digest := fixture.manifest.Digest.String()
	expected := map[string]string{
		fixtureCertPath:         cert,
		"etc/ssl/keep.pem":      cert,
		"opaque/new.pem":        cert,
		"formerly-dir":          "now a file",
		"formerly-file/new.pem": cert,
	}
	for _, test := range []struct {
		name, path, reference, digest string
	}{
		{"OCI directory", localDirectory(t, files), fixtureTag, digest},
		{"OCI archive", localArchive(t, files,
			localMember{name: "oci-layout", kind: tar.TypeXGlobalHeader},
			localMember{name: "oci-layout", kind: tar.TypeXGlobalHeader},
		), fixtureTag, digest},
		{"saved archive by configuration digest", localArchive(t, fixture.saved(t),
			localMember{name: "oci-layout", kind: tar.TypeXGlobalHeader},
			localMember{name: "unreferenced", kind: tar.TypeSymlink, link: "unavailable-entry"},
			localMember{name: "unreferenced-fifo", kind: tar.TypeFifo},
		), fixture.config.Digest.String(), ""},
		{"saved archive by tagged configuration pin", localArchive(t, fixture.saved(t)), fixtureTag + "@" + fixture.config.Digest.String(), ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := model.LocalImageConfig{Path: test.path, Reference: test.reference, Platform: fixturePlatform}
			wantIdentity := model.ImageIdentity{Repository: fixtureRepo, Digest: test.digest}
			seen := make(map[string]string)
			var observed []model.ImageIdentity
			var excluded []stats.CoverageReason
			observe := func(identity model.ImageIdentity) { observed = append(observed, identity) }
			exclude := func(reason stats.CoverageReason) { excluded = append(excluded, reason) }
			for entry, err := range LocalImageWithCoverage(t.Context(), stats.New(t.Name()), config, observe, exclude) {
				require.NoError(t, err)
				retainLocalEntry(t, entry)
				observation := entry.(model.ObservedEntry).Observation()
				require.NotContains(t, observation.Location, config.Path)
				location := localLocationPath(t, observation.Location, expected)
				require.NotContains(t, seen, location)
				seen[location] = entryText(t, entry)
				origin := observation.Context.Origin
				require.Equal(t, model.OriginImage, origin.Kind)
				require.Equal(t, test.digest, origin.Digest)
				require.Equal(t, fixture.config.Digest.String(), origin.ConfigDigest)
				require.Equal(t, fixturePlatform, origin.Platform)
				if test.digest != "" {
					require.Equal(t, wantIdentity, origin.Image)
				}
				layer := 1
				if location == "etc/ssl/keep.pem" {
					layer = 0
				}
				require.Equal(t, fixture.diffIDs[layer].String(), origin.LayerDiffID)
			}
			require.Equal(t, expected, seen)
			require.Equal(t, []stats.CoverageReason{stats.ReasonUnsupported, stats.ReasonUnsupported, stats.ReasonUnsupported}, excluded)
			if test.digest != "" {
				require.Equal(t, []model.ImageIdentity{wantIdentity}, observed)
			}
		})
	}
}

func TestLocalImageSelectsTaggedNestedPlatform(t *testing.T) {
	t.Parallel()
	amd := makeLocalImage(t, v1.Platform{OS: "linux", Architecture: "amd64"},
		[]localMember{localFile("platform", "amd64")})
	arm := makeLocalImage(t, v1.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"},
		[]localMember{localFile("platform", "arm64 v8")})
	other := makeLocalImage(t, v1.Platform{OS: "linux", Architecture: "amd64"},
		[]localMember{localFile("platform", "other")})
	amdManifest, armManifest := amd.manifest, arm.manifest
	amdManifest.Annotations, armManifest.Annotations = nil, nil
	amdManifest.Platform = &v1.Platform{OS: "linux", Architecture: "amd64"}
	armManifest.Platform = &v1.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}
	files := maps.Clone(amd.files)
	maps.Copy(files, arm.files)
	maps.Copy(files, other.files)
	nested := localBlob(t, files, types.OCIImageIndex, localIndex(t, amdManifest, armManifest))
	nested.Annotations = map[string]string{fixtureRefKey: fixtureTag, "io.containerd.image.name": "a.example/shared/app:copy"}
	otherManifest := other.manifest
	wrongPin := fixtureRepo + ":other@" + other.config.Digest.String()
	otherManifest.Annotations = map[string]string{fixtureRefKey: fixtureRepo + ":other", "io.containerd.image.name": wrongPin}
	otherDigestAlias := otherManifest
	otherDigestAlias.Annotations = map[string]string{fixtureRefKey: other.config.Digest.String()}
	files["index.json"] = localIndex(t, otherManifest, otherDigestAlias, nested)
	files["oci-layout"] = []byte(`{"imageLayoutVersion":"1.0.0"}`)
	source := localDirectory(t, files)
	for _, test := range []struct {
		name, reference, platform, want, err, repository string
	}{
		{name: "multiple references and platforms", err: "ambiguous"},
		{name: "ambiguous platform", reference: fixtureTag, err: "ambiguous"},
		{name: "ambiguous reference", platform: fixturePlatform, err: "ambiguous"},
		{name: "unknown reference", reference: fixtureRepo + ":missing", err: "missing"},
		{name: "unknown platform", reference: fixtureTag, platform: "linux/s390x", err: "linux/s390x"},
		{name: "explicit nested platform", reference: fixtureTag, platform: "linux/arm64/v8", want: "arm64 v8"},
		{name: "explicit nested manifest", reference: amdManifest.Digest.String(), want: "amd64"},
		{name: "qualified nested digest", reference: fixtureRepo + "@" + nested.Digest.String(), platform: fixturePlatform, want: "amd64", repository: fixtureRepo},
		{name: "tagged nested digest", reference: fixtureTag + "@" + nested.Digest.String(), platform: fixturePlatform, want: "amd64", repository: fixtureRepo},
		{name: "mismatched tagged digest annotation", reference: wrongPin, err: "no image matches"},
		{name: "mismatched bare digest annotation", reference: other.config.Digest.String(), err: "no image matches"},
		{name: "explicit other reference", reference: fixtureRepo + ":other", want: "other"},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := model.LocalImageConfig{Path: source, Reference: test.reference, Platform: test.platform}
			var contents []string
			var issues []error
			for entry, err := range LocalImage(t.Context(), stats.New(t.Name()), config, nil) {
				if err != nil {
					issues = append(issues, err)
					continue
				}
				retainLocalEntry(t, entry)
				if test.repository != "" {
					origin := entry.(model.ObservedEntry).Observation().Context.Origin
					require.Equal(t, model.ImageIdentity{Repository: test.repository, Digest: amdManifest.Digest.String()}, origin.Image)
				}
				contents = append(contents, entryText(t, entry))
			}
			inputErr := errors.Join(issues...)
			if test.err != "" {
				require.Error(t, inputErr)
				require.Contains(t, strings.ToLower(inputErr.Error()), test.err)
				require.Empty(t, contents)
				return
			}
			require.NoError(t, inputErr)
			require.Equal(t, []string{test.want}, contents)
		})
	}
}

func TestLocalImagePrefersRepositoryAcrossAliases(t *testing.T) {
	t.Parallel()
	fixture := makeLocalImage(t, v1.Platform{OS: "linux", Architecture: "amd64"},
		[]localMember{localFile("file", "evidence")})
	alias := func(label string) v1.Descriptor {
		descriptor := fixture.manifest
		descriptor.Annotations = map[string]string{fixtureRefKey: label}
		return descriptor
	}
	const repository = "y.example:5443/repo"
	manifestDigest := fixture.manifest.Digest.String()
	qualified := repository + ":tag@" + manifestDigest
	descriptors := []v1.Descriptor{alias(""), alias("aaa"), alias("z.example/repo:tag"), alias(qualified)}
	counter := stats.New(t.Name())
	for _, reverse := range []bool{false, true} {
		order := slices.Clone(descriptors)
		if reverse {
			slices.Reverse(order)
		}
		files := fixture.layout(t)
		files["index.json"] = localIndex(t, order...)
		source := localDirectory(t, files)
		for _, test := range []struct{ requested, scope, repository string }{
			{"", qualified, repository},
			{manifestDigest, qualified, repository},
			{repository + "@" + manifestDigest, qualified, repository},
			{qualified, qualified, repository},
			{repository + ":other@" + manifestDigest, qualified, repository},
			{"aaa", "aaa", ""},
		} {
			config := model.LocalImageConfig{Path: source, Reference: test.requested}
			count := 0
			for entry, err := range LocalImage(t.Context(), counter, config, nil) {
				require.NoError(t, err)
				retainLocalEntry(t, entry)
				origin := entry.(model.ObservedEntry).Observation().Context.Origin
				require.Equal(t, test.scope, origin.Scope)
				require.Equal(t, test.repository, origin.Image.Repository)
				require.Equal(t, manifestDigest, origin.Digest)
				if test.repository != "" {
					require.Equal(t, manifestDigest, origin.Image.Digest)
				}
				count++
			}
			require.Equal(t, 1, count)
		}
	}
}

func TestLocalImageSavedLegacyWhiteoutMetadata(t *testing.T) {
	t.Parallel()
	fixture := makeLocalImage(t, v1.Platform{OS: "linux", Architecture: "amd64"},
		[]localMember{localFile("old", "removed")},
		[]localMember{
			{name: ".wh..wh.plnk", kind: tar.TypeDir},
			localFile(".wh..wh.plnk/cache", "metadata"),
			{name: ".wh..wh.plnk/link", kind: tar.TypeLink, link: "current"},
			localFile(".wh.old", ""),
			localFile("current", "visible"),
		},
	)
	input := model.LocalImageConfig{Path: localArchive(t, fixture.saved(t))}
	count := 0
	for entry, err := range LocalImage(t.Context(), stats.New(t.Name()), input, nil) {
		require.NoError(t, err)
		retainLocalEntry(t, entry)
		require.Equal(t, "visible", entryText(t, entry))
		count++
	}
	require.Equal(t, 1, count)
}

func TestLocalImageCanceledOpen(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	input := model.LocalImageConfig{Path: t.TempDir()}
	for _, err := range LocalImage(ctx, stats.New(t.Name()), input, nil) {
		t.Fatalf("canceled image open yielded %v", err)
	}
}

func TestLocalImageRejectsInvalidInput(t *testing.T) {
	t.Parallel()
	fixture := makeLocalImage(t, v1.Platform{OS: "linux", Architecture: "amd64"},
		[]localMember{localFile("etc/ssl/current.pem", "evidence")})
	layerPath := localBlobPath(fixture.layers[0].Digest)
	configPath := localBlobPath(fixture.config.Digest)
	for _, test := range []struct {
		name   string
		source func(*testing.T) string
	}{
		{"missing layer", func(t *testing.T) string {
			files := fixture.layout(t)
			delete(files, layerPath)
			return localArchive(t, files)
		}},
		{"corrupt layer", func(t *testing.T) string {
			files := fixture.layout(t)
			files[layerPath] = bytes.Clone(files[layerPath])
			files[layerPath][0] ^= 0xff
			return localDirectory(t, files)
		}},
		{"corrupt manifest", func(t *testing.T) string {
			files := fixture.layout(t)
			path := localBlobPath(fixture.manifest.Digest)
			files[path] = bytes.Replace(files[path], []byte(`"schemaVersion":2`), []byte(`"schemaVersion":1`), 1)
			return localDirectory(t, files)
		}},
		{"configuration symlink outside layout", func(t *testing.T) string {
			dir := localDirectory(t, fixture.layout(t))
			source := filepath.Join(dir, filepath.FromSlash(configPath))
			target := filepath.Join(t.TempDir(), "outside.json")
			require.NoError(t, os.Rename(source, target))
			require.NoError(t, os.Symlink(target, source))
			return dir
		}},
		{"escaped saved archive configuration", func(t *testing.T) string {
			files := fixture.saved(t)
			config := fixture.config.Digest.Hex + ".json"
			files["manifest.json"] = bytes.Replace(files["manifest.json"], []byte(config), []byte("../"+config), 1)
			return localArchive(t, files)
		}},
		{"archive configuration symlink", func(t *testing.T) string {
			files := fixture.layout(t)
			delete(files, configPath)
			target := filepath.Join(t.TempDir(), "outside.json")
			require.NoError(t, os.WriteFile(target, fixture.files[configPath], 0o600))
			return localArchive(t, files, localMember{name: configPath, kind: tar.TypeSymlink, link: target})
		}},
		{"nonregular OCI marker blocks saved archive fallback", func(t *testing.T) string {
			files := fixture.saved(t)
			return localArchive(t, files, localMember{name: "oci-layout", kind: tar.TypeSymlink, link: "manifest.json"})
		}},
		{"duplicate archive entry", func(t *testing.T) string {
			files := fixture.layout(t)
			return localArchive(t, files, localMember{name: "index.json", kind: tar.TypeLink, link: "oci-layout"})
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := model.LocalImageConfig{Path: test.source(t)}
			var issues []error
			for entry, err := range LocalImage(t.Context(), stats.New(t.Name()), config, nil) {
				require.Nil(t, entry, "invalid input must not yield a scan entry")
				issues = append(issues, err)
			}
			require.Error(t, errors.Join(issues...))
		})
	}
}

func TestLocalImageLayerCannotEscape(t *testing.T) {
	t.Parallel()
	target := filepath.Join(t.TempDir(), "outside.pem")
	const outside = "outside content"
	require.NoError(t, os.WriteFile(target, []byte(outside), 0o600))
	fixture := makeLocalImage(t, v1.Platform{OS: "linux", Architecture: "amd64"},
		[]localMember{
			{name: "outside-through-link.pem", kind: tar.TypeSymlink, link: target},
			localFile("../outside.pem", "traversal"),
			localFile(filepath.ToSlash(target), "absolute"),
			localFile("valid.pem", "in-image"),
		})
	config := model.LocalImageConfig{Path: localDirectory(t, fixture.layout(t))}
	for entry, err := range LocalImage(t.Context(), stats.New(t.Name()), config, nil) {
		if err == nil {
			retainLocalEntry(t, entry)
			require.Equal(t, "in-image", entryText(t, entry))
		}
	}
	content, err := os.ReadFile(target)
	require.NoError(t, err)
	require.Equal(t, outside, string(content))
}

func TestLocalImageCycloneDXOccurrences(t *testing.T) {
	t.Parallel()
	cert := localCertificate(t)
	platform := v1.Platform{OS: "linux", Architecture: "amd64"}
	first := makeLocalImage(t, platform,
		[]localMember{localFile(fixtureCertPath, cert), localFile("removed.pem", cert)},
		[]localMember{localFile(".wh.removed.pem", "")},
	)
	second := makeLocalImage(t, platform,
		[]localMember{localFile(fixtureCertPath, cert), localFile("changed.txt", "other image")},
	)
	sources := []struct {
		image localImageFixture
		path  string
	}{
		{first, localDirectory(t, first.layout(t))},
		{second, localArchive(t, second.layout(t))},
	}
	for _, spec := range []cdx.SpecVersion{cdx.SpecVersion1_6, cdx.SpecVersion1_7} {
		t.Run(spec.String(), func(t *testing.T) {
			builder, err := bom.NewBuilder(model.CBOM{Version: spec.String()})
			require.NoError(t, err)
			counter := stats.New(t.Name())
			scanner := service.New(2, counter, []service.Detector{localPEMDetector{cdxprops.NewConverter()}})
			expected := make(map[string]string, len(sources))
			for _, source := range sources {
				config := model.LocalImageConfig{Path: source.path, Reference: fixtureTag}
				for findings, err := range scanner.Do(t.Context(), LocalImage(t.Context(), counter, config, nil)) {
					if errors.Is(err, model.ErrNoMatch) {
						continue
					}
					require.NoError(t, err)
					builder.AppendDetections(t.Context(), findings...)
				}
				expected[source.image.manifest.Digest.String()] = source.image.config.Digest.String()
			}
			var encoded bytes.Buffer
			require.NoError(t, builder.AsJSON(t.Context(), &encoded))
			var document cdx.BOM
			require.NoError(t, json.Unmarshal(encoded.Bytes(), &document))
			require.Equal(t, spec, document.SpecVersion)
			require.NotNil(t, document.Components)
			containerRefs := make(map[string]string)
			var occurrences []cdx.EvidenceOccurrence
			for _, component := range *document.Components {
				if component.Type == cdx.ComponentTypeContainer {
					require.Equal(t, fixtureRepo, component.Name)
					containerRefs[component.Version] = component.BOMRef
				}
				if component.CryptoProperties != nil && component.CryptoProperties.AssetType == cdx.CryptoAssetTypeCertificate {
					require.NotNil(t, component.Evidence)
					require.NotNil(t, component.Evidence.Occurrences)
					occurrences = append(occurrences, *component.Evidence.Occurrences...)
				}
			}
			require.Len(t, containerRefs, len(expected))
			require.Len(t, occurrences, len(expected))
			for _, occurrence := range occurrences {
				var details struct {
					model.ObservationContext
					ComponentRef string `json:"componentRef"`
				}
				require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &details))
				digest := details.Origin.Digest
				require.Contains(t, expected, digest)
				require.Equal(t, expected[digest], details.Origin.ConfigDigest)
				require.Equal(t, fixturePlatform, details.Origin.Platform)
				require.NotEmpty(t, details.ComponentRef)
				require.Equal(t, containerRefs[digest], details.ComponentRef)
				localLocationPath(t, occurrence.Location, map[string]string{fixtureCertPath: ""})
				delete(expected, digest)
			}
			require.Empty(t, expected)
		})
	}
}

type localPEMDetector struct{ converter cdxprops.Converter }

func (d localPEMDetector) Detect(ctx context.Context, data []byte, location string) ([]model.Detection, error) {
	bundle, err := (pem.Scanner{}).Scan(ctx, data, location)
	if err != nil {
		return nil, err
	}
	return []model.Detection{*d.converter.PEMBundle(ctx, bundle)}, nil
}

func makeLocalImage(t *testing.T, platform v1.Platform, layers ...[]localMember) localImageFixture {
	t.Helper()
	fixture := localImageFixture{files: make(map[string][]byte)}
	for _, entries := range layers {
		raw := localTar(t, entries)
		fixture.raw = append(fixture.raw, raw)
		diffID, _, err := v1.SHA256(bytes.NewReader(raw))
		require.NoError(t, err)
		fixture.diffIDs = append(fixture.diffIDs, diffID)
		var compressed bytes.Buffer
		writer := gzip.NewWriter(&compressed)
		_, err = writer.Write(raw)
		require.NoError(t, err)
		require.NoError(t, writer.Close())
		fixture.layers = append(fixture.layers, localBlob(t, fixture.files, types.OCILayer, compressed.Bytes()))
	}
	config := v1.ConfigFile{
		OS: platform.OS, Architecture: platform.Architecture, Variant: platform.Variant,
		RootFS: v1.RootFS{Type: "layers", DiffIDs: fixture.diffIDs},
	}
	fixture.config = localBlob(t, fixture.files, types.OCIConfigJSON, localJSON(t, config))
	manifest := v1.Manifest{SchemaVersion: 2, MediaType: types.OCIManifestSchema1, Layers: fixture.layers, Config: fixture.config}
	fixture.manifest = localBlob(t, fixture.files, types.OCIManifestSchema1, localJSON(t, manifest))
	fixture.manifest.Annotations = map[string]string{fixtureRefKey: fixtureTag}
	return fixture
}

func (fixture localImageFixture) layout(t *testing.T) map[string][]byte {
	t.Helper()
	files := maps.Clone(fixture.files)
	files["oci-layout"] = []byte(`{"imageLayoutVersion":"1.0.0"}`)
	files["index.json"] = localIndex(t, fixture.manifest)
	return files
}

func (fixture localImageFixture) saved(t *testing.T) map[string][]byte {
	t.Helper()
	config := fixture.config.Digest.Hex + ".json"
	files := map[string][]byte{config: fixture.files[localBlobPath(fixture.config.Digest)]}
	var layers []string
	for i, raw := range fixture.raw {
		path := fixture.diffIDs[i].Hex + "/layer.tar"
		files[path] = raw
		layers = append(layers, path)
	}
	files["manifest.json"] = localJSON(t, []any{map[string]any{
		"Config": config, "RepoTags": []string{fixtureTag}, "Layers": layers,
	}})
	return files
}

func localBlob(t *testing.T, files map[string][]byte, mediaType types.MediaType, data []byte) v1.Descriptor {
	t.Helper()
	digest, size, err := v1.SHA256(bytes.NewReader(data))
	require.NoError(t, err)
	files[localBlobPath(digest)] = data
	return v1.Descriptor{MediaType: mediaType, Digest: digest, Size: size}
}

func localBlobPath(digest v1.Hash) string { return "blobs/" + digest.Algorithm + "/" + digest.Hex }

func localIndex(t *testing.T, manifests ...v1.Descriptor) []byte {
	t.Helper()
	return localJSON(t, v1.IndexManifest{SchemaVersion: 2, MediaType: types.OCIImageIndex, Manifests: manifests})
}

func localJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	require.NoError(t, err)
	return data
}

func localDirectory(t *testing.T, files map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	for name, data := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
		require.NoError(t, os.WriteFile(path, data, 0o600))
	}
	return dir
}

func localArchive(t *testing.T, files map[string][]byte, extra ...localMember) string {
	t.Helper()
	var entries []localMember
	for _, name := range slices.Sorted(maps.Keys(files)) {
		entries = append(entries, localFile(name, string(files[name])))
	}
	path := filepath.Join(t.TempDir(), "image.tar")
	require.NoError(t, os.WriteFile(path, localTar(t, append(entries, extra...)), 0o600))
	return path
}

func localTar(t *testing.T, entries []localMember) []byte {
	t.Helper()
	var output bytes.Buffer
	writer := tar.NewWriter(&output)
	for _, entry := range entries {
		header := &tar.Header{Name: entry.name, Typeflag: entry.kind, Linkname: entry.link, Mode: 0o644, Size: int64(len(entry.data))}
		if entry.kind == tar.TypeXGlobalHeader {
			header.Mode = 0
			header.PAXRecords = map[string]string{"comment": "global metadata"}
		}
		require.NoError(t, writer.WriteHeader(header))
		_, err := writer.Write([]byte(entry.data))
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())
	return output.Bytes()
}

func localCertificate(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../bom/testdata/fixtures/ed25519-cert.pem")
	require.NoError(t, err)
	return string(data)
}

func retainLocalEntry(t *testing.T, entry model.Entry) {
	t.Helper()
	if releaser, ok := entry.(model.Releaser); ok {
		t.Cleanup(releaser.Release)
	}
}

func localLocationPath(t *testing.T, location string, expected map[string]string) string {
	t.Helper()
	uri, err := url.Parse(location)
	require.NoError(t, err)
	require.Equal(t, "container", uri.Scheme)
	require.Empty(t, uri.Fragment)
	for candidate := range expected {
		if strings.HasSuffix(uri.Path, "/"+candidate) {
			return candidate
		}
	}
	t.Fatalf("unexpected in-image path in %s", location)
	return ""
}
