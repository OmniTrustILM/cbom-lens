package walk

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/anchore/stereoscope/pkg/file"
	"github.com/anchore/stereoscope/pkg/filetree/filenode"
	"github.com/anchore/stereoscope/pkg/image"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/moby/moby/client"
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
	for entry, err := range image1(t.Context(), stats.New(t.Name()), "podman", img, imageOrigin(img.Metadata, "fixture:v1"), globs, nil) {
		require.NoError(t, err)
		entries = append(entries, entry)
	}
	require.Len(t, entries, 1)
	require.NoDirExists(t, cacheDir)
	require.Equal(t, "container://podman/v1/app.apk!/META-INF/CERT.PEM", entries[0].Location())
	require.Equal(t, "certificate", entryText(t, entries[0]))
	require.Equal(t, img.Layers[0].Metadata.Digest, entries[0].(model.ObservedEntry).Observation().Context.Origin.LayerDiffID)
}

func provenanceFixtureImage(t *testing.T, tag, filename string, data []byte) (*image.Image, string) {
	t.Helper()
	container := provenanceContainer(t, filename, data)
	cacheDir := t.TempDir()
	digest, err := container.Digest()
	require.NoError(t, err)
	img := image.New(container, file.NewTempDirGenerator("image-test"), cacheDir,
		image.WithTags(tag), image.WithManifestDigest(digest.String()))
	t.Cleanup(func() { require.NoError(t, img.Cleanup()) })
	require.NoError(t, img.Read(t.Context()))
	return img, cacheDir
}

func provenanceContainer(t *testing.T, filename string, data []byte) v1.Image {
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
	return container
}

func TestVerifiedImageIdentity(t *testing.T) {
	t.Parallel()

	const repository = "registry.example/project/image"
	const tag = repository + ":stable"
	firstDigest := "sha256:" + strings.Repeat("a", 64)
	otherDigest := "sha256:" + strings.Repeat("b", 64)
	configID := "sha256:" + strings.Repeat("c", 64)
	ref := repository + "@" + firstDigest
	repoDigests := []string{"registry.example/other/image@" + otherDigest, ref}
	expected := model.ImageIdentity{Repository: repository, Digest: firstDigest}
	for _, tt := range []struct {
		name        string
		requested   string
		scope       string
		inspectID   string
		repoDigests []string
		manifest    string
		want        model.ImageIdentity
	}{
		{name: "tag", requested: tag, scope: tag, inspectID: configID, repoDigests: repoDigests, want: expected},
		{name: "digest", requested: ref, scope: ref, inspectID: configID, repoDigests: repoDigests, want: expected},
		{name: "verified manifest", requested: ref, scope: ref, inspectID: configID, manifest: firstDigest, want: expected},
		{name: "unverified digest", requested: ref, scope: ref, inspectID: configID, repoDigests: repoDigests[:1]},
		{name: "missing repo digest", requested: tag, scope: tag, inspectID: configID, manifest: firstDigest},
		{name: "moved tag", requested: tag, scope: tag, inspectID: otherDigest, repoDigests: repoDigests},
		{name: "bare image config ID", requested: configID, scope: configID, inspectID: configID, repoDigests: repoDigests},
		{name: "ambiguous repo digest", requested: tag, scope: tag, inspectID: configID, repoDigests: []string{ref, repository + "@" + otherDigest}},
		{name: "matched among repo digests", requested: tag, scope: tag, inspectID: configID, manifest: firstDigest,
			repoDigests: []string{repository + "@" + otherDigest, ref}, want: expected},
	} {
		t.Run(tt.name, func(t *testing.T) {
			metadata := image.Metadata{ID: configID, ManifestDigest: tt.manifest}
			var inspected client.ImageInspectResult
			inspected.ID, inspected.RepoDigests = tt.inspectID, tt.repoDigests
			require.Equal(t, tt.want, verifiedImageIdentity(metadata, inspected, tt.requested, tt.scope))
		})
	}
}

func TestResolvedImageOriginKeepsOnlyVerifiedDigest(t *testing.T) {
	const repository = "registry.example/project/image"
	const alias = "registry.example/other/image"
	const tag = repository + ":stable"
	firstDigest := "sha256:" + strings.Repeat("a", 64)
	secondDigest := "sha256:" + strings.Repeat("b", 64)
	manifestDigest := "sha256:" + strings.Repeat("c", 64)
	configID := "sha256:abc" + strings.Repeat("d", 61)
	firstRef, secondRef := repository+"@"+firstDigest, repository+"@"+secondDigest
	aliasRef := alias + "@" + firstDigest
	aliasTag, err := name.NewTag(alias + ":stable")
	require.NoError(t, err)
	namedTag, err := name.NewTag("abc")
	require.NoError(t, err)
	namedRef := namedTag.Context().Name() + "@" + firstDigest

	for _, tt := range []struct {
		name        string
		requested   string
		enumerated  bool
		tags        []name.Tag
		repoDigests []string
		wantScope   string
		wantDigest  string
	}{
		{name: "ambiguous tag digests", requested: tag, repoDigests: []string{firstRef, secondRef}, wantScope: tag},
		{name: "different repository alias", requested: tag, tags: []name.Tag{aliasTag}, repoDigests: []string{aliasRef}, wantScope: tag},
		{name: "requested repository wins", requested: tag, tags: []name.Tag{aliasTag}, repoDigests: []string{aliasRef, firstRef},
			wantScope: tag, wantDigest: firstDigest},
		{name: "explicit config ID", requested: configID, tags: []name.Tag{aliasTag}, repoDigests: []string{aliasRef}, wantScope: configID},
		{name: "short config ID", requested: strings.TrimPrefix(configID, "sha256:")[:12], tags: []name.Tag{aliasTag},
			repoDigests: []string{aliasRef}, wantScope: configID},
		{name: "bare repository sharing ID prefix", requested: "abc", tags: []name.Tag{namedTag},
			repoDigests: []string{namedRef}, wantScope: namedTag.Name(), wantDigest: firstDigest},
		{name: "bare ID prefix without matching tag", requested: "abc", tags: []name.Tag{aliasTag},
			repoDigests: []string{aliasRef}, wantScope: configID},
		{name: "enumerated opaque ID", requested: configID, enumerated: true, repoDigests: []string{firstRef, secondRef}, wantScope: configID},
		{name: "enumerated verified repository", requested: configID, enumerated: true, repoDigests: []string{firstRef},
			wantScope: firstRef, wantDigest: firstDigest},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inspectResponse, err := json.Marshal(map[string]any{"Id": configID, "RepoDigests": tt.repoDigests})
			require.NoError(t, err)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write(inspectResponse)
			}))
			defer server.Close()
			cli, err := client.New(client.WithHost("tcp://"+server.Listener.Addr().String()), client.WithAPIVersion("1.53"))
			require.NoError(t, err)
			t.Cleanup(func() { _ = cli.Close() })

			metadata := image.Metadata{ID: configID, ManifestDigest: manifestDigest, Tags: tt.tags, RepoDigests: tt.repoDigests}
			origin := resolvedImageOrigin(t.Context(), cli, metadata, tt.requested, tt.enumerated)
			require.Equal(t, tt.wantScope, origin.Scope)
			require.Equal(t, tt.wantDigest, origin.Digest)
			require.Equal(t, tt.wantDigest, origin.Image.Digest)
			if tt.wantDigest != "" {
				ref, err := name.ParseReference(tt.wantScope)
				require.NoError(t, err)
				require.Equal(t, ref.Context().Name(), origin.Image.Repository)
			}
		})
	}
}

func TestImagesUseConfiguredDaemonForExportAndIdentity(t *testing.T) {
	const repository = "registry.example/project/image"
	const tag = repository + ":stable"
	container := provenanceContainer(t, "evidence.pem", []byte("public fixture"))
	configID, err := container.ConfigName()
	require.NoError(t, err)
	digest, err := container.Digest()
	require.NoError(t, err)
	tagRef, err := name.NewTag(tag)
	require.NoError(t, err)
	archive := filepath.Join(t.TempDir(), "image.tar")
	require.NoError(t, tarball.WriteToFile(archive, tagRef, container))
	info, err := os.Stat(archive)
	require.NoError(t, err)
	inspected, err := json.Marshal(map[string]any{
		"Id": configID.String(), "Size": info.Size(),
		"RepoTags": []string{tag}, "RepoDigests": []string{repository + "@" + digest.String()},
	})
	require.NoError(t, err)

	configured := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/_ping"):
			w.Header().Set("Api-Version", "1.53")
		case strings.HasSuffix(r.URL.Path, "/json"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(inspected)
		case strings.HasSuffix(r.URL.Path, "/get"):
			http.ServeFile(w, r, archive)
		default:
			http.NotFound(w, r)
		}
	}))
	defer configured.Close()
	var unrelatedCalls atomic.Int32
	unrelated := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		unrelatedCalls.Add(1)
		http.NotFound(w, r)
	}))
	defer unrelated.Close()
	t.Setenv("DOCKER_HOST", "tcp://"+unrelated.Listener.Addr().String())

	want := model.ImageIdentity{Repository: repository, Digest: digest.String()}
	var identities []model.ImageIdentity
	var observations []model.Observation
	config := model.ContainersConfig{{Name: "configured", Host: "tcp://" + configured.Listener.Addr().String(), Images: []string{tag}}}
	for entry, err := range ImagesWithObserver(t.Context(), stats.New(t.Name()), config, "", func(identity model.ImageIdentity) {
		identities = append(identities, identity)
	}) {
		require.NoError(t, err)
		func() {
			defer entry.(model.Releaser).Release()
			observations = append(observations, entry.(model.ObservedEntry).Observation())
			require.Equal(t, "public fixture", entryText(t, entry))
		}()
	}
	require.Equal(t, []model.ImageIdentity{want}, identities)
	require.Len(t, observations, 1)
	require.Equal(t, want, observations[0].Context.Origin.Image)
	require.Contains(t, observations[0].Context.Origin.Source, configured.Listener.Addr().String())
	require.Zero(t, unrelatedCalls.Load())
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
