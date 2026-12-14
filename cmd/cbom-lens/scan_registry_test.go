//go:build !sensor_minimal

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	stdlog "log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops/cdxtest"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/specs-go"
	oci "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/require"
)

const registryTestPath = "etc/ssl/current #1.pem"

type registryTestObject struct {
	oci.Descriptor
	data   []byte
	diffID digest.Digest
}

type registryTestStore map[string]registryTestObject

func (store registryTestStore) add(mediaType string, data []byte) registryTestObject {
	object := registryTestObject{
		Descriptor: oci.Descriptor{MediaType: mediaType, Digest: digest.FromBytes(data), Size: int64(len(data))},
		data:       data,
	}
	store[object.Digest.String()] = object
	return object
}

func (store registryTestStore) document(t *testing.T, mediaType string, value any) registryTestObject {
	t.Helper()
	data, err := json.Marshal(value)
	require.NoError(t, err)
	return store.add(mediaType, data)
}

func (store registryTestStore) layer(t *testing.T, names []string, contents [][]byte) registryTestObject {
	t.Helper()
	var data bytes.Buffer
	layer := tar.NewWriter(&data)
	for i, path := range names {
		require.NoError(t, layer.WriteHeader(&tar.Header{Name: path, Mode: 0o600, Size: int64(len(contents[i]))}))
		_, err := layer.Write(contents[i])
		require.NoError(t, err)
	}
	require.NoError(t, layer.Close())
	return store.add(oci.MediaTypeImageLayer, data.Bytes())
}

func (store registryTestStore) compressLayer(t *testing.T, layer registryTestObject) registryTestObject {
	t.Helper()
	var data bytes.Buffer
	encoder := gzip.NewWriter(&data)
	_, err := encoder.Write(layer.data)
	require.NoError(t, err)
	require.NoError(t, encoder.Close())
	compressed := store.add(oci.MediaTypeImageLayerGzip, data.Bytes())
	compressed.diffID = layer.Digest
	return compressed
}

func (store registryTestStore) image(t *testing.T, mediaType, architecture string, layers ...registryTestObject) registryTestObject {
	t.Helper()
	platform := oci.Platform{OS: "linux", Architecture: architecture}
	configType := oci.MediaTypeImageConfig
	docker := mediaType == string(types.DockerManifestSchema2)
	if docker {
		configType = string(types.DockerConfigJSON)
	}
	var descriptors []oci.Descriptor
	var diffIDs []digest.Digest
	for _, layer := range layers {
		descriptor := layer.Descriptor
		if docker && descriptor.MediaType == oci.MediaTypeImageLayerGzip {
			descriptor.MediaType = string(types.DockerLayer)
		}
		descriptors = append(descriptors, descriptor)
		diffID := layer.diffID
		if diffID == "" {
			diffID = layer.Digest
		}
		diffIDs = append(diffIDs, diffID)
	}
	config := store.document(t, configType, oci.Image{
		Platform: platform,
		RootFS:   oci.RootFS{Type: "layers", DiffIDs: diffIDs},
	})
	image := store.document(t, mediaType, oci.Manifest{
		Versioned: specs.Versioned{SchemaVersion: 2},
		MediaType: mediaType,
		Config:    config.Descriptor,
		Layers:    descriptors,
	})
	image.Platform = &platform
	return image
}

func (store registryTestStore) writeLayout(t *testing.T, image registryTestObject, reference string) string {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, data []byte) {
		target := filepath.Join(dir, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(target), 0o700))
		require.NoError(t, os.WriteFile(target, data, 0o600))
	}
	for _, object := range store {
		write("blobs/sha256/"+object.Digest.Encoded(), object.data)
	}
	image.Annotations = map[string]string{oci.AnnotationRefName: reference}
	index, err := json.Marshal(oci.Index{Versioned: specs.Versioned{SchemaVersion: 2}, Manifests: []oci.Descriptor{image.Descriptor}})
	require.NoError(t, err)
	write("index.json", index)
	write("oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`))
	return dir
}

func (store registryTestStore) serve(w http.ResponseWriter, path string) {
	for _, kind := range []string{"manifests", "blobs"} {
		if id, ok := strings.CutPrefix(path, "/v2/test/image/"+kind+"/"); ok {
			if object, ok := store[id]; ok {
				mediaType := types.MediaType(object.MediaType)
				if (mediaType.IsImage() || mediaType.IsIndex()) == (kind == "manifests") {
					object.serve(w, object.data)
					return
				}
			}
		}
	}
	w.WriteHeader(http.StatusNotFound)
}

func (object registryTestObject) serve(w http.ResponseWriter, data []byte) {
	w.Header().Set("Content-Type", object.MediaType)
	w.Header().Set("Docker-Content-Digest", object.Digest.String())
	_, _ = w.Write(data)
}

var registryTestRuns atomic.Uint64

func registryTestCommand(t *testing.T, args ...string) ([]byte, error) {
	t.Helper()
	defer slog.SetDefault(slog.Default())
	cmd := newScanImageCommand(fmt.Sprintf("test_registry_%d", registryTestRuns.Add(1)))
	cmd.PersistentFlags().String("config", "", "")
	cmd.SetArgs(args)
	var output bytes.Buffer
	cmd.SetOut(&output)
	cmd.SetErr(io.Discard)
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	err := cmd.ExecuteContext(t.Context())
	return output.Bytes(), err
}

func useRegistryTestTransport(t *testing.T, transport http.RoundTripper) {
	t.Helper()
	old := http.DefaultTransport
	http.DefaultTransport = transport
	t.Cleanup(func() { http.DefaultTransport = old })
}

func clearRegistryTestCredentials(t *testing.T) string {
	t.Helper()
	config := t.TempDir()
	t.Setenv("DOCKER_CONFIG", config)
	t.Setenv("DOCKER_AUTH_CONFIG", "")
	t.Setenv("REGISTRY_AUTH_FILE", "")
	require.NoError(t, os.WriteFile(filepath.Join(config, "config.json"), []byte("{}"), 0o600))
	return config
}

func TestRegistryImageCBOM(t *testing.T) {
	for _, format := range []struct{ name, index, manifest string }{
		{"OCI", oci.MediaTypeImageIndex, oci.MediaTypeImageManifest},
		{"Docker schema 2", string(types.DockerManifestList), string(types.DockerManifestSchema2)},
	} {
		t.Run(format.name, func(t *testing.T) {
			testRegistryImageCBOM(t, format.index, format.manifest)
		})
	}
}

func testRegistryImageCBOM(t *testing.T, indexType, manifestType string) {
	t.Helper()
	clearRegistryTestCredentials(t)
	store := registryTestStore{}
	certificate, err := cdxtest.GenSelfSignedCert()
	require.NoError(t, err)
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Der})
	base := store.compressLayer(t, store.layer(t, []string{registryTestPath, "etc/ssl/deleted.pem"}, [][]byte{data, data}))
	require.NotEqual(t, base.Digest, base.diffID)
	deletion := store.compressLayer(t, store.layer(t, []string{"etc/ssl/.wh.deleted.pem"}, [][]byte{nil}))
	amd := store.image(t, manifestType, "amd64", base, deletion)
	arm := store.image(t, manifestType, "arm64")
	index := store.document(t, indexType, oci.Index{
		Versioned: specs.Versioned{SchemaVersion: 2},
		MediaType: indexType,
		Manifests: []oci.Descriptor{amd.Descriptor, arm.Descriptor},
	})
	var tagRequests atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/":
		case "/v2/test/image/manifests/moving":
			if tagRequests.Add(1) == 1 {
				index.serve(w, index.data)
			} else {
				arm.serve(w, arm.data)
			}
		default:
			store.serve(w, r.URL.Path)
		}
	}))
	t.Cleanup(server.Close)
	useRegistryTestTransport(t, server.Client().Transport)
	authority := strings.TrimPrefix(server.URL, "https://")
	repository := authority + "/test/image"
	tag, pinned := repository+":moving", repository+"@"+amd.Digest.String()
	layout := store.writeLayout(t, amd, tag)

	output, err := registryTestCommand(t, "--registry", tag, "--platform", "linux/amd64")
	require.NoError(t, err)
	require.EqualValues(t, 1, tagRequests.Load())
	findings := requireRegistryTestBOM(t, output, cdx.SpecVersion1_7, amd, base, repository, tag, authority)
	local, err := registryTestCommand(t, layout)
	require.NoError(t, err)
	localFinding := requireRegistryTestBOM(t, local, cdx.SpecVersion1_7, amd, base, repository, tag, "")
	require.Equal(t, findings.BOMRef, localFinding.BOMRef)
	require.Equal(t, findings.CryptoProperties, localFinding.CryptoProperties)

	config, err := model.LoadScanConfig(strings.NewReader(fmt.Sprintf(`cbom:
  version: "1.6"
containers:
  enabled: true
  config:
    - type: registry
      reference: %s
      detectors: [pem]
`, pinned)))
	require.NoError(t, err)
	lens, err := NewLens(t.Context(), stats.New(t.Name()), config)
	require.NoError(t, err)
	var buffer bytes.Buffer
	require.NoError(t, lens.Do(t.Context(), &buffer))
	pinnedFinding := requireRegistryTestBOM(t, buffer.Bytes(), cdx.SpecVersion1_6, amd, base, repository, pinned, authority)
	require.Equal(t, findings.BOMRef, pinnedFinding.BOMRef)
	require.EqualValues(t, 1, tagRequests.Load())

	output, err = registryTestCommand(t, "--registry", tag)
	require.NoError(t, err)
	require.EqualValues(t, 2, tagRequests.Load())
	var empty cdx.BOM
	require.NoError(t, json.Unmarshal(output, &empty))
	require.NotNil(t, empty.Metadata.Component)
	require.Equal(t, arm.Digest.String(), empty.Metadata.Component.Version)
	require.True(t, empty.Components == nil || len(*empty.Components) == 0)
	coverage, _ := sourceCoverageProperty(t, empty)
	require.Len(t, coverage.Sources, 1)
	require.Equal(t, stats.OutcomeComplete, coverage.Sources[0].Outcome)
	require.EqualValues(t, 0, *coverage.Sources[0].Counts.Considered)
	require.EqualValues(t, 0, *coverage.Sources[0].Counts.Inspected)
}

func requireRegistryTestBOM(t *testing.T, output []byte, version cdx.SpecVersion, image, base registryTestObject, repository, reference, authority string) cdx.Component {
	t.Helper()
	validator, err := bom.NewValidator(version)
	require.NoError(t, err)
	require.NoError(t, validator.ValidateBytes(output))
	var document cdx.BOM
	require.NoError(t, json.Unmarshal(output, &document))
	require.Equal(t, version, document.SpecVersion)
	require.NotNil(t, document.Metadata)
	require.NotNil(t, document.Metadata.Component)
	subject := document.Metadata.Component
	require.Equal(t, cdx.ComponentTypeContainer, subject.Type)
	require.Equal(t, repository, subject.Name)
	require.Equal(t, image.Digest.String(), subject.Version)
	require.NotNil(t, document.Components)
	certificates := detectorCertificates(document)
	require.Len(t, certificates, 1)
	require.NotNil(t, certificates[0].Evidence)
	require.NotNil(t, certificates[0].Evidence.Occurrences)
	occurrences := *certificates[0].Evidence.Occurrences
	require.Len(t, occurrences, 1)
	occurrence := occurrences[0]
	location, err := url.Parse(occurrence.Location)
	require.NoError(t, err)
	require.Equal(t, "/"+reference+"/"+registryTestPath, location.Path)
	require.Equal(t, "container", location.Scheme)
	if authority != "" {
		require.Equal(t, authority, location.Host)
	}
	var details struct {
		model.ObservationContext
		ComponentRef string `json:"componentRef"`
	}
	require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &details))
	config := oci.Manifest{}
	require.NoError(t, json.Unmarshal(image.data, &config))
	require.Equal(t, model.ObservationOrigin{
		Kind: model.OriginImage, Source: authority, Scope: reference, Digest: image.Digest.String(),
		ConfigDigest: config.Config.Digest.String(), Platform: "linux/amd64", LayerDiffID: base.diffID.String(),
	}, details.Origin)
	require.Equal(t, subject.BOMRef, details.ComponentRef)
	props := certificates[0].CryptoProperties.CertificateProperties
	refs := []cdx.BOMReference{props.SignatureAlgorithmRef, props.SubjectPublicKeyRef}
	if version == cdx.SpecVersion1_7 {
		require.NotNil(t, props.RelatedCryptographicAssets)
		related := *props.RelatedCryptographicAssets
		require.Len(t, related, 2)
		refs = []cdx.BOMReference{cdx.BOMReference(related[0].Ref), cdx.BOMReference(related[1].Ref)}
	}
	componentRefs := map[cdx.BOMReference]bool{}
	for _, component := range *document.Components {
		componentRefs[cdx.BOMReference(component.BOMRef)] = true
	}
	for _, ref := range refs {
		require.True(t, componentRefs[ref], "certificate reference %q does not resolve", ref)
	}
	return certificates[0]
}

func TestRegistryImageRetrievalFailures(t *testing.T) {
	clearRegistryTestCredentials(t)
	store := registryTestStore{}
	layer := store.layer(t, []string{"base.txt"}, [][]byte{[]byte("content")})
	amd := store.image(t, oci.MediaTypeImageManifest, "amd64", layer)
	arm := store.image(t, oci.MediaTypeImageManifest, "arm64")
	index := store.document(t, oci.MediaTypeImageIndex, oci.Index{
		Versioned: specs.Versioned{SchemaVersion: 2},
		Manifests: []oci.Descriptor{amd.Descriptor, arm.Descriptor},
	})
	corrupt := bytes.Replace(layer.data, []byte("content"), []byte("changed"), 1)
	for _, test := range []struct {
		name, platform, want string
		tag                  registryTestObject
		change               func(http.ResponseWriter, *http.Request) bool
	}{
		{name: "ambiguous", tag: index, want: "ambiguous image selection"},
		{name: "missing variant", platform: "linux/s390x", tag: index, want: "no image matches"},
		{name: "missing layer", tag: amd, want: "registry content unavailable (HTTP 404)", change: func(w http.ResponseWriter, r *http.Request) bool {
			if strings.HasSuffix(r.URL.Path, "/blobs/"+layer.Digest.String()) {
				http.Error(w, "private registry response", http.StatusNotFound)
				return true
			}
			return false
		}},
		{name: "wrong layer digest", tag: amd, want: "layer blob digest mismatch", change: func(w http.ResponseWriter, r *http.Request) bool {
			if strings.HasSuffix(r.URL.Path, "/blobs/"+layer.Digest.String()) {
				layer.serve(w, corrupt)
				return true
			}
			return false
		}},
		{name: "wrong selected manifest digest", tag: index, platform: "linux/amd64", want: "digest mismatch", change: func(w http.ResponseWriter, r *http.Request) bool {
			if strings.HasSuffix(r.URL.Path, "/manifests/"+amd.Digest.String()) {
				amd.serve(w, bytes.Repeat([]byte("x"), len(amd.data)))
				return true
			}
			return false
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v2/":
				case "/v2/test/image/manifests/test":
					test.tag.serve(w, test.tag.data)
				default:
					if test.change == nil || !test.change(w, r) {
						store.serve(w, r.URL.Path)
					}
				}
			}))
			t.Cleanup(server.Close)
			useRegistryTestTransport(t, server.Client().Transport)
			output, err := registryTestCommand(t, "--registry", strings.TrimPrefix(server.URL, "https://")+"/test/image:test", "--platform", test.platform)
			require.ErrorContains(t, err, test.want)
			require.NotContains(t, err.Error(), "private registry response")
			require.Empty(t, output)
		})
	}
}

func TestRegistryImageCredentialsAndSignedRedirect(t *testing.T) {
	config := clearRegistryTestCredentials(t)
	const user, password, signature = "team-user", "secret-password", "private-signature"
	const registryToken = "private-registry-bearer-token"
	store := registryTestStore{}
	layer := store.layer(t, []string{"base.txt"}, [][]byte{[]byte("content")})
	image := store.image(t, oci.MediaTypeImageManifest, "amd64", layer)
	var broken atomic.Bool
	var redirected atomic.Int64
	cdn := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected.Add(1)
		if r.Header.Get("Authorization") != "" || r.Header.Get("Referer") != "" || r.URL.Query().Get("signature") != signature {
			t.Error("blob redirect forwarded credentials or lost its signed query")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if broken.Load() {
			w.Header().Set("Content-Length", strconv.Itoa(len(layer.data)))
			_, _ = w.Write([]byte("partial"))
			return
		}
		layer.serve(w, layer.data)
	}))
	t.Cleanup(cdn.Close)

	registry := httptest.NewUnstartedServer(nil)
	registry.Config.ErrorLog = stdlog.New(io.Discard, "", 0)
	registry.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/":
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="registry"`, registry.URL))
			w.WriteHeader(http.StatusUnauthorized)
		case "/token":
			userIn, passwordIn, _ := r.BasicAuth()
			if userIn != user || passwordIn != password {
				http.Error(w, password+" "+registryToken, http.StatusForbidden)
				return
			}
			_, _ = fmt.Fprintf(w, `{"token":%q}`, registryToken)
		default:
			if r.Header.Get("Authorization") != "Bearer "+registryToken {
				http.Error(w, password+" "+registryToken, http.StatusUnauthorized)
				return
			}
			switch r.URL.Path {
			case "/v2/test/image/manifests/auth":
				image.serve(w, image.data)
			case "/v2/test/image/blobs/" + layer.Digest.String():
				w.Header().Set("Location", cdn.URL+"/artifact?signature="+signature)
				w.WriteHeader(http.StatusTemporaryRedirect)
			default:
				store.serve(w, r.URL.Path)
			}
		}
	})
	registry.StartTLS()
	t.Cleanup(registry.Close)
	authority := strings.TrimPrefix(registry.URL, "https://")
	tag := authority + "/test/image:auth"
	configureCredentials := func(password string) {
		encoded := base64.StdEncoding.EncodeToString([]byte(user + ":" + password))
		require.NoError(t, os.WriteFile(filepath.Join(config, "config.json"), fmt.Appendf(nil, `{"auths":{%q:{"auth":%q}}}`, authority, encoded), 0o600))
	}
	configureCredentials(password)
	output, err := registryTestCommand(t, "--registry", tag)
	require.ErrorContains(t, err, "TLS certificate verification failed")
	require.Empty(t, output)

	useRegistryTestTransport(t, registry.Client().Transport)
	output, err = registryTestCommand(t, "--registry", tag)
	require.NoError(t, err)
	require.EqualValues(t, 1, redirected.Load())
	for _, secret := range []string{password, registryToken, signature} {
		require.NotContains(t, string(output), secret)
	}

	broken.Store(true)
	output, err = registryTestCommand(t, "--registry", tag)
	require.Error(t, err)
	require.Empty(t, output)
	require.NotContains(t, err.Error(), signature)
	require.NotContains(t, err.Error(), registryToken)

	configureCredentials("wrong-password")
	output, err = registryTestCommand(t, "--registry", tag)
	require.ErrorContains(t, err, "registry authorization failed (HTTP 403)")
	require.Empty(t, output)
	require.NotContains(t, err.Error(), password)
	require.NotContains(t, err.Error(), registryToken)
}

func TestRegistryImageCallerContext(t *testing.T) {
	t.Run("deadline", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		testRegistryImageCallerContext(t, ctx, nil, context.DeadlineExceeded)
	})
	t.Run("cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		testRegistryImageCallerContext(t, ctx, cancel, context.Canceled)
	})
}

func testRegistryImageCallerContext(t *testing.T, ctx context.Context, cancelOnManifest context.CancelFunc, want error) {
	t.Helper()
	clearRegistryTestCredentials(t)
	var requested atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/" {
			return
		}
		requested.Store(true)
		if cancelOnManifest != nil {
			cancelOnManifest()
		}
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
			http.Error(w, "private registry response", http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(server.Close)
	useRegistryTestTransport(t, server.Client().Transport)
	source := model.ContainerConfig{
		Type: model.ContainerTypeRegistry,
		LocalImageConfig: model.LocalImageConfig{
			Reference: strings.TrimPrefix(server.URL, "https://") + "/test/image:slow",
		},
	}
	config := model.Scan{
		Containers: model.Containers{Enabled: true, Config: model.ContainersConfig{source}},
		CBOM:       model.CBOM{Version: "1.7"},
	}
	lens, err := NewLens(t.Context(), stats.New(t.Name()), config)
	require.NoError(t, err)

	var output bytes.Buffer
	err = lens.Do(ctx, &output)
	require.True(t, requested.Load(), "the registry must receive the delayed manifest request")
	require.ErrorIs(t, err, want)
	require.ErrorContains(t, err, "opening registry image")
	require.NotContains(t, err.Error(), server.URL)
	require.Empty(t, output.Bytes())
}

func TestRegistryImageRequiresHTTPSAndExplicitOptIn(t *testing.T) {
	clearRegistryTestCredentials(t)
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
	}))
	t.Cleanup(server.Close)
	tag := strings.TrimPrefix(server.URL, "http://") + "/test/image:latest"

	output, err := registryTestCommand(t, tag)
	require.ErrorContains(t, err, "opening local image")
	require.Empty(t, output)

	output, err = registryTestCommand(t, "--registry", tag)
	require.ErrorContains(t, err, "require HTTPS")
	require.Empty(t, output)
	require.Zero(t, requests.Load())

	const credentials = "user:private-password"
	output, err = registryTestCommand(t, "--registry", "https://"+credentials+"@registry.example/test/image:latest?signature=private-signature")
	require.ErrorContains(t, err, "registry image reference must be")
	require.Empty(t, output)
	require.NotContains(t, err.Error(), credentials)
	require.NotContains(t, err.Error(), "private-signature")
}
