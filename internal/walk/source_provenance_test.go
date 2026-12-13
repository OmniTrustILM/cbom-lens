package walk

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"iter"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	pemscan "github.com/OmniTrustILM/cbom-lens/internal/scanner/pem"
	x509scan "github.com/OmniTrustILM/cbom-lens/internal/scanner/x509"
	"github.com/OmniTrustILM/cbom-lens/internal/service"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/stretchr/testify/require"
)

func TestRelativeFilesystemProvenance(t *testing.T) {
	root := fstest.MapFS{"leaf #1.pem": {}}
	var observations []model.Observation
	for entry, err := range FS(t.Context(), stats.New(t.Name()), root, "fixtures") {
		require.NoError(t, err)
		require.Implements(t, (*model.ObservedEntry)(nil), entry)
		observations = append(observations, entry.(model.ObservedEntry).Observation())
	}
	require.Equal(t, []model.Observation{{
		Location: "fixtures/leaf%20%231.pem",
		Context:  model.ObservationContext{Origin: model.ObservationOrigin{Kind: model.OriginFile, Scope: "fixtures"}},
	}}, observations)
}

func TestStandaloneMixedCollectorProvenance(t *testing.T) {
	const (
		fingerprint = "51d8b8bddad33e1ea775b73e7461514b3b33cf215340481b919f03847bfe4994"
		firstImage  = "registry.example/first/app:latest"
		secondImage = "registry.example/second/app:latest"
		front       = "tcp://192.0.2.10:443"
		back        = "tcp://192.0.2.11:8443"
		serial      = "urn:uuid:11111111-1111-1111-1111-111111111111"
	)
	certPEM, err := os.ReadFile("../bom/testdata/fixtures/ec-p256-cert.pem")
	require.NoError(t, err)
	block, _ := pem.Decode(certPEM)
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	ctx := t.Context()
	counter := stats.New(t.Name())
	scanner := service.New(1, counter, []service.Detector{provenanceDetector{}})
	root := filepath.Clean(t.TempDir())
	require.NoError(t, os.WriteFile(filepath.Join(root, "leaf.pem"), certPEM, 0o600))
	fileURI := url.URL{Scheme: "filesystem", Path: "/" + strings.TrimPrefix(filepath.ToSlash(filepath.Join(root, "leaf.pem")), "/")}
	file := scanProvenanceEntries(t, scanner, FS(ctx, counter, os.DirFS(root), root))

	first, _ := provenanceFixtureImage(t, firstImage, "app/leaf.der", block.Bytes)
	second, _ := provenanceFixtureImage(t, secondImage, "app/leaf.der", block.Bytes)
	firstDigest, secondDigest := first.Metadata.ManifestDigest, second.Metadata.ManifestDigest
	require.NotEmpty(t, firstDigest)
	require.NotEmpty(t, secondDigest)
	require.Len(t, first.Layers, 1)
	require.Len(t, second.Layers, 1)
	firstLayer, secondLayer := first.Layers[0].Metadata.Digest, second.Layers[0].Metadata.Digest
	require.NotEmpty(t, firstLayer)
	require.NotEmpty(t, secondLayer)
	firstIdentity := model.ImageIdentity{Repository: "registry.example/first/app", Digest: firstDigest}
	secondIdentity := model.ImageIdentity{Repository: "registry.example/second/app", Digest: secondDigest}
	firstOrigin := imageOrigin(first.Metadata, firstImage)
	firstOrigin.Image = firstIdentity
	secondOrigin := imageOrigin(second.Metadata, secondImage)
	secondOrigin.Image = secondIdentity
	imageA := scanProvenanceEntries(t, scanner, image1(ctx, counter, "fixture", first, firstOrigin, zipGlobs{}, nil))
	imageB := scanProvenanceEntries(t, scanner, image1(ctx, counter, "fixture", second, secondOrigin, zipGlobs{}, nil))

	observedAt := time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)
	completed := observedAt.Add(time.Minute)
	exported := completed.Add(time.Hour)
	frontInventory := model.Nmap{
		Address: "192.0.2.10", ScanStartedAt: observedAt, ScanEndedAt: completed,
		Ports: []model.NmapPort{{PortNumber: 443, Protocol: "tcp", Service: model.NmapService{Name: "https"},
			TLSCerts: []model.CertHit{{Cert: cert, Source: "NMAP"}},
			Ciphers: []model.SSLEnumCiphers{{Name: "SSLv3", NmapReported: true, LegacyProbe: true,
				Ciphers: []model.SSLCipher{{Name: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
					Detectors: []string{model.NmapCipherDetector, model.SSLHelloCipherDetector}}}}},
		}},
	}
	backInventory := model.Nmap{
		Address: "192.0.2.11", Source: model.NativeTCPScanSource,
		Ports: []model.NmapPort{{PortNumber: 8443, Protocol: "tcp", DirectTLS: true,
			ProbeStartedAt: observedAt, ProbeEndedAt: completed, Ciphers: []model.SSLEnumCiphers{
				{Name: "TLSv1.2", DirectProbe: true, Certificate: &model.CertHit{Cert: cert, Source: "TLS"}},
				{Name: "TLSv1.3", DirectProbe: true, Certificate: &model.CertHit{Cert: cert, Source: "TLS"}},
			}}},
	}
	for _, spec := range []cdx.SpecVersion{cdx.SpecVersion1_6, cdx.SpecVersion1_7} {
		t.Run(spec.String(), func(t *testing.T) {
			converter := cdxprops.NewConverter().WithTLSCapabilities(spec == cdx.SpecVersion1_7)
			input := []model.Detection{{Image: firstIdentity}, file, imageA}
			input = append(input, converter.Nmap(t.Context(), frontInventory)...)
			input = append(input, converter.Nmap(t.Context(), backInventory)...)

			builder, err := bom.NewBuilder(model.CBOM{Version: spec.String()})
			require.NoError(t, err)
			builder.WithClock(func() time.Time { return exported }).WithSerial(func() string { return serial })
			builder.AppendDetections(t.Context(), input...)
			firstOutput := encodeProvenanceFixture(t, builder, spec)
			builder.AppendDetections(t.Context(), input...)
			output := encodeProvenanceFixture(t, builder, spec)
			require.Equal(t, firstOutput, output, "repeated detections should preserve document content")
			verifyProvenanceUpload(t, spec, output)

			var document cdx.BOM
			require.NoError(t, json.Unmarshal(output, &document))
			require.Equal(t, serial, document.SerialNumber)
			require.Equal(t, 1, document.Version)
			require.Nil(t, document.Metadata.Component)
			require.Equal(t, exported.Format(time.RFC3339), document.Metadata.Timestamp)
			ref, details := certificateProvenance(t, document, fingerprint)
			require.Len(t, details, 5)
			fileOccurrence := details[certificateClaim{location: fileURI.String()}]
			require.Equal(t, model.ObservationContext{
				Origin: model.ObservationOrigin{Kind: model.OriginFile, Scope: filepath.ToSlash(root)},
				Method: "file-parse", Detector: "pem", Role: model.EvidenceStoredArtifact,
			}, fileOccurrence.ObservationContext)
			require.Empty(t, fileOccurrence.ServiceRef)
			require.Empty(t, fileOccurrence.ComponentRef)

			imageLocation := "container://fixture/" + firstImage + "/app/leaf.der"
			imageOccurrence := details[certificateClaim{location: imageLocation}]
			require.Equal(t, model.ObservationContext{
				Origin: model.ObservationOrigin{Kind: model.OriginImage, Scope: firstImage, Digest: firstDigest, LayerDiffID: firstLayer},
				Method: "artifact-parse", Detector: "der", Role: model.EvidenceStoredArtifact,
			}, imageOccurrence.ObservationContext)
			require.Empty(t, imageOccurrence.ServiceRef)
			requireProvenanceContainer(t, document, imageOccurrence.ComponentRef, firstIdentity)

			require.NotNil(t, document.Services)
			require.Len(t, *document.Services, 2)
			for _, listener := range []struct{ endpoint, scope, detector, protocol string }{
				{front, "192.0.2.10", "nmap:ssl-cert", ""},
				{back, "192.0.2.11", "go-tls", "TLSv1.2"},
				{back, "192.0.2.11", "go-tls", "TLSv1.3"},
			} {
				detail := details[certificateClaim{location: listener.endpoint, protocol: listener.protocol}]
				require.Equal(t, model.ObservationContext{
					Origin: model.ObservationOrigin{Kind: model.OriginNetwork, Scope: listener.scope},
					Target: model.ObservationTarget{Endpoint: listener.endpoint, Service: "tls"},
					Method: "tls-certificate-probe", Detector: listener.detector, Role: model.EvidenceSuccessfulProbe,
					Protocol:   listener.protocol,
					ObservedAt: observedAt, ObservedUntil: completed,
				}, detail.ObservationContext)
				require.NotEmpty(t, detail.ServiceRef)
				require.Empty(t, detail.ComponentRef)
				require.Contains(t, *document.Services, cdx.Service{
					BOMRef: detail.ServiceRef, Name: "tls", Endpoints: &[]string{listener.endpoint},
				})
			}
			frontRef := details[certificateClaim{location: front}].ServiceRef
			backRef := details[certificateClaim{location: back, protocol: "TLSv1.2"}].ServiceRef
			require.Equal(t, backRef, details[certificateClaim{location: back, protocol: "TLSv1.3"}].ServiceRef)
			require.NotEqual(t, frontRef, backRef)
			verifyNetworkClaims(t, document, front, frontRef, observedAt, completed)

			images, err := bom.NewBuilder(model.CBOM{Version: spec.String()})
			require.NoError(t, err)
			images.AppendDetections(t.Context(), model.Detection{Image: firstIdentity}, model.Detection{Image: secondIdentity}, imageA, imageB)
			var imageDocument cdx.BOM
			require.NoError(t, json.Unmarshal(encodeProvenanceFixture(t, images, spec), &imageDocument))
			imageRef, details := certificateProvenance(t, imageDocument, fingerprint)
			require.Equal(t, ref, imageRef, "certificate identity is stable across origins")
			require.Len(t, details, 2, "same-tag images in different repositories are distinct origins")
			firstOccurrence := details[certificateClaim{location: imageLocation}]
			require.Equal(t, firstImage, firstOccurrence.Origin.Scope)
			require.Equal(t, imageOccurrence.ComponentRef, firstOccurrence.ComponentRef)
			requireProvenanceContainer(t, imageDocument, firstOccurrence.ComponentRef, firstIdentity)
			secondLocation := "container://fixture/" + secondImage + "/app/leaf.der"
			secondOccurrence := details[certificateClaim{location: secondLocation}]
			require.Equal(t, secondImage, secondOccurrence.Origin.Scope)
			require.Equal(t, secondDigest, secondOccurrence.Origin.Digest)
			require.Equal(t, secondLayer, secondOccurrence.Origin.LayerDiffID)
			require.NotEqual(t, firstOccurrence.ComponentRef, secondOccurrence.ComponentRef)
			requireProvenanceContainer(t, imageDocument, secondOccurrence.ComponentRef, secondIdentity)
			requireInferredSubjectProvenance(t, spec, firstIdentity, imageA, fingerprint, imageLocation, imageOccurrence.ComponentRef)
		})
	}
}

func requireProvenanceContainer(t *testing.T, document cdx.BOM, ref string, identity model.ImageIdentity) {
	t.Helper()
	require.NotEmpty(t, ref)
	require.NotNil(t, document.Components)
	var matches []cdx.Component
	for _, component := range *document.Components {
		if component.BOMRef == ref {
			matches = append(matches, component)
		}
	}
	require.Len(t, matches, 1)
	require.Equal(t, cdx.ComponentTypeContainer, matches[0].Type)
	require.Equal(t, identity.Repository, matches[0].Name)
	require.Equal(t, identity.Digest, matches[0].Version)
}

func requireInferredSubjectProvenance(t *testing.T, spec cdx.SpecVersion, identity model.ImageIdentity, detection model.Detection, fingerprint, location, ref string) {
	t.Helper()
	builder, err := bom.NewBuilder(model.CBOM{Version: spec.String()})
	require.NoError(t, err)
	builder.WithImageSubject(true)
	builder.AppendDetections(t.Context(), model.Detection{Image: identity}, detection)
	var document cdx.BOM
	require.NoError(t, json.Unmarshal(encodeProvenanceFixture(t, builder, spec), &document))
	require.NotNil(t, document.Metadata.Component)
	require.Equal(t, ref, document.Metadata.Component.BOMRef)
	_, occurrences := certificateProvenance(t, document, fingerprint)
	require.Equal(t, ref, occurrences[certificateClaim{location: location}].ComponentRef)
}

type provenanceDetector struct{}

func (provenanceDetector) Detect(ctx context.Context, data []byte, location string) ([]model.Detection, error) {
	converter := cdxprops.NewConverter()
	hits, err := (x509scan.Scanner{}).Scan(ctx, data, location)
	if err != nil {
		return nil, err
	}
	if len(hits) != 0 {
		return []model.Detection{*converter.CertHit(ctx, hits[0])}, nil
	}
	bundle, err := (pemscan.Scanner{}).Scan(ctx, data, location)
	if err != nil {
		return nil, err
	}
	return []model.Detection{*converter.PEMBundle(ctx, bundle)}, nil
}

func scanProvenanceEntries(t *testing.T, scanner *service.Scan, entries iter.Seq2[model.Entry, error]) model.Detection {
	t.Helper()
	var detections []model.Detection
	for batch, err := range scanner.Do(t.Context(), entries) {
		require.NoError(t, err)
		detections = append(detections, batch...)
	}
	require.Len(t, detections, 1)
	return detections[0]
}

func encodeProvenanceFixture(t *testing.T, builder *bom.Builder, spec cdx.SpecVersion) []byte {
	t.Helper()
	var output bytes.Buffer
	require.NoError(t, builder.AsJSON(t.Context(), &output))
	validator, err := bom.NewValidator(spec)
	require.NoError(t, err)
	require.NoError(t, validator.ValidateBytes(output.Bytes()))
	return output.Bytes()
}

type occurrenceProvenance struct {
	model.ObservationContext
	ServiceRef   string `json:"serviceRef"`
	ComponentRef string `json:"componentRef"`
}

type certificateClaim struct {
	location, protocol string
}

func certificateProvenance(t *testing.T, document cdx.BOM, fingerprint string) (string, map[certificateClaim]occurrenceProvenance) {
	t.Helper()
	require.NotNil(t, document.Components)
	var certs []cdx.Component
	for _, component := range *document.Components {
		if component.CryptoProperties != nil && component.CryptoProperties.AssetType == cdx.CryptoAssetTypeCertificate {
			certs = append(certs, component)
		}
	}
	require.Len(t, certs, 1)
	require.NotEmpty(t, certs[0].BOMRef)
	require.NotNil(t, certs[0].Hashes)
	require.Contains(t, *certs[0].Hashes, cdx.Hash{Algorithm: cdx.HashAlgoSHA256, Value: fingerprint})
	require.NotNil(t, certs[0].Evidence)
	require.NotNil(t, certs[0].Evidence.Occurrences)
	result := make(map[certificateClaim]occurrenceProvenance)
	for _, occurrence := range *certs[0].Evidence.Occurrences {
		var details occurrenceProvenance
		require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &details))
		claim := certificateClaim{location: occurrence.Location, protocol: details.Protocol}
		require.NotContains(t, result, claim, "duplicate occurrence for the same claim")
		result[claim] = details
	}
	return certs[0].BOMRef, result
}

func verifyNetworkClaims(t *testing.T, document cdx.BOM, endpoint, service string, started, completed time.Time) {
	t.Helper()
	var protocolOccurrences []cdx.EvidenceOccurrence
	for _, component := range *document.Components {
		if component.Name == "SSLv3" && component.CryptoProperties != nil && component.CryptoProperties.ProtocolProperties != nil {
			require.NotNil(t, component.Evidence)
			require.NotNil(t, component.Evidence.Occurrences)
			protocolOccurrences = append(protocolOccurrences, *component.Evidence.Occurrences...)
		}
	}
	require.Len(t, protocolOccurrences, 2)
	contexts := make(map[string]model.ObservationContext)
	for _, occurrence := range protocolOccurrences {
		require.Equal(t, endpoint, occurrence.Location)
		var details occurrenceProvenance
		require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &details))
		require.Equal(t, "SSLv3", details.Protocol)
		require.Equal(t, service, details.ServiceRef)
		contexts[details.Detector] = details.ObservationContext
	}
	enumeration := contexts[model.NmapCipherDetector]
	require.Equal(t, model.EvidenceSuccessfulProbe, enumeration.Role)
	require.Equal(t, "tls-enumeration", enumeration.Method)
	require.Equal(t, started, enumeration.ObservedAt)
	require.Equal(t, completed, enumeration.ObservedUntil)
	hello := contexts[model.SSLHelloCipherDetector]
	require.Equal(t, model.EvidenceAdvertisedOption, hello.Role)
	require.Equal(t, "ssl-hello", hello.Method)
	require.True(t, hello.ObservedAt.IsZero())
	require.True(t, hello.ObservedUntil.IsZero())
}

func verifyProvenanceUpload(t *testing.T, spec cdx.SpecVersion, document []byte) {
	t.Helper()
	type upload struct {
		contentType string
		body        []byte
		err         error
	}
	got := make(chan upload, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		got <- upload{r.Header.Get("Content-Type"), body, err}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(server.Close)
	serverURL, err := url.Parse(server.URL)
	require.NoError(t, err)
	uploader, err := service.NewBOMRepoUploader(model.URL{URL: serverURL}, "1.7")
	require.NoError(t, err)
	require.NoError(t, uploader.Upload(t.Context(), "mixed-provenance", document))
	request := <-got
	require.NoError(t, request.err)
	require.Equal(t, document, request.body)
	_, parameters, err := mime.ParseMediaType(request.contentType)
	require.NoError(t, err)
	require.Equal(t, spec.String(), parameters["version"])
}
