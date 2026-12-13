package registry_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"os"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	x509scan "github.com/OmniTrustILM/cbom-lens/internal/scanner/x509"
	"github.com/OmniTrustILM/cbom-lens/internal/service"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	registry "github.com/OmniTrustILM/cbom-lens/internal/walk/registry"
	"github.com/OmniTrustILM/cbom-lens/internal/walk/registry/mock"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestRegistryCertificateProvenance(t *testing.T) {
	const (
		hive  = "HKLM"
		key   = "SOFTWARE\\Example"
		value = "certificate #1"
	)
	certPEM, err := os.ReadFile("../../bom/testdata/fixtures/ec-p256-cert.pem")
	require.NoError(t, err)
	certificate, _ := pem.Decode(certPEM)
	require.NotNil(t, certificate)
	ctx := t.Context()
	counter := stats.New(t.Name())
	ctrl := gomock.NewController(t)
	open := func(hiveName, keyPath string, _ uint32) (registry.RegistryKey, error) {
		require.Equal(t, hive, hiveName)
		require.Equal(t, key, keyPath)
		k := mock.NewMockRegistryKey(ctrl)
		k.EXPECT().ReadValueNames().Return([]string{value}, nil)
		k.EXPECT().ReadValueType(value).Return(uint32(3), nil)
		k.EXPECT().ReadBinaryValue(value).Return(certificate.Bytes, nil)
		k.EXPECT().ReadSubKeyNames().Return([]string{}, nil)
		k.EXPECT().Close().Return(nil)
		return k, nil
	}
	cfg := model.Registry{Enabled: true, WOW64: true, Paths: []model.RegistryPath{{Hive: hive, Key: key}}}
	views := registry.SelectViews(cfg, 0x64, 0x32)
	entries := func(yield func(model.Entry, error) bool) {
		registry.WalkAll(ctx, counter, cfg, views, open, yield)
	}
	var detections []model.Detection
	for batch, err := range service.New(1, counter, []service.Detector{registryCertificateDetector{}}).Do(ctx, entries) {
		require.NoError(t, err)
		detections = append(detections, batch...)
	}
	require.Len(t, detections, 2)

	for _, spec := range []cdx.SpecVersion{cdx.SpecVersion1_6, cdx.SpecVersion1_7} {
		t.Run(spec.String(), func(t *testing.T) {
			builder, err := bom.NewBuilder(model.CBOM{Version: spec.String()})
			require.NoError(t, err)
			builder.AppendDetections(t.Context(), detections...)
			var output bytes.Buffer
			require.NoError(t, builder.AsJSON(t.Context(), &output))
			validator, err := bom.NewValidator(spec)
			require.NoError(t, err)
			require.NoError(t, validator.ValidateBytes(output.Bytes()))

			var document cdx.BOM
			require.NoError(t, json.Unmarshal(output.Bytes(), &document))
			require.NotNil(t, document.Components)
			var certs []cdx.Component
			for _, component := range *document.Components {
				if component.CryptoProperties != nil && component.CryptoProperties.AssetType == cdx.CryptoAssetTypeCertificate {
					certs = append(certs, component)
				}
			}
			require.Len(t, certs, 1)
			require.NotNil(t, certs[0].Evidence)
			require.NotNil(t, certs[0].Evidence.Occurrences)
			var scopes []string
			for _, occurrence := range *certs[0].Evidence.Occurrences {
				var details model.ObservationContext
				require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &details))
				require.Equal(t, model.OriginRegistry, details.Origin.Kind)
				require.Equal(t, "registry-value-parse", details.Method)
				require.Equal(t, "der", details.Detector)
				require.Equal(t, model.EvidenceStoredArtifact, details.Role)
				require.NotContains(t, occurrence.AdditionalContext, "observedAt")
				require.Empty(t, details.Target)
				require.Nil(t, occurrence.Line)
				require.Equal(t, new(0), occurrence.Offset)
				require.Equal(t, "registry://"+details.Origin.Scope+"/SOFTWARE/Example/certificate%20%231", occurrence.Location)
				scopes = append(scopes, details.Origin.Scope)
			}
			require.ElementsMatch(t, []string{"HKLM:64", "HKLM:32"}, scopes)
		})
	}
}

type registryCertificateDetector struct{}

func (registryCertificateDetector) Detect(ctx context.Context, data []byte, location string) ([]model.Detection, error) {
	hits, err := (x509scan.Scanner{}).Scan(ctx, data, location)
	if err != nil {
		return nil, err
	}
	detections := make([]model.Detection, 0, len(hits))
	for _, hit := range hits {
		detections = append(detections, *cdxprops.NewConverter().CertHit(ctx, hit))
	}
	return detections, nil
}
