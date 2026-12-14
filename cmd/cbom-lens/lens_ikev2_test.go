//go:build !sensor_minimal

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/stretchr/testify/require"
)

func TestLensIKEv2ProposalEvidence(t *testing.T) {
	t.Setenv("PATH", "")
	cbc := ikev2Loopback(t)
	gcm := ikev2Loopback(t)
	rejection := ikev2Loopback(t)
	silent := ikev2Loopback(t)

	validator, err := bom.NewValidator(cdx.SpecVersion1_6, cdx.SpecVersion1_7)
	require.NoError(t, err)
	var reference map[string]string
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			cbcReply := ikev2Reply(t, cbc, 33, ikev2Selection([]byte{
				0, 0, 0, 44, 2, 1, 0, 4,
				3, 0, 0, 12, 1, 0, 0, 12, 0x80, 14, 0, 128,
				3, 0, 0, 8, 2, 0, 0, 5,
				3, 0, 0, 8, 3, 0, 0, 12,
				0, 0, 0, 8, 4, 0, 0, 14,
			}))
			gcmReply := ikev2Reply(t, gcm, 33, ikev2Selection([]byte{
				0, 0, 0, 36, 1, 1, 0, 3,
				3, 0, 0, 12, 1, 0, 0, 20, 0x80, 14, 1, 0,
				3, 0, 0, 8, 2, 0, 0, 5,
				0, 0, 0, 8, 4, 0, 0, 14,
			}))
			rejectedReply := ikev2Reply(t, rejection, 41, []byte{0, 0, 0, 8, 0, 0, 0, 14})
			silentReply := ikev2Reply(t, silent, 0, nil)
			path := filepath.Join(t.TempDir(), "scan.yaml")
			contents := fmt.Sprintf(`version: 0
ikev2:
  targets: [%q, %q, %q, %q]
cbom: {version: %q, source_id: loopback-fixture}
`, cbc.LocalAddr(), gcm.LocalAddr(), rejection.LocalAddr(), silent.LocalAddr(), version)
			require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))
			config, err := model.LoadScanConfigFromPath(path)
			require.NoError(t, err)
			lens, err := NewLens(t.Context(), stats.New(t.Name()), config)
			require.NoError(t, err)
			require.Empty(t, lens.ips)
			require.Empty(t, lens.targets)

			var output bytes.Buffer
			require.NoError(t, lens.Do(t.Context(), &output))
			for _, done := range []<-chan error{cbcReply, gcmReply, rejectedReply, silentReply} {
				require.NoError(t, <-done)
			}
			require.NoError(t, validator.ValidateBytes(output.Bytes()))
			var document cdx.BOM
			require.NoError(t, json.Unmarshal(output.Bytes(), &document))
			require.Equal(t, version, document.SpecVersion.String())
			coverage, _ := sourceCoverageProperty(t, document)
			require.Len(t, coverage.Sources, 1)
			source := coverage.Sources[0]
			require.Equal(t, stats.SourceIKEv2, source.Kind)
			require.Equal(t, "udp_endpoints", source.Unit)
			require.Equal(t, stats.OutcomePartial, source.Outcome)
			require.Equal(t, stats.CoverageCounts{Considered: new(uint64(4)), Inspected: new(uint64(3)), Failed: new(uint64(1))}, source.Counts)
			require.Equal(t, []stats.CoverageReason{stats.ReasonTimeout}, source.Reasons)

			components := make(map[string]cdx.Component)
			protocols := make(map[string]cdx.Component)
			refs := make(map[string]string)
			for _, component := range *document.Components {
				components[component.BOMRef] = component
				if component.CryptoProperties.AssetType != cdx.CryptoAssetTypeProtocol {
					continue
				}
				require.Len(t, *component.Evidence.Occurrences, 1)
				occurrence := (*component.Evidence.Occurrences)[0]
				var observation model.ObservationContext
				require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &observation))
				require.Equal(t, "ikev2-sa-init", observation.Method)
				require.Equal(t, "native-ikev2", observation.Detector)
				require.Equal(t, model.OriginNetwork, observation.Origin.Kind)
				require.Equal(t, "127.0.0.1", observation.Origin.Scope)
				require.Equal(t, "loopback-fixture", observation.Origin.Source)
				require.Equal(t, occurrence.Location, observation.Target.Endpoint)
				require.False(t, observation.ObservedAt.IsZero())
				require.False(t, observation.ObservedUntil.Before(observation.ObservedAt))
				require.Equal(t, cdx.CryptoProtocolTypeIKE, component.CryptoProperties.ProtocolProperties.Type)
				require.Equal(t, "2.0", component.CryptoProperties.ProtocolProperties.Version)
				protocols[occurrence.Location] = component
				refs[occurrence.Location] = component.BOMRef
			}
			require.Len(t, protocols, 3)
			require.NotContains(t, protocols, "udp://"+silent.LocalAddr().String())
			if reference != nil {
				require.Equal(t, reference, refs)
			}
			reference = refs

			cbcComponent := protocols["udp://"+cbc.LocalAddr().String()]
			require.Contains(t, *cbcComponent.Properties, cdx.Property{Name: "cbom-lens:ikev2:outcome", Value: "selected"})
			require.Contains(t, *cbcComponent.Properties, cdx.Property{Name: "cbom-lens:ikev2:proposal-number", Value: "2"})
			transforms := cbcComponent.CryptoProperties.ProtocolProperties.IKEv2TransformTypes
			requireIKEv2Algorithm(t, components, (*transforms.Encr)[0].BOMRef, "ENCR_AES_CBC", "12", "128")
			requireIKEv2Algorithm(t, components, (*transforms.PRF)[0].BOMRef, "PRF_HMAC_SHA2_256", "5", "")
			requireIKEv2Algorithm(t, components, (*transforms.Integ)[0].BOMRef, "AUTH_HMAC_SHA2_256_128", "12", "")
			requireIKEv2Algorithm(t, components, (*transforms.KE)[0].BOMRef, "2048-bit MODP Group", "14", "")

			gcmComponent := protocols["udp://"+gcm.LocalAddr().String()]
			require.Contains(t, *gcmComponent.Properties, cdx.Property{Name: "cbom-lens:ikev2:proposal-number", Value: "1"})
			transforms = gcmComponent.CryptoProperties.ProtocolProperties.IKEv2TransformTypes
			require.Nil(t, transforms.Integ)
			requireIKEv2Algorithm(t, components, (*transforms.Encr)[0].BOMRef, "ENCR_AES_GCM_16", "20", "256")

			rejected := protocols["udp://"+rejection.LocalAddr().String()]
			require.Contains(t, *rejected.Properties, cdx.Property{Name: "cbom-lens:ikev2:outcome", Value: "rejected"})
			require.Contains(t, *rejected.Properties, cdx.Property{Name: "cbom-lens:ikev2:notify", Value: "NO_PROPOSAL_CHOSEN"})
			require.Nil(t, rejected.CryptoProperties.ProtocolProperties.IKEv2TransformTypes)
		})
	}
}

func TestLensIKEv2ValidationAndCancellation(t *testing.T) {
	config := model.Scan{IKEv2: &model.IKEv2{Targets: []string{"127.0.0.0/8"}}, CBOM: model.CBOM{Version: "1.7"}}
	_, err := NewLens(t.Context(), stats.New(t.Name()), config)
	require.ErrorContains(t, err, "ikev2.targets")
	config.IKEv2.Targets = []string{"127.0.0.1:4500"}
	lens, err := NewLens(t.Context(), stats.New(t.Name()+"/cancelled"), config)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	document := doCoverageScan(t, ctx, lens)
	coverage, _ := sourceCoverageProperty(t, document)
	require.Len(t, coverage.Sources, 1)
	require.Equal(t, stats.OutcomeUnknown, coverage.Sources[0].Outcome)
	require.Equal(t, []stats.CoverageReason{stats.ReasonCancelled}, coverage.Sources[0].Reasons)
	require.Equal(t, stats.CoverageCounts{Considered: new(uint64(1)), Inspected: new(uint64(0)), Failed: new(uint64(0))}, coverage.Sources[0].Counts)
	require.Empty(t, *document.Components)
}

func requireIKEv2Algorithm(t *testing.T, components map[string]cdx.Component, ref cdx.BOMReference, name, id, keyLength string) {
	t.Helper()
	component, ok := components[string(ref)]
	require.True(t, ok, "missing transform %s", ref)
	require.Equal(t, name, component.Name)
	require.Equal(t, cdx.CryptoAssetTypeAlgorithm, component.CryptoProperties.AssetType)
	require.Contains(t, *component.Properties, cdx.Property{Name: "cbom-lens:ikev2:transform-id", Value: id})
	if keyLength != "" {
		require.Contains(t, *component.Properties, cdx.Property{Name: "cbom-lens:ikev2:key-length", Value: keyLength})
	}
}

func ikev2Loopback(t *testing.T) *net.UDPConn {
	t.Helper()
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	return listener
}

func ikev2Reply(t *testing.T, conn *net.UDPConn, first byte, payload []byte) <-chan error {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(10*time.Second)))
	done := make(chan error, 1)
	go func() {
		var request [512]byte
		size, from, err := conn.ReadFromUDP(request[:])
		if err != nil {
			done <- err
			return
		}
		if size < 28 || !bytes.Equal(request[16:20], []byte{33, 0x20, 34, 8}) {
			done <- errors.New("expected an IKEv2 IKE_SA_INIT request")
			return
		}
		if payload != nil {
			reply := make([]byte, 28, 28+len(payload))
			copy(reply[:8], request[:8])
			reply[8], reply[16], reply[17], reply[18], reply[19] = 1, first, 0x20, 34, 0x20
			binary.BigEndian.PutUint32(reply[24:28], uint32(28+len(payload)))
			_, err = conn.WriteToUDP(append(reply, payload...), from)
		}
		done <- err
	}()
	return done
}

func ikev2Selection(proposal []byte) []byte {
	payload := append([]byte{34, 0, 0, byte(4 + len(proposal))}, proposal...)
	ke := make([]byte, 264)
	ke[0], ke[2], ke[3], ke[5], ke[263] = 40, 1, 8, 14, 2
	payload = append(payload, ke...)
	return append(append(payload, 0, 0, 0, 20), []byte("responder-nonce!")...)
}
