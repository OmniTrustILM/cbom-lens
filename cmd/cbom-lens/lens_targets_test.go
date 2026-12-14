//go:build !sensor_minimal

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/internal/bundledopenssl"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/stretchr/testify/require"
)

func TestPortTargetAddresses(t *testing.T) {
	ports := model.Ports{
		Enabled: true,
		IPv4:    true,
		IPv6:    true,
		Targets: []string{"192.0.2.0", "192.0.2.0/30", "192.0.2.3", "192.0.2.4/31", "2001:db8::8/127"},
	}
	prefixes, err := ports.TargetPrefixes()
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{
		netip.MustParseAddr("192.0.2.0"), netip.MustParseAddr("192.0.2.1"),
		netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3"),
		netip.MustParseAddr("192.0.2.4"), netip.MustParseAddr("192.0.2.5"),
		netip.MustParseAddr("2001:db8::8"), netip.MustParseAddr("2001:db8::9"),
	}, slices.Collect(targetAddresses(t.Context(), prefixes)))
}

func TestLensNmapTargets(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Nmap fixture uses a POSIX shell")
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	binary := filepath.Join(dir, "nmap")
	const sshPort = `<ports><port protocol="tcp" portid="2222"><state state="open"/>
<service name="ssh"/><script id="ssh-hostkey"><table><elem key="type">ssh-ed25519</elem>
<elem key="bits">256</elem></table></script></port></ports></host>`
	const ipv4 = `<host starttime="1760000000" endtime="1760000010"><status state="up"/><address addr="02:00:00:00:00:01" addrtype="mac"/>
<address addr="192.0.2.1" addrtype="ipv4"/>` + sshPort +
		`<host><status state="up"/><address addr="192.0.2.2" addrtype="ipv4"/>` + sshPort
	const ipv6 = `<host starttime="1760000014" endtime="1760000020"><status state="up"/><address addr="2001:db8::10" addrtype="ipv6"/>` + sshPort
	const script = `#!/bin/sh
case " $* " in
  *" -6 2001:db8::10 "*)
    if [ "$CBOM_LENS_FAIL_TEST_IPV6" = "yes" ]; then
      printf '%s' 'synthetic-private-error' >&2
      exit 2
    fi
    printf '%s' '<nmaprun>` + ipv6 + `</nmaprun>' ;;
  *" 192.0.2.0/30 "*) printf '%s' '<nmaprun>` + ipv4 + `</nmaprun>' ;;
  *) exit 2 ;;
esac
`
	require.NoError(t, os.WriteFile(binary, []byte(script), 0o700))

	for _, selection := range []struct {
		name     string
		binary   string
		failIPv6 bool
	}{
		{"configured", binary, false},
		{"on PATH", "", false},
		{"partial", binary, true},
	} {
		if selection.binary == "" && bundledopenssl.Available() {
			continue
		}
		for _, version := range []string{"1.6", "1.7"} {
			t.Run(selection.name+"/"+version, func(t *testing.T) {
				ports := model.Ports{
					Enabled: true, IPv4: true, IPv6: true, Binary: selection.binary, Ports: "2222",
					Targets: []string{"192.0.2.1/30", "2001:db8::10"}, NetworkID: "east-vpc",
				}
				status, locations := "0", []string{"tcp://192.0.2.1:2222", "tcp://192.0.2.2:2222", "tcp://[2001:db8::10]:2222"}
				end := time.Unix(1760000020, 0).UTC()
				outcome := stats.OutcomeUnknown
				var reasons []stats.CoverageReason
				if selection.failIPv6 {
					t.Setenv("CBOM_LENS_FAIL_TEST_IPV6", "yes")
					status, locations = "1", locations[:2]
					end = time.Unix(1760000010, 0).UTC()
					outcome = stats.OutcomePartial
					reasons = []stats.CoverageReason{stats.ReasonReadError}
				}
				doc := targetScanBOM(t, ports, version, status)
				report, value := sourceCoverageProperty(t, doc)
				require.NotContains(t, value, "192.0.2.")
				require.NotContains(t, value, "2001:db8")
				require.NotContains(t, value, "synthetic-private-error")
				require.NotContains(t, value, binary)
				require.Len(t, report.Sources, 1)
				start := time.Unix(1760000000, 0).UTC()
				require.Equal(t, stats.CoverageEvent{
					Kind: stats.SourceNetwork, Scope: stats.ScopeNetworkTarget, Outcome: outcome,
					Selection: stats.SelectionUnknown, Reasons: reasons,
					Observation: &stats.CoverageObservation{Available: stats.CoverageInterval{Start: &start, End: &end}},
				}, report.Sources[0].CoverageEvent)
				require.NotNil(t, doc.Components)
				index := slices.IndexFunc(*doc.Components, func(component cdx.Component) bool {
					return component.Name == "ssh-ed25519"
				})
				require.NotEqual(t, -1, index)
				requireTargetLocations(t, (*doc.Components)[index], locations...)
				require.Len(t, *doc.Services, len(locations))
				for _, service := range *doc.Services {
					require.Equal(t, &[]cdx.Property{{Name: "cbom-lens:network:id", Value: "east-vpc"}}, service.Properties)
				}
			})
		}
	}
}

func TestLensNmapTargetsMissingBinary(t *testing.T) {
	ports := model.Ports{
		Enabled: true, IPv4: true, Ports: "2222", Binary: filepath.Join(t.TempDir(), "missing"),
		Targets: []string{"192.0.2.1"},
	}
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			doc := targetScanBOM(t, ports, version, "1")
			if doc.Components != nil {
				require.Empty(t, *doc.Components)
			}
			report, _ := sourceCoverageProperty(t, doc)
			require.Len(t, report.Sources, 1)
			require.Equal(t, stats.OutcomeFailed, report.Sources[0].Outcome)
			require.Equal(t, []stats.CoverageReason{stats.ReasonCapabilityUnavailable}, report.Sources[0].Reasons)
			require.Empty(t, report.Sources[0].Counts)
		})
	}
}

func TestLensInterruptedNetworkCoverage(t *testing.T) {
	for _, test := range []struct {
		name      string
		interrupt func(context.Context) (context.Context, context.CancelFunc)
		reason    stats.CoverageReason
	}{
		{"timeout", func(ctx context.Context) (context.Context, context.CancelFunc) {
			return context.WithDeadline(ctx, time.Now().Add(-time.Second))
		}, stats.ReasonTimeout},
		{"cancelled", context.WithCancel, stats.ReasonCancelled},
	} {
		t.Run(test.name, func(t *testing.T) {
			lens, err := NewLens(t.Context(), stats.New(t.Name()), model.Scan{
				Ports: model.Ports{Enabled: true, IPv4: true, Binary: filepath.Join(t.TempDir(), "unused"), Targets: []string{"192.0.2.1"}},
				CBOM:  model.CBOM{Version: "1.7", Extensions: []string{}},
			})
			require.NoError(t, err)
			ctx, cancel := test.interrupt(t.Context())
			cancel()
			report, _ := sourceCoverageProperty(t, doCoverageScan(t, ctx, lens))
			require.Len(t, report.Sources, 1)
			require.Equal(t, stats.OutcomeFailed, report.Sources[0].Outcome)
			require.Equal(t, []stats.CoverageReason{test.reason}, report.Sources[0].Reasons)
			require.Empty(t, report.Sources[0].Counts)
		})
	}
}

func TestLensLoopbackCoverageWithoutEndpointResults(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the scanner fixture uses a POSIX shell")
	}
	binary := filepath.Join(t.TempDir(), "nmap")
	require.NoError(t, os.WriteFile(binary, []byte("#!/bin/sh\nprintf '%s' '<nmaprun></nmaprun>'\n"), 0o700))
	ports := model.Ports{Enabled: true, IPv4: true, IPv6: true, Binary: binary}
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			doc := targetScanBOM(t, ports, version, "0")
			report, _ := sourceCoverageProperty(t, doc)
			require.Len(t, report.Sources, 2)
			for _, source := range report.Sources {
				require.Equal(t, stats.SourceNetwork, source.Kind)
				require.Equal(t, stats.ScopeLoopback, source.Scope)
				require.Equal(t, stats.OutcomeUnknown, source.Outcome)
				require.Empty(t, source.Counts)
				require.Nil(t, source.Observation)
			}
		})
	}
}

func TestNetworkCoverageUsesReportedTCPProbeBounds(t *testing.T) {
	start := time.Unix(1760000010, 0).UTC()
	end := start.Add(time.Second)
	coverage := networkCoverage{}
	coverage.record(model.Nmap{Ports: []model.NmapPort{
		{Protocol: "tcp", PortNumber: 443, State: "filtered", ProbeStartedAt: start, ProbeEndedAt: end},
		{Protocol: "tcp", PortNumber: 8443, State: "filtered", ProbeStartedAt: end.Add(time.Hour), ProbeEndedAt: start},
		{Protocol: "udp", PortNumber: 53, State: "open", ProbeStartedAt: start.Add(-time.Hour), ProbeEndedAt: end.Add(time.Hour)},
	}})
	coverage.addReason(stats.ReasonTimeout)
	coverage.addReason(stats.ReasonTimeout)
	event := coverage.finish(t.Context())
	require.Equal(t, stats.OutcomeFailed, event.Outcome)
	require.Equal(t, []stats.CoverageReason{stats.ReasonTimeout}, event.Reasons)
	require.Equal(t, &stats.CoverageObservation{Available: stats.CoverageInterval{Start: &start, End: &end}}, event.Observation)
	require.Empty(t, event.Counts)
}

func TestScanPortInventoriesRecordsEvidenceFromAnInterruptedResult(t *testing.T) {
	start := time.Unix(1760000010, 0).UTC()
	end := start.Add(time.Second)
	for _, test := range []struct {
		name, source string
		err          error
		reason       stats.CoverageReason
		retain       bool
	}{
		{"native timeout", model.NativeTCPScanSource, context.DeadlineExceeded, stats.ReasonTimeout, true},
		{"native cancellation", model.NativeTCPScanSource, context.Canceled, stats.ReasonCancelled, true},
		{"external timeout", "NMAP", context.DeadlineExceeded, stats.ReasonTimeout, false},
		{"native backend error", model.NativeTCPScanSource, errors.New("synthetic-private-error"), stats.ReasonReadError, false},
	} {
		for _, version := range []string{"1.6", "1.7"} {
			t.Run(test.name+"/"+version, func(t *testing.T) {
				prefix := strings.ReplaceAll(t.Name(), "/", "_")
				counter := stats.New(prefix)
				config := model.CBOM{Version: version, Extensions: []string{}}
				lens, err := NewLens(t.Context(), counter, model.Scan{CBOM: config})
				require.NoError(t, err)
				result := model.Nmap{Address: "192.0.2.1", Status: "up", Source: test.source, Ports: []model.NmapPort{
					{Protocol: "tcp", PortNumber: 2222, State: "open", ProbeStartedAt: start, ProbeEndedAt: end,
						Service: model.NmapService{Name: "ssh"}, SSHHostKeys: []model.SSHHostKey{{Type: "ssh-ed25519", Bits: "256"}}},
				}}

				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if test.err == context.Canceled {
					cancel()
				}
				detections := make(chan model.Detection, len(result.Ports))
				event := lens.scanPortInventories(ctx, func(yield func(model.Nmap, error) bool) {
					yield(result, test.err)
				}, detections)
				close(detections)
				event.Kind, event.Scope = stats.SourceNetwork, stats.ScopeNetworkTarget
				coverage := new(stats.Coverage)
				coverage.Add(event)

				builder, err := bom.NewBuilder(config)
				require.NoError(t, err)
				builder.WithCoverage(coverage)
				for detection := range detections {
					builder.AppendDetections(ctx, detection)
				}
				var output bytes.Buffer
				require.NoError(t, builder.AsJSON(ctx, &output))
				var doc cdx.BOM
				require.NoError(t, json.Unmarshal(output.Bytes(), &doc))

				report, value := sourceCoverageProperty(t, doc)
				require.Len(t, report.Sources, 1)
				require.Equal(t, stats.OutcomePartial, report.Sources[0].Outcome)
				require.Equal(t, []stats.CoverageReason{test.reason}, report.Sources[0].Reasons)
				require.Equal(t, &stats.CoverageObservation{Available: stats.CoverageInterval{Start: &start, End: &end}}, report.Sources[0].Observation)
				require.NotContains(t, value, result.Address)
				require.NotContains(t, value, "synthetic-private-error")

				if test.retain {
					require.NotNil(t, doc.Components)
					index := slices.IndexFunc(*doc.Components, func(component cdx.Component) bool {
						return component.Name == "ssh-ed25519"
					})
					require.NotEqual(t, -1, index)
					requireTargetLocations(t, (*doc.Components)[index], "tcp://192.0.2.1:2222")
				} else if doc.Components != nil {
					require.Empty(t, *doc.Components)
				}
				counts := maps.Collect(counter.Stats())
				require.Equal(t, "1", counts[prefix+"_sources_total"])
				require.Equal(t, "1", counts[prefix+"_sources_errors"])
			})
		}
	}
}

func targetScanBOM(t *testing.T, ports model.Ports, version, sourceErrors string) cdx.BOM {
	t.Helper()
	prefix := strings.ReplaceAll(t.Name(), "/", "_")
	counter := stats.New(prefix)
	lens, err := NewLens(t.Context(), counter, model.Scan{Ports: ports, CBOM: model.CBOM{Version: version, Extensions: []string{}}})
	require.NoError(t, err)
	var output bytes.Buffer
	require.NoError(t, lens.Do(t.Context(), &output))
	require.Equal(t, sourceErrors, maps.Collect(counter.Stats())[prefix+"_sources_errors"])
	var document cdx.BOM
	require.NoError(t, json.Unmarshal(output.Bytes(), &document))
	return document
}

func requireTargetLocations(t *testing.T, component cdx.Component, want ...string) {
	t.Helper()
	require.NotNil(t, component.Evidence)
	require.NotNil(t, component.Evidence.Occurrences)
	var locations []string
	for _, occurrence := range *component.Evidence.Occurrences {
		locations = append(locations, occurrence.Location)
	}
	require.ElementsMatch(t, want, locations)
}
