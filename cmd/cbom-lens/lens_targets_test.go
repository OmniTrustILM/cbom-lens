package main

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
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
	const ipv4 = `<host><status state="up"/><address addr="02:00:00:00:00:01" addrtype="mac"/>
<address addr="192.0.2.1" addrtype="ipv4"/>` + sshPort +
		`<host><status state="up"/><address addr="192.0.2.2" addrtype="ipv4"/>` + sshPort
	const ipv6 = `<host><status state="up"/><address addr="2001:db8::10" addrtype="ipv6"/>` + sshPort
	const script = `#!/bin/sh
case " $* " in
  *" -6 2001:db8::10 "*) printf '%s' '<nmaprun>` + ipv6 + `</nmaprun>' ;;
  *" 192.0.2.0/30 "*) printf '%s' '<nmaprun>` + ipv4 + `</nmaprun>' ;;
  *) exit 2 ;;
esac
`
	require.NoError(t, os.WriteFile(binary, []byte(script), 0o700))

	for _, selection := range []struct {
		name   string
		binary string
	}{
		{"configured", binary},
		{"on PATH", ""},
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
				doc := targetScanBOM(t, ports, version, "0")
				require.NotNil(t, doc.Components)
				index := slices.IndexFunc(*doc.Components, func(component cdx.Component) bool {
					return component.Name == "ssh-ed25519"
				})
				require.NotEqual(t, -1, index)
				requireTargetLocations(t, (*doc.Components)[index], "tcp://192.0.2.1:2222",
					"tcp://192.0.2.2:2222", "tcp://[2001:db8::10]:2222")
				require.Len(t, *doc.Services, 3)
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
	doc := targetScanBOM(t, ports, "1.7", "1")
	if doc.Components != nil {
		require.Empty(t, *doc.Components)
	}
}

func targetScanBOM(t *testing.T, ports model.Ports, version, sourceErrors string) cdx.BOM {
	t.Helper()
	prefix := strings.ReplaceAll(t.Name(), "/", "_")
	counter := stats.New(prefix)
	lens, err := NewLens(t.Context(), counter, model.Scan{Ports: ports, CBOM: model.CBOM{Version: version}})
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
