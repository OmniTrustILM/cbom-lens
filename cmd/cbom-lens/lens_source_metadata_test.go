//go:build !sensor_minimal

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/stretchr/testify/require"
)

func TestLensSeedsMetadataForScansWithNoFindings(t *testing.T) {
	emptyDirectory := t.TempDir()
	binary := filepath.Join(t.TempDir(), "nmap")
	if runtime.GOOS != "windows" {
		require.NoError(t, os.WriteFile(binary, []byte("#!/bin/sh\nprintf '%s' '<nmaprun></nmaprun>'\n"), 0o700))
	}
	remote := model.Ports{
		Enabled: true, IPv4: true, Binary: binary,
		Targets: []string{"192.0.2.1"}, NetworkID: "east-vpc",
	}
	loopback := remote
	loopback.Targets = []string{"127.0.0.1"}
	host, _ := os.Hostname()
	var localProperties []cdx.Property
	if model.SourceID(host).Valid() {
		localProperties = []cdx.Property{{Name: "cbom-lens:source:id", Value: host}}
	}
	for _, test := range []struct {
		name string
		scan model.Scan
		want []cdx.Property
	}{
		{
			name: "explicit namespace",
			scan: model.Scan{CBOM: model.CBOM{SourceID: "worker-a"}},
			want: []cdx.Property{{Name: "cbom-lens:source:id", Value: "worker-a"}},
		},
		{
			name: "local filesystem",
			scan: model.Scan{Filesystem: model.Filesystem{Enabled: true, Paths: []string{emptyDirectory}}},
			want: localProperties,
		},
		{
			name: "remote network",
			scan: model.Scan{Ports: remote},
			want: []cdx.Property{{Name: "cbom-lens:network:id", Value: "east-vpc"}},
		},
		{
			name: "explicit loopback",
			scan: model.Scan{Ports: loopback},
			want: localProperties,
		},
	} {
		for _, version := range []string{"1.6", "1.7"} {
			t.Run(test.name+"/"+version, func(t *testing.T) {
				if test.scan.Ports.Enabled && runtime.GOOS == "windows" {
					t.Skip("the Nmap fixture uses a POSIX shell")
				}
				prefix := strings.ReplaceAll(t.Name(), "/", "_")
				counter := stats.New(prefix)
				scan := test.scan
				scan.CBOM.Version = version
				lens, err := NewLens(t.Context(), counter, scan)
				require.NoError(t, err)
				var output bytes.Buffer
				require.NoError(t, lens.Do(t.Context(), &output))
				var document cdx.BOM
				require.NoError(t, json.Unmarshal(output.Bytes(), &document))
				require.Nil(t, document.Metadata.Component)
				require.NotNil(t, document.Metadata.Tools)
				require.Nil(t, document.Services)
				if document.Components != nil {
					require.Empty(t, *document.Components)
				}
				properties := *document.Metadata.Properties
				scope := slices.DeleteFunc(slices.Clone(properties), func(property cdx.Property) bool {
					return strings.HasPrefix(property.Name, prefix) || property.Name == scanCoverageProperty
				})
				require.ElementsMatch(t, test.want, scope)
				require.Contains(t, properties, cdx.Property{Name: prefix + "_sources_errors", Value: "0"})
			})
		}
	}
}
