package main

import (
	"encoding/json"
	"runtime"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/spf13/cobra"
)

type compiledCapabilities struct {
	Profile           string               `json:"profile"`
	OS                string               `json:"os"`
	Architecture      string               `json:"architecture"`
	Commands          []string             `json:"commands"`
	Sources           []string             `json:"sources"`
	Detectors         []model.DetectorName `json:"detectors"`
	ServiceModes      []string             `json:"service_modes"`
	Outputs           []string             `json:"outputs"`
	CycloneDXVersions []string             `json:"cyclonedx_versions"`
	NetworkBackends   []string             `json:"network_backends,omitempty"`
	Limits            *sensorLimits        `json:"limits,omitempty"`
}

type sensorLimits struct {
	FilesystemEntries int `json:"filesystem_entries"`
	EvidenceRecords   int `json:"evidence_records"`
	OutputBytes       int `json:"output_bytes"`
	ScanSeconds       int `json:"scan_seconds"`
	Workers           int `json:"workers"`
}

func newCapabilitiesCommand(capabilities compiledCapabilities) *cobra.Command {
	capabilities.OS = runtime.GOOS
	capabilities.Architecture = runtime.GOARCH
	capabilities.CycloneDXVersions = []string{"1.6", "1.7"}
	return &cobra.Command{
		Use:   "capabilities",
		Short: "Report the capabilities of this build as JSON",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			encoder := json.NewEncoder(cmd.OutOrStdout())
			encoder.SetIndent("", "  ")
			return encoder.Encode(capabilities)
		},
	}
}
