//go:build !sensor_minimal

package main

import (
	"runtime"

	"github.com/OmniTrustILM/cbom-lens/internal/bundledopenssl"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

func standardCapabilities() compiledCapabilities {
	sources := []string{"filesystem", "containers", "ports", "ikev2", "tls_records", "passive_tls", "appliance_tls", "external_observations"}
	if runtime.GOOS == "windows" {
		sources = append(sources, "registry")
	}
	backends := []string{"nmap", "native-ikev2"}
	if bundledopenssl.Available() {
		backends = append(backends, "bundled-openssl")
	}
	return compiledCapabilities{
		Profile:         "standard",
		Commands:        []string{"run", "scan-image", "scan-artifact", "enrich", importObservationsCommandName, observeTLSCommandName},
		Sources:         sources,
		Detectors:       append(model.ContentDetectorNames(), model.DetectorTLSConfig, model.DetectorJVMPolicy),
		ServiceModes:    []string{model.ServiceModeManual, model.ServiceModeTimer, model.ServiceModeDiscovery},
		Outputs:         []string{"stdout", "directory", "repository"},
		NetworkBackends: backends,
	}
}
