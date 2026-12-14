//go:build !sensor_minimal

package main

import (
	"slices"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/scanner/jvmpolicy"
	"github.com/OmniTrustILM/cbom-lens/internal/service"
)

func (s *Lens) initJVMPolicy() {
	for _, source := range s.filesystems {
		if jvmPolicyRequested(source.policy) {
			s.jvmPolicy = new(jvmpolicy.Inventory)
			return
		}
	}
	for _, source := range s.containers {
		if jvmPolicyRequested(source.policy) {
			s.jvmPolicy = new(jvmpolicy.Inventory)
			return
		}
	}
}

func jvmPolicyRequested(policy service.DetectorPolicy) bool {
	return slices.Contains(policy.Requested, model.DetectorJVMPolicy)
}

func (s Lens) addJVMPolicyAnalysis(scanner *service.Scan, policy service.DetectorPolicy, sourceID string) {
	if s.jvmPolicy != nil && jvmPolicyRequested(policy) {
		scanner.WithEntryAnalysis(model.DetectorJVMPolicy, s.jvmPolicy.EntryAnalysis(sourceID))
	}
}
