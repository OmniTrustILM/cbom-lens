//go:build !sensor_minimal

package main

import (
	"context"
	"fmt"

	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/internal/observations"
)

func (s Lens) addExternalObservations(ctx context.Context, builder *bom.Builder) error {
	input := s.config.ExternalObservations
	if input == nil {
		return nil
	}
	documents, err := readObservationFiles(ctx, input.Paths)
	if err != nil {
		return fmt.Errorf("reading external observations: %w", err)
	}
	for range documents {
		s.counter.IncSources()
	}
	return observations.AddToBOM(ctx, builder, documents)
}
