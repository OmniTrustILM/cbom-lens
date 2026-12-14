//go:build !sensor_minimal

package main

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/internal/scanner/appliancetls"
)

func (s Lens) addApplianceTLS(ctx context.Context, builder *bom.Builder) error {
	config := s.config.ApplianceTLS
	if config == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.counter.IncSources()
	file, reason := openRegularScanInput(config.Path)
	if reason != "" {
		s.counter.IncErrSources()
		return fmt.Errorf("opening appliance TLS export: %s", reason)
	}
	defer func() { _ = file.Close() }()

	export, err := appliancetls.Parse(file)
	if err != nil {
		s.counter.IncErrSources()
		return err
	}
	property, err := export.Property()
	if err != nil {
		s.counter.IncErrSources()
		return fmt.Errorf("encoding appliance TLS evidence: %w", err)
	}
	builder.WithApplianceTLS(property)
	slog.InfoContext(ctx, "appliance TLS configuration import",
		"listeners", len(export.Listeners), "profiles", len(export.Profiles),
		"certificate_references", len(export.Certificates), "issues", len(export.Issues))
	return nil
}
