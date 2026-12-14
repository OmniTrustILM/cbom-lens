//go:build !sensor_minimal

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/observations"
	"github.com/spf13/cobra"
)

const (
	importObservationsCommandName = "import-observations"
	maxObservationInputs          = model.MaxObservationInputs
)

func newImportObservationsCommand() *cobra.Command {
	var inputs []string
	var specVersion string
	var validateOnly bool
	cmd := &cobra.Command{
		Use:   importObservationsCommandName,
		Short: "Validate local collector observations or convert them into a standalone CBOM",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) != 0 {
				return errors.New("supply observation files with --input")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if len(inputs) == 0 || len(inputs) > maxObservationInputs {
				return fmt.Errorf("provide 1 to %d local files with --input", maxObservationInputs)
			}
			if specVersion != "1.6" && specVersion != "1.7" {
				return errors.New("--output-version must be 1.6 or 1.7")
			}
			docs, err := readObservationFiles(cmd.Context(), inputs)
			if err != nil {
				return err
			}
			if validateOnly {
				return nil
			}
			return observations.WriteBOM(cmd.Context(), cmd.OutOrStdout(), specVersion, version, docs)
		},
	}
	cmd.SetFlagErrorFunc(func(_ *cobra.Command, _ error) error {
		return errors.New("invalid observation import flags. See import-observations --help")
	})
	flags := cmd.Flags()
	flags.StringArrayVar(&inputs, "input", nil, "local observation JSON file (repeatable)")
	flags.StringVar(&specVersion, "output-version", "1.7", "CycloneDX output version (1.6 or 1.7)")
	flags.BoolVar(&validateOnly, "validate-only", false, "validate every input without emitting a BOM")
	return cmd
}

func readObservationFiles(ctx context.Context, paths []string) ([]observations.Document, error) {
	docs := make([]observations.Document, 0, len(paths))
	for index, path := range paths {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		doc, err := readObservationFile(path)
		if err != nil {
			return nil, fmt.Errorf("input %d: %w", index+1, err)
		}
		docs = append(docs, doc)
	}
	return docs, nil
}

func readObservationFile(path string) (observations.Document, error) {
	if path == "-" || strings.Contains(path, "://") || strings.HasPrefix(path, "//") || strings.HasPrefix(path, `\\`) {
		return observations.Document{}, errors.New("expected a local regular file path")
	}
	file, reason := openRegularScanInput(path)
	if reason != "" {
		return observations.Document{}, fmt.Errorf("cannot open a local regular file (%s)", reason)
	}
	defer func() { _ = file.Close() }()
	return observations.Read(file)
}
