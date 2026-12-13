package service_test

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/service"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/stretchr/testify/require"
)

func TestDetectorPolicyPreservesIndependentResults(t *testing.T) {
	var released atomic.Int32
	entry := releasingEntry{data: []byte("synthetic input"), size: 15, released: &released}
	parseErr := errors.New("synthetic parse error")
	want := []model.Detection{{Source: "pem"}}
	detectors := []service.Detector{
		policyDetector{name: model.DetectorX509, err: parseErr},
		policyDetector{name: model.DetectorPEM, detections: want},
		policyDetector{name: model.DetectorLeaks, err: errors.New("disabled detector ran")},
	}
	var executions []service.DetectorExecution
	scanner := service.New(1, stats.New(t.Name()), detectors).WithDetectorPolicy(service.DetectorPolicy{
		Source: "filesystem[0]", Explicit: true, Requested: []model.DetectorName{model.DetectorX509, model.DetectorPEM},
		Observe: func(execution service.DetectorExecution) { executions = append(executions, execution) },
	})
	for result, err := range scanner.Do(t.Context(), func(yield func(model.Entry, error) bool) { yield(entry, nil) }) {
		require.Equal(t, want, result)
		require.EqualError(t, err, parseErr.Error())
	}
	require.Equal(t, []service.DetectorExecution{
		{Source: "filesystem[0]", Detector: model.DetectorX509, Explicit: true, Requested: true, Enabled: true, Executed: true},
		{Source: "filesystem[0]", Detector: model.DetectorPEM, Explicit: true, Requested: true, Enabled: true, Executed: true, Findings: new(1)},
		{Source: "filesystem[0]", Detector: model.DetectorLeaks, Explicit: true, SkipReason: service.DetectorSkipDisabled},
	}, executions)
}

func TestDetectorPolicySkipsByteInputWhenSelectionIsEmpty(t *testing.T) {
	var released atomic.Int32
	entry := unopenedPolicyEntry{releasingEntry{released: &released}}
	var executions []service.DetectorExecution
	scanner := service.New(1, stats.New(t.Name()), nil).WithDetectorPolicy(service.DetectorPolicy{
		Source: "filesystem[0]", Explicit: true, TrackTLSConfig: true,
		Observe: func(execution service.DetectorExecution) { executions = append(executions, execution) },
	}).WithEntryDetector(func(context.Context, model.Entry) []model.Detection { return nil })
	for result, err := range scanner.Do(t.Context(), func(yield func(model.Entry, error) bool) { yield(entry, nil) }) {
		require.NoError(t, err)
		require.Empty(t, result)
	}
	require.Equal(t, []service.DetectorExecution{
		{Source: "filesystem[0]", Detector: model.DetectorTLSConfig, Explicit: true, Requested: true, Enabled: true, Executed: true, Findings: new(0)},
		{Source: "filesystem[0]", Detector: model.DetectorX509, Explicit: true, SkipReason: service.DetectorSkipDisabled},
		{Source: "filesystem[0]", Detector: model.DetectorPEM, Explicit: true, SkipReason: service.DetectorSkipDisabled},
		{Source: "filesystem[0]", Detector: model.DetectorLeaks, Explicit: true, SkipReason: service.DetectorSkipDisabled},
	}, executions)
}

type policyDetector struct {
	name       model.DetectorName
	detections []model.Detection
	err        error
}

func (d policyDetector) Name() model.DetectorName { return d.name }

func (d policyDetector) Detect(context.Context, []byte, string) ([]model.Detection, error) {
	return d.detections, d.err
}

type unopenedPolicyEntry struct{ releasingEntry }

func (unopenedPolicyEntry) Open() (io.ReadCloser, error) {
	return nil, errors.New("content opened for an empty detector selection")
}
