package service

import (
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"

	"github.com/stretchr/testify/require"
)

func TestJobUsesSubjectOverrideForOneRun(t *testing.T) {
	configured := &model.BOMSubject{Type: "application", Name: "configured-app"}
	declared := &model.BOMSubject{Type: "library", Name: "temporary-library", Version: "3.2"}
	job, err := NewJob(t.Name(), false, model.Scan{CBOM: model.CBOM{Subject: configured}}, nil)
	require.NoError(t, err)
	t.Cleanup(job.Close)

	for _, subject := range []*model.BOMSubject{declared, nil} {
		job.ConfigOverride(model.Scan{CBOM: model.CBOM{Subject: subject}})
		job.Start()
		require.Equal(t, subject, (<-job.start).CBOM.Subject)

		job.Start()
		require.Equal(t, configured, (<-job.start).CBOM.Subject)
	}
}
