package model_test

import (
	"strings"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

func TestLoadSourceID(t *testing.T) {
	t.Setenv("CBOM_TEST_SOURCE", "a-preexisting-value")
	cfg, err := model.LoadScanConfig(strings.NewReader("cbom: {source_id: host-id_1.prod}\n"))
	require.NoError(t, err)
	require.Equal(t, model.SourceID("host-id_1.prod"), cfg.CBOM.SourceID)

	for _, value := range []string{"'${CBOM_TEST_SOURCE}'", "'https://host/path'", "[]", strings.Repeat("a", 129)} {
		_, err := model.LoadScanConfig(strings.NewReader("cbom: {source_id: " + value + "}\n"))
		require.ErrorContains(t, err, "cbom.source_id")
		require.NotContains(t, err.Error(), value)
		require.NotContains(t, err.Error(), "a-preexisting-value")
	}
}
