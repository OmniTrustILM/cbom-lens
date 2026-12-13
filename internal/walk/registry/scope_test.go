package registry_test

import (
	"errors"
	"io/fs"
	"maps"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/OmniTrustILM/cbom-lens/internal/walk/registry"
	"github.com/OmniTrustILM/cbom-lens/internal/walk/registry/mock"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestRegistryScopesObserveEntriesAndSizeLimits(t *testing.T) {
	cfg := model.Registry{
		Enabled: true, WOW64: true, MaxValueSize: 4,
		Paths:   []model.RegistryPath{{Hive: "HKLM", Key: "private-root"}, {Hive: "HKCU", Key: "private-empty"}},
		Exclude: model.RegistryFilter{Values: []string{"filtered"}},
	}
	ctrl := gomock.NewController(t)
	open := func(hive, _ string, access uint32) (registry.RegistryKey, error) {
		if hive == "HKLM" && access == 0x32 {
			return nil, fs.ErrPermission
		}
		key := mock.NewMockRegistryKey(ctrl)
		key.EXPECT().Close().Return(nil)
		key.EXPECT().ReadSubKeyNames().Return(nil, nil)
		if hive == "HKCU" {
			key.EXPECT().ReadValueNames().Return([]string{"oversized-qword"}, nil)
			key.EXPECT().ReadValueSize("oversized-qword").Return(int64(8), nil)
			key.EXPECT().ReadValueType("oversized-qword").Return(uint32(11), nil) // REG_QWORD
			return key, nil
		}
		key.EXPECT().ReadValueNames().Return([]string{"eligible", "oversize", "converted", "unreadable-type", "filtered"}, nil)
		key.EXPECT().ReadValueSize("eligible").Return(int64(2), nil)
		key.EXPECT().ReadValueType("eligible").Return(uint32(3), nil)
		key.EXPECT().ReadBinaryValue("eligible").Return([]byte{1, 2}, nil)
		key.EXPECT().ReadValueSize("oversize").Return(int64(10), nil)
		key.EXPECT().ReadValueType("oversize").Return(uint32(3), nil) // REG_BINARY
		key.EXPECT().ReadValueSize("unreadable-type").Return(int64(12), nil)
		key.EXPECT().ReadValueType("unreadable-type").Return(uint32(0), errors.New("private metadata error"))
		key.EXPECT().ReadValueSize("converted").Return(int64(4), nil)
		key.EXPECT().ReadValueType("converted").Return(uint32(1), nil)
		key.EXPECT().ReadStringValue("converted").Return("𐍈z", nil)
		return key, nil
	}

	type evidence struct {
		entries int
		skips   []stats.CoverageReason
		failed  bool
	}
	var observed []evidence
	counter := stats.New(t.Name())
	for scope, err := range registry.WalkScopes(t.Context(), counter, cfg, registry.SelectViews(cfg, 0x64, 0x32), open) {
		require.NoError(t, err)
		var evidence evidence
		for entry, err := range scope(func(reason stats.CoverageReason) {
			evidence.skips = append(evidence.skips, reason)
		}) {
			if err != nil {
				require.ErrorIs(t, err, fs.ErrPermission)
				evidence.failed = true
			} else {
				require.NotNil(t, entry)
				evidence.entries++
			}
		}
		observed = append(observed, evidence)
	}
	require.Equal(t, []evidence{
		{entries: 1, skips: []stats.CoverageReason{stats.ReasonSizeLimit, stats.ReasonSizeLimit, stats.ReasonReadError}},
		{failed: true}, {}, {},
	}, observed)
	counts := maps.Collect(counter.Stats())
	require.Equal(t, "4", counts[t.Name()+"_sources_total"])
	require.Equal(t, "1", counts[t.Name()+"_sources_errors"])
	require.Equal(t, "1", counts[t.Name()+"_files_total"])
	require.Equal(t, "0", counts[t.Name()+"_files_errors"])
	require.Equal(t, "0", counts[t.Name()+"_files_excluded"])
}
