package tlsconfig

import (
	"archive/zip"
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/OmniTrustILM/cbom-lens/internal/walk"

	"github.com/stretchr/testify/require"
)

const configSelector = "openssl_conf=init\n[init]\nssl_conf=profiles\n[profiles]\nsite=selected\n[selected]\n"

func TestDiscoverEntry(t *testing.T) {
	parent := t.TempDir()
	t.Chdir(parent)
	dir := filepath.Join(parent, "scan")
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "sub"), 0o700))
	writeInput(t, dir, "sub/selected.cnf", configSelector+".include settings.chunk\n")
	writeInput(t, dir, "settings.chunk", "MinProtocol=TLSv1.2\n")
	writeInput(t, dir, "UPPER.CoNF", configSelector+"MaxProtocol=None\n")
	writeInput(t, dir, "ignored.txt", configSelector+"MaxProtocol=None\n")
	writeInput(t, dir, "unrelated.conf", "openssl_conf=init\n[init]\nother=enabled\n[other]\nssl_conf=profiles\n")
	writeInput(t, dir, "missing-registry.cnf", "openssl_conf=init\n[init]\nssl_conf=profiles\n")

	root, err := os.OpenRoot("scan")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, root.Close()) })
	counter := stats.New(t.Name())
	got := make(map[string]configuration)
	for entry, err := range walk.Roots(t.Context(), counter, root) {
		require.NoError(t, err)
		config, ok, err := discoverEntry(t.Context(), entry)
		require.NoError(t, err)
		if ok {
			got[config.entry] = config
		}
	}
	require.Len(t, got, 3)
	selected := got["sub/selected.cnf"]
	require.Equal(t, dir, selected.root)
	require.Equal(t, "filesystem://"+filepath.Join("scan", "sub", "selected.cnf"), selected.location)
	require.Len(t, selected.result.Profiles, 1)
	require.Len(t, selected.result.Profiles[0].Configured, 1)
	require.Equal(t, Position{File: "settings.chunk", Section: "selected", Line: 1}, selected.result.Profiles[0].Configured[0].Source)
	require.Contains(t, got, "UPPER.CoNF")
	require.True(t, got["missing-registry.cnf"].result.Incomplete)
	require.Empty(t, got["missing-registry.cnf"].result.Profiles)
}

func TestDiscoverEntry_RejectsGenericFilesystemsAndArchiveMembers(t *testing.T) {
	dir := t.TempDir()
	writeInput(t, dir, "direct.cnf", configSelector)
	var archive bytes.Buffer
	writer := zip.NewWriter(&archive)
	member, err := writer.Create("archive.cnf")
	require.NoError(t, err)
	_, err = member.Write([]byte(configSelector))
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	require.NoError(t, os.WriteFile(filepath.Join(dir, "sample.zip"), archive.Bytes(), 0o600))

	counter := stats.New(t.Name())
	var locations []string
	for entry, err := range walk.FS(t.Context(), counter, os.DirFS(dir), dir, walk.WithZIPGlobs([]string{"*.cnf"}, nil)) {
		require.NoError(t, err)
		require.Empty(t, DetectEntry(t.Context(), entry))
		locations = append(locations, entry.Location())
	}
	require.ElementsMatch(t, []string{
		"filesystem://" + filepath.Join(dir, "direct.cnf"),
		"filesystem://" + filepath.Join(dir, "sample.zip") + "!/archive.cnf",
	}, locations)
}

func TestDiscoverEntry_SymlinkDiscoveryAndIncludeEscape(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "scan")
	require.NoError(t, os.Mkdir(dir, 0o700))
	writeInput(t, parent, "outside", "MinProtocol=TLSv1.3\n")
	writeInput(t, dir, "entry.cnf", configSelector+".include outside-link\nMinProtocol=TLSv1.2\n")
	if err := os.Symlink("../outside", filepath.Join(dir, "outside-link")); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	require.NoError(t, os.Symlink("entry.cnf", filepath.Join(dir, "alias.cnf")))

	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, root.Close()) })
	counter := stats.New(t.Name())
	var entries []string
	for entry, err := range walk.Roots(t.Context(), counter, root) {
		require.NoError(t, err)
		config, ok, err := discoverEntry(t.Context(), entry)
		require.NoError(t, err)
		require.True(t, ok)
		entries = append(entries, config.entry)
		require.True(t, config.result.Incomplete)
		require.Equal(t, []Issue{{Code: IncludeUnavailable, Source: Position{
			File: "entry.cnf", Section: "selected", Line: 7,
		}}}, config.result.Issues)
	}
	require.Equal(t, []string{"entry.cnf"}, entries)
}

func TestDiscoverEntry_FatalErrorsUseStableCodes(t *testing.T) {
	dir := t.TempDir()
	writeInput(t, dir, "entry.cnf", configSelector+strings.Repeat("x", maxFileBytes))
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	counter := stats.New(t.Name())
	var candidate model.Entry
	for entry, err := range walk.Roots(t.Context(), counter, root) {
		require.NoError(t, err)
		candidate = entry
	}
	require.NotNil(t, candidate)

	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	require.Empty(t, DetectEntry(t.Context(), candidate))
	require.Contains(t, logs.String(), "code=input-limit")
	require.NotContains(t, logs.String(), strings.Repeat("x", 80))

	require.NoError(t, root.Close())
	logs.Reset()
	require.Empty(t, DetectEntry(t.Context(), candidate))
	require.Contains(t, logs.String(), "code=entry-unavailable")
}
