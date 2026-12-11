package bundledopenssl

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExtractKeepsEachHelperPrivate(t *testing.T) {
	binary := []byte("helper")
	license := []byte("license")
	first, cleanupFirst, err := extract(binary, license)
	require.NoError(t, err)
	t.Cleanup(cleanupFirst)
	second, cleanupSecond, err := extract(binary, license)
	require.NoError(t, err)
	t.Cleanup(cleanupSecond)

	firstDir := filepath.Dir(first)
	require.NotEqual(t, firstDir, filepath.Dir(second))
	contents, err := os.ReadFile(first)
	require.NoError(t, err)
	require.Equal(t, binary, contents)
	contents, err = os.ReadFile(filepath.Join(firstDir, "LICENSE-OpenSSL.txt"))
	require.NoError(t, err)
	require.Equal(t, license, contents)
	if runtime.GOOS == "windows" {
		require.Equal(t, ".exe", filepath.Ext(first))
	} else {
		info, err := os.Stat(first)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o700), info.Mode().Perm())
		info, err = os.Stat(firstDir)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o700), info.Mode().Perm())
	}
	cleanupFirst()
	_, err = os.Stat(firstDir)
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = os.Stat(second)
	require.NoError(t, err)
}

func TestExtractRequiresEmbeddedHelper(t *testing.T) {
	if Available() {
		t.Skip("this build contains an OpenSSL helper")
	}
	path, cleanup, err := Extract()
	require.Error(t, err)
	require.Empty(t, path)
	require.Nil(t, cleanup)
}

func TestExtractReportsUnavailableTemporaryDirectory(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	t.Setenv("TMPDIR", missing)
	t.Setenv("TEMP", missing)
	t.Setenv("TMP", missing)
	// Windows resolves the temporary directory from SystemTemp for SYSTEM processes.
	t.Setenv("SystemTemp", missing)

	path, cleanup, err := extract([]byte("helper"), []byte("license"))
	require.ErrorContains(t, err, "create OpenSSL helper directory")
	require.Empty(t, path)
	require.Nil(t, cleanup)
}
