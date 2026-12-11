//go:build bundledopenssl

package bundledopenssl

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBundledOpenSSL(t *testing.T) {
	require.True(t, Available())
	path, cleanup, err := Extract()
	require.NoError(t, err)
	t.Cleanup(cleanup)

	for _, query := range []struct {
		args []string
		want string
	}{
		{[]string{"version"}, "OpenSSL 4.1.1"},
		{[]string{"list", "-tls1_2", "-tls-groups"}, "secp224r1"},
		{[]string{"list", "-tls1_3", "-tls-groups"}, "X25519MLKEM768"},
		{[]string{"list", "-tls1_3", "-tls-signature-algorithms"}, "mldsa65"},
	} {
		cmd := exec.CommandContext(t.Context(), path, query.args...)
		cmd.Env = []string{
			"PATH=",
			"OPENSSL_CONF=" + os.DevNull,
			"OPENSSL_MODULES=" + filepath.Join(filepath.Dir(path), "missing-modules"),
		}
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
		require.Contains(t, string(out), query.want)
	}
}
