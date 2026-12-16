package x509_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	czX509 "github.com/OmniTrustILM/cbom-lens/internal/scanner/x509"
	"github.com/stretchr/testify/require"
)

func TestScannerJavaTrustStores(t *testing.T) {
	t.Parallel()

	// Java keytool exported the same DER from the sole trusted entry in both stores.
	const fingerprint = "692b5634a2da898028ae0062bfe4c31c0d20b1171e73a15c40820e4afd16dd81"
	for _, store := range []struct {
		file, source, magic string
	}{
		{"trust.jks", "JKS", "feedfeed"},
		{"trust.jceks", "JCEKS", "cececece"},
	} {
		t.Run(store.source, func(t *testing.T) {
			data := readJavaTrustStore(t, store.file)
			require.Equal(t, store.magic, hex.EncodeToString(data[:4]))
			path := filepath.Join(t.TempDir(), store.file)

			hits, err := (czX509.Scanner{}).Scan(t.Context(), data, path)
			require.NoError(t, err)
			require.Len(t, hits, 1)
			hit := hits[0]
			digest := sha256.Sum256(hit.Cert.Raw)
			require.Equal(t, fingerprint, hex.EncodeToString(digest[:]))
			require.Equal(t, path, hit.Location)
			require.Equal(t, store.source, hit.Source)
			require.Equal(t, "corpus", hit.Member)
		})
	}
}

func TestScannerTruncatedJavaTrustStores(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"trust.jks", "trust.jceks"} {
		t.Run(name, func(t *testing.T) {
			data := readJavaTrustStore(t, name)
			hits, err := (czX509.Scanner{}).Scan(t.Context(), data[:12], name)
			require.Error(t, err)
			require.Empty(t, hits)
		})
	}
}

func TestScannerRejectsTamperedJavaTrustStore(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"trust.jks", "trust.jceks"} {
		t.Run(name, func(t *testing.T) {
			data := readJavaTrustStore(t, name)
			data[len(data)-1] ^= 0x01
			hits, err := (czX509.Scanner{}).Scan(t.Context(), data, name)
			require.ErrorContains(t, err, "cannot read Java keystore")
			require.Empty(t, hits)
		})
	}
}

func readJavaTrustStore(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "testing", "jks", "testdata", name))
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(data), 12)
	return data
}
