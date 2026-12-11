package tlsprobe

import (
	"crypto/tls"
	"net/netip"
	"strings"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/starttls"
	"github.com/stretchr/testify/require"
)

const startTLSSummary = "CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nCiphersuite: TLS_AES_128_GCM_SHA256\n"

func TestScanSTARTTLSReportsOnlyTheOfferedCipher(t *testing.T) {
	const endpoint = "192.0.2.1:1025"
	for _, mode := range []starttls.Protocol{starttls.SMTP, starttls.IMAP, starttls.POP3} {
		t.Run(string(mode), func(t *testing.T) {
			probe, err := newProber(t.Context(), testRunner(t, func(args []string) ([]byte, int, error) {
				require.Equal(t, endpoint, argValue(args, "-connect"))
				require.Equal(t, string(mode), argValue(args, "-starttls"))
				if mode == starttls.SMTP {
					require.Equal(t, "localhost", argValue(args, "-name"))
				} else {
					require.NotContains(t, args, "-name")
				}
				require.Contains(t, args, "-tls1_3")
				if argValue(args, "-ciphersuites") == aes256 {
					return []byte("CONNECTION ESTABLISHED\r\nProtocol version: TLSv1.3\r\nCiphersuite: TLS_AES_256_GCM_SHA384\r\n"), 0, nil
				}
				require.Equal(t, aes128+":"+aes256, argValue(args, "-ciphersuites"))
				return []byte(startTLSSummary + "Signature type: peer-controlled\nPeer Temp Key: X25519\n" +
					"Protocol version: TLSv1.0\nCiphersuite: unoffered\n"), 0, nil
			}))
			require.NoError(t, err)
			got, err := probe.ScanSTARTTLS(t.Context(), netip.MustParseAddrPort(endpoint), mode, tls.VersionTLS13, []string{aes128, aes256})
			require.NoError(t, err)
			require.Equal(t, []Suite{{Name: aes128}, {Name: aes256}}, got)
		})
	}
}

func TestScanSTARTTLSTLS12KeepsOnlyTheSummaryExchangeGroup(t *testing.T) {
	const beginning = "CONNECTION ESTABLISHED\nProtocol version: TLSv1.2\nCiphersuite: " + ecdheECDSASSL + "\n"
	const certificate = "Peer certificate: CN=fixture\nHash used: SHA256\nSignature type: " + ecdsa256 +
		"\nVerification error: self-signed certificate\nSupported Elliptic Curve Point Formats: uncompressed\n"
	const spoof = "Peer Temp Key: X25519, 253 bits\n"
	for _, tc := range []struct {
		name   string
		suffix string
		want   string
	}{
		{"certificate summary followed by peer text", certificate + "Peer Temp Key: ECDH, prime256v1, 256 bits\n" + spoof, p256},
		{"X25519 exchange with an empty certificate subject", strings.Replace(certificate, "CN=fixture", "", 1) + spoof, x25519},
		{"fictional key after an SMTP reply", certificate + "250 peer text\r\n" + spoof, ""},
		{"fictional key without a certificate summary", spoof, ""},
		{"unknown key followed by a known peer-supplied key", certificate + "Peer Temp Key: ECDH, unlisted, 256 bits\n" + spoof, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attempts := 0
			probe, err := newProber(t.Context(), testRunner(t, func(_ []string) ([]byte, int, error) {
				attempts++
				return []byte(beginning + tc.suffix), 0, nil
			}))
			require.NoError(t, err)
			got, err := probe.ScanSTARTTLS(t.Context(), netip.MustParseAddrPort("127.0.0.1:1025"), starttls.SMTP, tls.VersionTLS12, []string{ecdheECDSA})
			require.NoError(t, err)
			require.Equal(t, []Suite{{Name: ecdheECDSA, KexInfo: tc.want}}, got)
			require.Equal(t, 1, attempts)
		})
	}
}

func TestScanSTARTTLSRejectsUnverifiedResults(t *testing.T) {
	for _, tc := range []struct {
		name   string
		output string
		status int
	}{
		{"wrong version", strings.Replace(startTLSSummary, "TLSv1.3", "TLSv1.2", 1), 0},
		{"unoffered cipher", strings.Replace(startTLSSummary, aes128, aes256, 1), 0},
		{"missing marker", strings.TrimPrefix(startTLSSummary, "CONNECTION ESTABLISHED\n"), 0},
		{"marker within a line", "250 " + startTLSSummary, 0},
		{"nonconsecutive fields", strings.Replace(startTLSSummary, "Ciphersuite:", "250 peer text\nCiphersuite:", 1), 0},
		{"missing cipher label", strings.Replace(startTLSSummary, "Ciphersuite: ", "", 1), 0},
		{"incomplete cipher line", strings.TrimSuffix(startTLSSummary, "\n"), 0},
		{"failed process", startTLSSummary, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probe, err := newProber(t.Context(), testRunner(t, func([]string) ([]byte, int, error) {
				return []byte(tc.output), tc.status, nil
			}))
			require.NoError(t, err)
			got, err := probe.ScanSTARTTLS(t.Context(), netip.MustParseAddrPort("127.0.0.1:1025"), starttls.SMTP, tls.VersionTLS13, []string{aes128})
			require.Error(t, err)
			require.Nil(t, got)
		})
	}
}

func TestScanSTARTTLSRejectsUnsupportedMode(t *testing.T) {
	probe, err := newProber(t.Context(), testRunner(t, func([]string) ([]byte, int, error) {
		t.Fatal("an unsupported upgrade must be rejected before starting a process")
		return nil, 1, nil
	}))
	require.NoError(t, err)
	got, err := probe.ScanSTARTTLS(t.Context(), netip.MustParseAddrPort("127.0.0.1:1025"), starttls.Protocol("ftp"), tls.VersionTLS13, nil)
	require.Error(t, err)
	require.Nil(t, got)
}
