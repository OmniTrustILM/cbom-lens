package tlsprobe

import (
	"context"
	"crypto/tls"
	"errors"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	aes128        = "TLS_AES_128_GCM_SHA256"
	aes256        = "TLS_AES_256_GCM_SHA384"
	rsa256        = "rsa_pss_rsae_sha256"
	mlkem         = "X25519MLKEM768"
	x25519        = "x25519"
	p256          = "secp256r1"
	p384          = "secp384r1"
	ecdsa256      = "ecdsa_secp256r1_sha256"
	ecdheECDSA    = "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
	ecdheECDSASSL = "ECDHE-ECDSA-AES128-GCM-SHA256"
)

func TestScanTLS13Capabilities(t *testing.T) {
	const endpoint = "[2001:db8::1]:4433"
	for _, tc := range []struct {
		name   string
		groups []string
		scheme string
	}{
		{"hybrid only", []string{mlkem}, "mldsa65"},
		{"hybrid and classical", []string{mlkem, x25519}, rsa256},
		{"classical only", []string{x25519}, rsa256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := testRunner(t, func(args []string) ([]byte, int, error) {
				require.Equal(t, endpoint, argValue(args, "-connect"))
				require.Contains(t, args, "-tls1_3")
				if !slices.Contains(strings.Split(argValue(args, "-ciphersuites"), ":"), aes128) {
					return rejectedHandshake()
				}
				groups := strings.Split(argValue(args, "-groups"), ":")
				schemes := strings.Split(argValue(args, "-sigalgs"), ":")
				for _, group := range tc.groups {
					if slices.Contains(groups, group) && slices.Contains(schemes, tc.scheme) {
						return tls13Handshake(aes128, group, tc.scheme)
					}
				}
				return rejectedHandshake()
			})
			probe, err := newProber(t.Context(), run)
			require.NoError(t, err)
			got, err := probe.Scan(t.Context(), netip.MustParseAddrPort(endpoint), tls.VersionTLS13, nil)
			require.NoError(t, err)
			require.Equal(t, []Suite{{Name: aes128, TLSGroups: tc.groups, TLSSignatureSchemes: []string{tc.scheme}}}, got)
		})
	}
}

func TestScanFailsClosedWhenNextSuiteCannotBeVerified(t *testing.T) {
	run := testRunner(t, func(args []string) ([]byte, int, error) {
		if argValue(args, "-ciphersuites") == aes256 {
			return nil, 0, context.DeadlineExceeded
		}
		if !slices.Contains(strings.Split(argValue(args, "-groups"), ":"), mlkem) || argValue(args, "-sigalgs") == "mldsa65" {
			return rejectedHandshake()
		}
		return tls13Handshake(aes128, mlkem, rsa256)
	})
	probe, err := newProber(t.Context(), run)
	require.NoError(t, err)
	got, err := probe.Scan(t.Context(), netip.MustParseAddrPort("[::1]:4433"), tls.VersionTLS13, []string{aes128, aes256})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Nil(t, got)
}

func TestScanTLS13AllowsSlowWindowsProbeSets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		probe := slowTLS13Prober(t)
		got, err := probe.Scan(t.Context(), netip.MustParseAddrPort("127.0.0.1:4433"), tls.VersionTLS13, []string{aes128, aes256})
		if runtime.GOOS != "windows" {
			require.ErrorIs(t, err, context.DeadlineExceeded)
			require.Nil(t, got)
			return
		}
		require.NoError(t, err)
		require.Equal(t, []Suite{
			{Name: aes128, TLSGroups: []string{x25519}, TLSSignatureSchemes: []string{rsa256}},
			{Name: aes256, TLSGroups: []string{x25519}, TLSSignatureSchemes: []string{rsa256}},
		}, got)
	})
}

func TestScanTLS13SlowProbeSetsHonorCallerDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		probe := slowTLS13Prober(t)
		deadline := 25 * time.Second
		if runtime.GOOS == "windows" {
			deadline = 35 * time.Second
		}
		ctx, cancel := context.WithTimeout(t.Context(), deadline)
		defer cancel()
		got, err := probe.Scan(ctx, netip.MustParseAddrPort("127.0.0.1:4433"), tls.VersionTLS13, []string{aes128, aes256})
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.ErrorIs(t, ctx.Err(), context.DeadlineExceeded)
		require.Nil(t, got)
	})
}

func TestScanTLS12DoesNotTreatDHBitLengthAsAGroup(t *testing.T) {
	const suite = "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"
	const short = "DHE-RSA-AES128-GCM-SHA256"
	run := testRunner(t, func(args []string) ([]byte, int, error) {
		require.Contains(t, args, "-tls1_2")
		require.Contains(t, argValue(args, "-cipher"), short)
		return []byte("CONNECTION ESTABLISHED\nProtocol version: TLSv1.2\nCiphersuite: " + short + "\nSignature type: " + rsa256 + "\nPeer Temp Key: DH, 2048 bits\n"), 0, nil
	})
	probe, err := newProber(t.Context(), run)
	require.NoError(t, err)
	got, err := probe.Scan(t.Context(), netip.MustParseAddrPort("[::1]:4433"), tls.VersionTLS12, []string{suite})
	require.NoError(t, err)
	require.Equal(t, []Suite{{Name: suite, TLSSignatureSchemes: []string{rsa256}}}, got)
}

func TestScanTLS12ECDSACertificateGroup(t *testing.T) {
	for _, tc := range []struct {
		name            string
		want            []string
		serverPreferred string
		wantKex         string
	}{
		{"x25519 accepted with the certificate curve", []string{p256, x25519}, "", p256},
		{"only the supporting curve negotiated", []string{p256}, "", p256},
		{"server prefers a separate auxiliary exchange curve", []string{p384, x25519}, p384, p384},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := testRunner(t, func(args []string) ([]byte, int, error) {
				offered := strings.Split(argValue(args, "-groups"), ":")
				if !slices.Contains(offered, p256) {
					return rejectedHandshake()
				}
				var key string
				switch {
				case tc.serverPreferred == p384 && slices.Contains(offered, p384):
					key = "ECDH, secp384r1, 384 bits"
				case slices.Contains(offered, x25519) && slices.Contains(tc.want, x25519) && (offered[0] == x25519 || tc.serverPreferred == p384):
					key = "X25519, 253 bits"
				case slices.Contains(tc.want, p256):
					key = "ECDH, prime256v1, 256 bits"
				default:
					return rejectedHandshake()
				}
				return []byte("CONNECTION ESTABLISHED\nProtocol version: TLSv1.2\nCiphersuite: " + ecdheECDSASSL +
					"\nSignature type: " + ecdsa256 + "\nPeer Temp Key: " + key + "\n"), 0, nil
			})
			probe, err := newProber(t.Context(), run)
			require.NoError(t, err)
			got, err := probe.Scan(t.Context(), netip.MustParseAddrPort("[::1]:4433"), tls.VersionTLS12, []string{ecdheECDSA})
			require.NoError(t, err)
			require.Equal(t, []Suite{{Name: ecdheECDSA, KexInfo: tc.wantKex, TLSGroups: tc.want, TLSSignatureSchemes: []string{ecdsa256}}}, got)
		})
	}
}

func TestScanTLS13VerifiesFFDHEWithASingleGroupOffer(t *testing.T) {
	run := testRunner(t, func(args []string) ([]byte, int, error) {
		groups := strings.Split(argValue(args, "-groups"), ":")
		if !slices.Contains(groups, "ffdhe2048") || argValue(args, "-sigalgs") == "mldsa65" {
			return rejectedHandshake()
		}
		return []byte("CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nCiphersuite: " + aes128 +
			"\nSignature type: " + rsa256 + "\nPeer Temp Key: DH, 2048 bits\n"), 0, nil
	})
	probe, err := newProber(t.Context(), run)
	require.NoError(t, err)
	got, err := probe.Scan(t.Context(), netip.MustParseAddrPort("[::1]:4433"), tls.VersionTLS13, []string{aes128})
	require.NoError(t, err)
	require.Equal(t, []Suite{{Name: aes128, TLSGroups: []string{"ffdhe2048"}, TLSSignatureSchemes: []string{rsa256}}}, got)
}

func TestScanDoesNotReportWrongNegotiatedParameters(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func([]string) ([]byte, int, error)
	}{
		{"wrong suite", func([]string) ([]byte, int, error) { return tls13Handshake(aes256, x25519, rsa256) }},
		{"mismatched group", func([]string) ([]byte, int, error) { return tls13Handshake(aes128, x25519, rsa256) }},
		{"local error", func([]string) ([]byte, int, error) { return []byte("no suitable groups"), 1, nil }},
		{"process error", func([]string) ([]byte, int, error) { return nil, 0, errors.New("cannot start") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probe, err := newProber(t.Context(), testRunner(t, tc.run))
			require.NoError(t, err)
			got, err := probe.Scan(t.Context(), netip.MustParseAddrPort("[::1]:4433"), tls.VersionTLS13, []string{aes128})
			require.Error(t, err)
			require.Nil(t, got)
		})
	}
}

func TestScanParametersRunsIndependentOffersConcurrently(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	var started atomic.Int32
	overlapping := make(chan struct{})
	probe := Prober{run: func(ctx context.Context, args ...string) ([]byte, int, error) {
		if started.Add(1) == 2 {
			close(overlapping)
		}
		select {
		case <-overlapping:
			return tls13Handshake(aes128, argValue(args, "-groups"), rsa256)
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		}
	}}
	profile := profile{name: "TLSv1.3", option: tls13Option, groups: []string{p384, x25519, p256}, schemes: []string{rsa256}}
	got, err := probe.scanParameters(ctx, netip.MustParseAddrPort("127.0.0.1:4433"), profile, cipher{openssl: aes128}, x25519, true)
	require.NoError(t, err)
	require.Equal(t, []string{p256, p384, x25519}, got)
	require.EqualValues(t, 2, started.Load())
}

func TestScanParametersWaitsForSiblingOnFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	siblingStarted := make(chan struct{})
	siblingExited := make(chan struct{})
	failure := errors.New("unverified TLS parameter")
	probe := Prober{run: func(ctx context.Context, args ...string) ([]byte, int, error) {
		if argValue(args, "-groups") == p256 {
			close(siblingStarted)
			defer close(siblingExited)
			<-ctx.Done()
			return nil, 0, ctx.Err()
		}
		select {
		case <-siblingStarted:
			return nil, 0, failure
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		}
	}}
	profile := profile{name: "TLSv1.3", option: tls13Option, groups: []string{p256, p384}, schemes: []string{rsa256}}
	got, err := probe.scanParameters(ctx, netip.MustParseAddrPort("127.0.0.1:4433"), profile, cipher{openssl: aes128}, "", true)
	require.ErrorIs(t, err, failure)
	require.Nil(t, got)
	select {
	case <-siblingExited:
	default:
		t.Fatal("an in-flight attempt survived scan failure")
	}
}

func slowTLS13Prober(t *testing.T) *Prober {
	t.Helper()
	run := testRunner(t, func(args []string) ([]byte, int, error) {
		if !slices.Contains(strings.Split(argValue(args, "-groups"), ":"), x25519) ||
			!slices.Contains(strings.Split(argValue(args, "-sigalgs"), ":"), rsa256) {
			return rejectedHandshake()
		}
		suite, _, _ := strings.Cut(argValue(args, "-ciphersuites"), ":")
		return tls13Handshake(suite, x25519, rsa256)
	})
	probe, err := newProber(t.Context(), func(ctx context.Context, args ...string) ([]byte, int, error) {
		if args[0] != "s_client" {
			return run(ctx, args...)
		}
		select {
		case <-time.After(7 * time.Second):
			return run(ctx, args...)
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		}
	})
	require.NoError(t, err)
	return probe
}

func testRunner(t *testing.T, handshake func([]string) ([]byte, int, error)) commandRunner {
	t.Helper()
	return func(_ context.Context, args ...string) ([]byte, int, error) {
		switch args[0] {
		case "s_client":
			return handshake(args)
		case "ciphers":
			if slices.Contains(args, "-tls1_3") {
				return []byte(aes128 + " - " + aes128 + " TLSv1.3\n" + aes256 + " - " + aes256 + " TLSv1.3\n"), 0, nil
			}
			return []byte("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 - DHE-RSA-AES128-GCM-SHA256 TLSv1.2 Kx=DH Au=RSA\n" +
				ecdheECDSA + " - " + ecdheECDSASSL + " TLSv1.2 Kx=ECDH Au=ECDSA\n"), 0, nil
		case "list":
			if slices.Contains(args, "-tls-groups") {
				if slices.Contains(args, "-tls1_3") {
					return []byte(x25519 + ":" + mlkem + ":ffdhe2048:ffdhe3072\n"), 0, nil
				}
				return []byte(x25519 + ":" + p256 + ":" + p384 + ":ffdhe2048\n"), 0, nil
			}
			if slices.Contains(args, "-tls1_3") {
				return []byte(rsa256 + ":mldsa65\n"), 0, nil
			}
			return []byte(rsa256 + ":" + ecdsa256 + "\n"), 0, nil
		default:
			t.Fatalf("unknown command: %s", args[0])
			return nil, 0, nil
		}
	}
}

func tls13Handshake(suite, group, scheme string) ([]byte, int, error) {
	summary := "CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nCiphersuite: " + suite + "\nSignature type: " + scheme + "\n"
	if group == x25519 {
		summary += "Peer Temp Key: X25519, 253 bits\n"
	} else {
		summary += "Negotiated TLS1.3 group: " + group + "\n"
	}
	return []byte(summary), 0, nil
}

func rejectedHandshake() ([]byte, int, error) {
	return []byte("error:0A000410:SSL routines:ssl_read_bytes:sslv3 alert handshake failure\nSSL alert number 40\n"), 1, nil
}

func argValue(args []string, name string) string {
	if n := slices.Index(args, name); n >= 0 && n+1 < len(args) {
		return args[n+1]
	}
	return ""
}
