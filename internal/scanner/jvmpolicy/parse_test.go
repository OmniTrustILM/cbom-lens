package jvmpolicy

import (
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
)

func TestInstallationRoot(t *testing.T) {
	for name, want := range map[string]string{
		"conf/security/java.security":                   ".",
		"/lib/security/java.security":                   "/",
		"opt/java-21/conf/security/java.security":       "opt/java-21",
		"/usr/java/jdk8/jre/lib/security/java.security": "/usr/java/jdk8/jre",
		"java.security":                                 "",
		"conf/security/more/java.security":              "",
		"etc/java-21/security/java.security":            "",
		"../conf/security/java.security":                "",
		"jdk/../conf/security/java.security":            "",
		`jdk\conf\security\java.security`:               "",
		"opt/lib/security/Java.Security":                "",
		"opt/conf/security/java.security.bak":           "",
	} {
		got, ok := InstallationRoot(name)
		if got != want || ok != (want != "") {
			t.Errorf("InstallationRoot(%q) = %q, %t, want %q", name, got, ok, want)
		}
	}
}

func TestParsePolicy(t *testing.T) {
	input := strings.Join([]string{
		"# A comment ending in a slash\\",
		"! jdk.tls.disabledAlgorithms=MD2",
		"\tjdk.tls.disabledAlgorithms=MD5",
		"jdk.certpath.disabledAlgorithms sHa1 jDkCa & usage tLsClIeNt tLsSeRvEr & denyAfter 2019-01-01, \\",
		" \t RSA keySize < 2048",
		"unrelated.secret=secret-value",
		`jdk.tls.disabled\u0041lgorithms : TLSv1, ArcFour, Diffie\Hellman keySize <= 1024,` + "\\",
		"  MD5withRSA",
	}, "\r\n")
	policy, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	want := []Rule{
		{Property: TLSDisabledAlgorithms, Purpose: TLS, Algorithm: "TLSv1", Status: Unconditional, Line: 7},
		{Property: TLSDisabledAlgorithms, Purpose: TLS, Algorithm: "RC4", Status: Unconditional, Line: 7},
		{Property: TLSDisabledAlgorithms, Purpose: TLS, Algorithm: "DH", Status: Conditional, Line: 7, Conditions: []Condition{
			{Kind: KeySize, Operator: "<=", Bits: 1024},
		}},
		{Property: TLSDisabledAlgorithms, Purpose: TLS, Algorithm: "MD5withRSA", Status: Unconditional, Line: 7},
		{Property: CertPathDisabledAlgorithms, Purpose: CertificateValidation, Algorithm: "SHA-1", Status: Conditional, Line: 4, Conditions: []Condition{
			{Kind: JDKCA},
			{Kind: Usage, Usage: []string{"TLSClient", "TLSServer"}},
			{Kind: DenyAfter, Date: "2019-01-01"},
		}},
		{Property: CertPathDisabledAlgorithms, Purpose: CertificateValidation, Algorithm: "RSA", Status: Conditional, Line: 4, Conditions: []Condition{
			{Kind: KeySize, Operator: "<", Bits: 2048},
		}},
	}
	if policy.Incomplete || !reflect.DeepEqual(policy.Rules, want) {
		t.Fatalf("Parse result = %+v, want rules %+v", policy, want)
	}
}

func TestParseEmptyOverrideAndWrongCase(t *testing.T) {
	policy, err := Parse(strings.NewReader("jdk.tls.disabledAlgorithms MD5\rjdk.tls.disabledAlgorithms=\r" +
		"jdk.certpath.disabledAlgorithms\rJDK.certpath.disabledAlgorithms=RSA\r" +
		"jdk.tls.disabledAlgorithms\\:=SHA1"))
	if err != nil || len(policy.Rules) != 0 || policy.Incomplete {
		t.Fatalf("Parse result = %+v, %v, want empty policy", policy, err)
	}
}

func TestParseUnresolvedWithoutLeakingValues(t *testing.T) {
	const input = `password.superUser=secret1
jdk.tls.disabledAlgorithms=RSA keySize ~ 1024, include secret2, SHA1 weird secret3, TLS_RSA_*, RSA keySize < 0
jdk.certpath.disabledAlgorithms=MD2, SHA1 denyAfter 2020-02-31, MD5 jdkCA & jdkCA, RSA usage secret4, DH usage, EC keySize
jdk.tls.disabledAlgorithms = RSA keySize > 2048, include secret5, SHA1 & denyAfter 2020-01-01, MD5 secret6
include=/private/secret7
jdk.certpath.disabledAlgorithms=RSA keySize < 2048
`
	policy, err := Parse(strings.NewReader(input))
	if err != nil || len(policy.Rules) != 6 || !policy.Incomplete {
		t.Fatalf("Parse result = %+v, %v", policy, err)
	}
	for i, rule := range policy.Rules {
		want := Unresolved
		if i == 5 {
			want = Conditional
		}
		if rule.Status != want {
			t.Errorf("Rules[%d] = %+v, want status %q", i, rule, want)
		}
	}
	if policy.Rules[0].Algorithm != "RSA" || policy.Rules[1].Algorithm != "" ||
		policy.Rules[4].Line != 5 || policy.Rules[4].Algorithm != "" {
		t.Fatalf("unexpected unresolved override result %+v", policy.Rules)
	}
	encoded, err := json.Marshal(policy)
	if err != nil || strings.Contains(string(encoded), "secret") || strings.Contains(string(encoded), "TLS_RSA_") {
		t.Fatalf("unexpected exported result %s, %v", encoded, err)
	}
}

func TestParseMalformed(t *testing.T) {
	for _, raw := range []string{
		`RSA keySize ~ 2048`, `RSA keySize < 0`, `RSA keySize < 99999999999999`,
		`SHA1 denyAfter 2020-02-31`, `SHA1 denyAfter 2020-01-01 & denyAfter 2020-01-02`,
		`SHA1 keysize < 2048`, `SHA1 denyafter 2020-01-01`, `SHA1 Usage TLSClient`,
		`MD5 jdkCA & jdkCA`, `MD5 jdkCA server`, `RSA usage codeSigning`, `DH usage`, `EC keySize`,
		`MD5withRSA &`, `SHA1 denyAfter`, `SHA1 \u000Z`, `SHA1 \u00`, `SHA1\`,
		"SHA1 " + strings.Repeat("jdkCA & ", maxConditionsPerRule) + "jdkCA",
	} {
		t.Run(raw, func(t *testing.T) {
			policy, err := Parse(strings.NewReader(string(TLSDisabledAlgorithms) + "=" + raw))
			if err != nil || len(policy.Rules) != 1 || !policy.Incomplete || policy.Rules[0].Status != Unresolved {
				t.Fatalf("Parse result = %+v, %v, want unresolved", policy, err)
			}
			if policy.Rules[0].MatchesAlgorithm("SHA1") {
				t.Fatal("unresolved clause matched independent evidence")
			}
		})
	}
}

func TestParseBoundsAndReadError(t *testing.T) {
	for _, r := range []io.Reader{
		strings.NewReader(strings.Repeat(" ", MaxFileSize+1)),
		strings.NewReader(string(TLSDisabledAlgorithms) + "=" + strings.Repeat("MD5,", maxRulesPerProperty) + "MD5"),
	} {
		policy, err := Parse(r)
		if !errors.Is(err, ErrLimit) || len(policy.Rules) != 0 {
			t.Fatalf("Parse result = %+v, %v, want ErrLimit and no partial policy", policy, err)
		}
	}
	policy, err := Parse(iotest.ErrReader(io.ErrUnexpectedEOF))
	if !errors.Is(err, io.ErrUnexpectedEOF) || len(policy.Rules) != 0 {
		t.Fatalf("Parse result = %+v, %v, want read error", policy, err)
	}
}

func TestMatchAlgorithm(t *testing.T) {
	for _, tt := range []struct {
		selector string
		observed string
		want     bool
	}{
		{"SHA1", "SHA-1", true},
		{"SHA-256", "sha256", true},
		{"SHA1withRSA", "SHA1-RSA", true},
		{"SHA256withRSA", "SHA256-RSAPSS", false},
		{"RSASSA-PSS", "SHA256-RSAPSS", true},
		{"RSA-PSS", "SHA384-RSAPSS", true},
		{"SHA-256", "SHA256-RSAPSS", true},
		{"SHA-384", "SHA384-RSAPSS", true},
		{"SHA-512", "SHA512-RSAPSS", true},
		{"SHA-256", "SHA384-RSAPSS", false},
		{"SHA-256", "RSASSA-PSS", false},
		{"SHA256-RSAPSS", "SHA256-RSAPSS", true},
		{"SHA256-RSAPSS", "SHA384-RSAPSS", false},
		{"SHA384-RSAPSS", "SHA512-RSAPSS", false},
		{"SHA256-RSAPSS", "RSA-PSS", false},
		{"SHA384withRSASSA-PSS", "SHA384-RSAPSS", true},
		{"SHA256-RSAPSS", "SHA256-RSA", false},
		{"RSA", "SHA256-RSAPSS", false},
		{"MD5withRSA", "MD5-RSA", true},
		{"SHA384withECDSA", "ECDSA-SHA384", true},
		{"SHA1", "ECDSA-SHA1", true},
		{"SHA1", "SHA1withRSA", true},
		{"SHA-512", "Ed25519", false},
		{"EdDSA", "Ed25519", true},
		{"EdDSA", "Ed448", true},
		{"EdDSA", "X25519", false},
		{"EdDSA", "EdUnknown", false},
		{"Ed25519", "Ed448", false},
		{"Ed448", "Ed25519", false},
		{"Ed25519", "EdDSA", false},
		{"SHA1withDSA", "DSA-SHA1", true},
		{"DSA", "ECDSA", false},
		{"DSA", "ECDSA-SHA1", false},
		{"DSA", "DSA-2048", true},
		{"ECDSA", "ECDSA-P-256", true},
		{"RSA", "RSA-2048", true},
		{"RSA", "RSA-unknown", false},
		{"RSA", "RSA-2048-extra", false},
		{"RSA", "SHA1-RSA", true},
		{"DiffieHellman", "DH", true},
		{"DH", "ECDH", false},
		{"EC", "ECDSA-P-256", true},
		{"EC", "ECDSA-SHA256", true},
		{"EC", "SHA384withECDSA", true},
		{"EC", "ECDH", false},
		{"ECDSA", "EC", false},
		{"prime256v1", "ECDSA-P-256", true},
		{"secp256k1", "ECDSA-P-256", false},
		{"secp256k1", "ECDSA-secp256k1", true},
		{"secp256r1", "ECDSA-SHA256", false},
		{"RC4", "ARCFOUR", true},
		{"DESede", "3DES", true},
		{"TLS_RSA_*", "TLS_RSA_WITH_RC4_128_MD5", false},
	} {
		t.Run(tt.selector+"/"+tt.observed, func(t *testing.T) {
			rule := parseRule(Rule{Property: CertPathDisabledAlgorithms}, tt.selector)
			if got := rule.MatchesAlgorithm(tt.observed); got != tt.want {
				t.Fatalf("MatchesAlgorithm = %t, want %t (canonical selector %q)", got, tt.want, rule.Algorithm)
			}
		})
	}
}

func TestTLSDoesNotUseCertPathSignatureDecomposition(t *testing.T) {
	rule := parseRule(Rule{Property: TLSDisabledAlgorithms}, "SHA1")
	if rule.MatchesAlgorithm("ECDSA-SHA1") {
		t.Fatal("TLS rule matched a CertPath signature sub-element")
	}
	rule = parseRule(Rule{Property: TLSDisabledAlgorithms}, "EC")
	if rule.MatchesAlgorithm("ECDSA-SHA256") {
		t.Fatal("TLS EC rule matched a CertPath signature sub-element")
	}
	rule = parseRule(Rule{Property: TLSDisabledAlgorithms}, "SHA256")
	if rule.MatchesAlgorithm("SHA256-RSAPSS") {
		t.Fatal("TLS digest rule matched a PSS signature")
	}
	rule = parseRule(Rule{Property: TLSDisabledAlgorithms}, "RSASSA-PSS")
	if !rule.MatchesAlgorithm("SHA256-RSAPSS") {
		t.Fatal("TLS PSS rule did not match a PSS signature")
	}
}

func TestMatchKeySize(t *testing.T) {
	for _, tt := range []struct {
		operator string
		observed int
		known    bool
		want     bool
	}{
		{"<", 0, false, false},
		{"<", 1024, true, true},
		{"<", 2048, true, false},
		{"<=", 2048, true, true},
		{"==", 2048, true, true},
		{"==", 3072, true, false},
		{"!=", 3072, true, true},
		{">", 2048, true, false},
		{">=", 2048, true, true},
		{"?", 2048, false, false},
	} {
		c := Condition{Kind: KeySize, Operator: tt.operator, Bits: 2048}
		if got, known := c.MatchesKeySize(tt.observed); got != tt.want || known != tt.known {
			t.Errorf("%d %s 2048 = %t, %t, want %t, %t", tt.observed, tt.operator, got, known, tt.want, tt.known)
		}
	}
	if matched, known := (Condition{Kind: JDKCA}).MatchesKeySize(2048); matched || known {
		t.Errorf("jdkCA condition unexpectedly evaluated as a key size comparison")
	}
}
