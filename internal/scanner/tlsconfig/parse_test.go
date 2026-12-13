package tlsconfig

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseProfiles(t *testing.T) {
	got := parseResult(t, "testdata", "profiles.cnf")
	want := Result{Profiles: []Profile{
		{
			Name:      "system_default",
			Reference: Position{"profiles.cnf", "profiles.registry", 5},
			Configured: []Setting{
				{MinProtocol, []string{"TLSv1.2"}, false, Position{"profiles.cnf", "baseline", 10}},
				{MaxProtocol, []string{"TLSv1.3"}, false, Position{"profiles.cnf", "baseline", 12}},
				{CipherString, []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}, false, Position{"profiles.cnf", "baseline", 14}},
				{Ciphersuites, []string{"TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"}, false, Position{"profiles.cnf", "baseline", 15}},
				{Groups, []string{"X25519MLKEM768", "secp256r1", "SecP384r1MLKEM1024"}, false, Position{"group-override.cnf", "baseline", 1}},
			},
		},
		{
			Name:       "separate",
			Reference:  Position{"profiles-extra.cnf", "profiles.registry", 1},
			Configured: []Setting{{Groups, []string{"ffdhe3072"}, false, Position{"profiles.cnf", "separate_settings", 28}}},
		},
		{
			Name:      "application",
			Reference: Position{"profiles.cnf", "profiles.registry", 8},
			Configured: []Setting{
				{MaxProtocol, []string{"None"}, false, Position{"profiles.cnf", "narrow.tls", 21}},
				{Ciphersuites, nil, false, Position{"profiles.cnf", "narrow.tls", 22}},
			},
		},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Parse profiles got %#v\nwant %#v", got, want)
	}
}

func TestParsePartial(t *testing.T) {
	got := parseResult(t, "testdata", "partial.cnf")
	want := Result{
		Incomplete: true,
		Profiles: []Profile{{
			Name:      "system_default",
			Reference: Position{"partial.cnf", "profiles", 5},
			Configured: []Setting{
				{CipherString, nil, true, Position{"partial.cnf", "profile", 8}},
				{Ciphersuites, nil, true, Position{"partial.cnf", "profile", 9}},
				{MinProtocol, nil, true, Position{"partial.cnf", "profile", 10}},
				{MaxProtocol, []string{"TLSv1.3"}, false, Position{"partial.cnf", "profile", 11}},
				{Groups, nil, true, Position{"partial.cnf", "profile", 12}},
			},
		}},
		Issues: []Issue{
			{IncludeUnavailable, Position{"partial.cnf", "profile", 13}},
			{IncludeCycle, Position{"partial-cycle.cnf", "profile", 1}},
			{Malformed, Position{"partial.cnf", "profile", 15}},
			{Malformed, Position{"partial.cnf", "unrelated", 18}},
			{UnresolvedSection, Position{"partial.cnf", "profiles", 6}},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Parse partial got %#v\nwant %#v", got, want)
	}
}

func TestParseSelectsOnlyReferencedProfiles(t *testing.T) {
	tests := []struct {
		name      string
		config    string
		wantIssue IssueCode
	}{
		{name: "standalone section", config: "[system_default]\nMinProtocol = TLSv1.2\n"},
		{name: "missing selector", config: "openssl_conf=init\n[init]\nother=enabled\n"},
		{name: "missing initialization section", config: "openssl_conf = init\n", wantIssue: UnresolvedSection},
		{name: "missing profile list", config: "openssl_conf=init\n[init]\nssl_conf=profiles\n", wantIssue: UnresolvedSection},
		{name: "dynamic selector", config: "openssl_conf=$lookup\n", wantIssue: UnresolvedSection},
		{name: "unsupported pragma", config: ".pragma includedir:path\n", wantIssue: UnsupportedSyntax},
		{name: "incomplete continuation", config: "\\", wantIssue: Malformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			writeInput(t, root, "entry.cnf", tt.config)
			result := parseResult(t, root, "entry.cnf")
			if len(result.Profiles) != 0 {
				t.Fatalf("unexpected profiles: %v", result.Profiles)
			}
			if tt.wantIssue == "" {
				if result.Incomplete || len(result.Issues) != 0 {
					t.Fatalf("unexpected parse issues: %v", result)
				}
			} else if !result.Incomplete || len(result.Issues) != 1 || result.Issues[0].Code != tt.wantIssue {
				t.Fatalf("expected %s, got %v", tt.wantIssue, result)
			}
		})
	}
}

func TestParseRelativeIncludeWithDotComponents(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "dir")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	writeInput(t, dir, "settings.cnf", "MinProtocol=TLSv1.2\n")
	writeInput(t, root, "entry.cnf", "openssl_conf=init\n[init]\nssl_conf=profiles\n"+
		"[profiles]\nsystem_default=profile\n[profile]\n.include ./dir/././settings.cnf\n")

	got := parseResult(t, root, "entry.cnf")
	want := Result{Profiles: []Profile{{
		Name:      "system_default",
		Reference: Position{"entry.cnf", "profiles", 5},
		Configured: []Setting{{
			MinProtocol, []string{"TLSv1.2"}, false, Position{"dir/settings.cnf", "profile", 1},
		}},
	}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}

func TestParseConfinement(t *testing.T) {
	outer := t.TempDir()
	root := filepath.Join(outer, "scan")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	writeInput(t, outer, "outside.cnf", "openssl_conf=outside\n")
	writeInput(t, root, "inside.cnf", "# existing file\n")
	writeInput(t, root, "entry.cnf", ".include ../outside.cnf\n"+
		".include "+filepath.ToSlash(filepath.Join(outer, "outside.cnf"))+"\n"+
		".include $DYNAMIC_PATH\n.include folder\n"+
		".include ./folder/../inside.cnf\n.include ./inside.cnf/.\n")
	if err := os.Mkdir(filepath.Join(root, "folder"), 0700); err != nil {
		t.Fatal(err)
	}
	result := parseResult(t, root, "entry.cnf")
	want := []IssueCode{IncludeUnavailable, IncludeUnavailable, UnsupportedSyntax, IncludeUnavailable,
		IncludeUnavailable, IncludeUnavailable}
	checkIssues(t, result, want)

	if err := os.Symlink("../outside.cnf", filepath.Join(root, "outside-link.cnf")); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	if err := os.Symlink("entry.cnf", filepath.Join(root, "cycle-link.cnf")); err != nil {
		t.Fatal(err)
	}
	writeInput(t, root, "entry.cnf", ".include ./outside-link.cnf\n.include cycle-link.cnf\n")
	checkIssues(t, parseResult(t, root, "entry.cnf"), []IssueCode{IncludeUnavailable, IncludeCycle})
}

func TestParseInputLimits(t *testing.T) {
	root := t.TempDir()
	if _, err := Parse(filepath.Join(root, "missing"), "entry.cnf"); err != ErrRoot {
		t.Fatalf("got %v, want ErrRoot", err)
	}
	if _, err := Parse(root, "missing.cnf"); err != ErrEntry {
		t.Fatalf("got %v, want ErrEntry", err)
	}
	writeInput(t, root, "big.cnf", strings.Repeat("x", maxFileBytes+1))
	if _, err := Parse(root, "big.cnf"); err != ErrLimit {
		t.Fatalf("got %v, want ErrLimit", err)
	}
	writeInput(t, root, "entry.cnf", ".include big.cnf\n"+strings.Repeat("x", maxLineBytes+3))
	checkIssues(t, parseResult(t, root, "entry.cnf"), []IssueCode{InputLimit, InputLimit})

	writeInput(t, root, "entry.cnf", strings.Repeat("x", maxLineBytes/2+1)+"\\\n"+
		strings.Repeat("x", maxLineBytes/2+1))
	checkIssues(t, parseResult(t, root, "entry.cnf"), []IssueCode{InputLimit})

	for depth := range maxDepth {
		name := fmt.Sprintf("depth-%d.cnf", depth)
		writeInput(t, root, name, fmt.Sprintf(".include depth-%d.cnf\n", depth+1))
	}
	checkIssues(t, parseResult(t, root, "depth-0.cnf"), []IssueCode{InputLimit})

	writeInput(t, root, "empty.cnf", "# no statements\n")
	writeInput(t, root, "entry.cnf", strings.Repeat(".include empty.cnf\n", maxFiles))
	checkIssues(t, parseResult(t, root, "entry.cnf"), []IssueCode{InputLimit})

	writeInput(t, root, "entry.cnf", strings.Repeat("invalid\n", maxIssues+1)+strings.Repeat("x", maxLineBytes+1))
	result := parseResult(t, root, "entry.cnf")
	if !result.Incomplete || len(result.Issues) != maxIssues {
		t.Fatalf("issues were not bounded: %d", len(result.Issues))
	}
	if !result.inputLimited {
		t.Fatal("parser lost the input limit after the diagnostic buffer filled")
	}
}

func TestSettingValues(t *testing.T) {
	tests := []struct {
		kind  Kind
		value string
		want  []string
		ok    bool
	}{
		{MinProtocol, "SSLv3", []string{"SSLv3"}, true},
		{MinProtocol, "tlsv1.1", []string{"TLSv1.1"}, true},
		{MinProtocol, "TLSv9", nil, false},
		{CipherString, "AES128-SHA, AES256-GCM-SHA384", []string{"TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_AES_256_GCM_SHA384"}, true},
		{CipherString, "TLS_DH_anon_WITH_AES_128_CBC_SHA", []string{"TLS_DH_anon_WITH_AES_128_CBC_SHA"}, true},
		{CipherString, "aes128-sha", nil, false},
		{CipherString, "TLS_AES_128_GCM_SHA256", nil, false},
		{Ciphersuites, "tls_aes_128_gcm_sha256", nil, false},
		{CipherString, "TLS_SM4_GCM_SM3", nil, false},
		{CipherString, "TLS_FALLBACK_SCSV", nil, false},
		{CipherString, "", nil, false},
		{Ciphersuites, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", nil, false},
		{Ciphersuites, "TLS_SM4_GCM_SM3:TLS_SHA256_SHA256", []string{"TLS_SM4_GCM_SM3", "TLS_SHA256_SHA256"}, true},
		{Groups, "P-384:prime256v1:X448:P-521:secp256r1mlkem768:curveSM2MLKEM768:X25519Kyber768Draft00:MLKEM512:MLKEM768:MLKEM1024",
			[]string{"secp384r1", "secp256r1", "x448", "secp521r1", "SecP256r1MLKEM768", "curveSM2MLKEM768", "X25519Kyber768Draft00", "MLKEM512", "MLKEM768", "MLKEM1024"}, true},
	}
	for _, tt := range tests {
		t.Run(string(tt.kind)+"/"+tt.value, func(t *testing.T) {
			values, ok := settingValues(tt.kind, tt.value)
			if ok != tt.ok || !reflect.DeepEqual(values, tt.want) {
				t.Fatalf("got %v, %v; want %v, %v", values, ok, tt.want, tt.ok)
			}
		})
	}
}

func parseResult(t *testing.T, root, name string) Result {
	t.Helper()
	got, err := Parse(root, name)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func writeInput(t *testing.T, root, name, value string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, name), []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
}

func checkIssues(t *testing.T, result Result, want []IssueCode) {
	t.Helper()
	var got []IssueCode
	for _, issue := range result.Issues {
		got = append(got, issue.Code)
	}
	if !result.Incomplete || len(result.Profiles) != 0 || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want no profiles and issue codes %v", result, want)
	}
}
