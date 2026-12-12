package tlsconfig

import (
	"cmp"
	"slices"
	"strings"

	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops"
)

// Kind specifies the meaning of a configured setting. CipherString applies to
// TLS 1.2 and earlier, and Ciphersuites applies to TLS 1.3.
type Kind string

const (
	MinProtocol  Kind = "MinProtocol"
	MaxProtocol  Kind = "MaxProtocol"
	CipherString Kind = "CipherString"
	Ciphersuites Kind = "Ciphersuites"
	Groups       Kind = "Groups"
)

// Setting contains allowlisted configured values in order of preference. A
// protocol bound has one value, with "None" indicating an explicit reset.
// Unresolved settings have no values. An explicitly empty Ciphersuites list
// is represented by a setting with no values and Unresolved set to false.
type Setting struct {
	Kind       Kind
	Values     []string
	Unresolved bool
	Source     Position
}

func configuredSettings(s section) []Setting {
	winners := make(map[Kind]assignment)
	for _, item := range s {
		kind := settingKind(item.key)
		if kind == "" || isDTLSBound(kind, item.value) {
			continue
		}
		if item.order > winners[kind].order {
			winners[kind] = item
		}
	}
	ordered := make([]Kind, 0, len(winners))
	for kind := range winners {
		ordered = append(ordered, kind)
	}
	slices.SortFunc(ordered, func(a, b Kind) int { return cmp.Compare(winners[a].order, winners[b].order) })

	settings := make([]Setting, 0, len(ordered))
	for _, kind := range ordered {
		item := winners[kind]
		values, ok := settingValues(kind, item.value)
		settings = append(settings, Setting{Kind: kind, Values: values, Unresolved: !ok, Source: item.at})
	}
	return settings
}

func settingKind(key string) Kind {
	// A prefix before the first dot allows distinct assignments of one command.
	if _, name, ok := strings.Cut(key, "."); ok {
		key = name
	}
	switch strings.ToLower(key) {
	case "minprotocol":
		return MinProtocol
	case "maxprotocol":
		return MaxProtocol
	case "cipherstring":
		return CipherString
	case "ciphersuites":
		return Ciphersuites
	case "groups", "curves":
		return Groups
	}
	return ""
}

func isDTLSBound(kind Kind, raw string) bool {
	if kind != MinProtocol && kind != MaxProtocol {
		return false
	}
	value, ok := literal(raw)
	return ok && (strings.EqualFold(value, "DTLSv1") || strings.EqualFold(value, "DTLSv1.2") ||
		strings.EqualFold(value, "DTLSv1.3"))
}

func settingValues(kind Kind, raw string) ([]string, bool) {
	value, ok := literal(raw)
	if !ok {
		return nil, false
	}
	switch kind {
	case MinProtocol, MaxProtocol:
		switch strings.ToUpper(value) {
		case "NONE":
			return []string{"None"}, true
		case "SSLV3":
			return []string{"SSLv3"}, true
		case "TLSV1", "TLSV1.1", "TLSV1.2", "TLSV1.3":
			return []string{"TLSv" + value[4:]}, true
		}
	case CipherString:
		parts := strings.FieldsFunc(value, func(r rune) bool { return strings.ContainsRune(":, \t", r) })
		return explicitList(parts, func(name string) string { return cipher(name, false) })
	case Ciphersuites:
		if value == "" {
			return nil, true
		}
		return explicitList(strings.Split(value, ":"), func(name string) string { return cipher(name, true) })
	case Groups:
		return explicitList(strings.Split(value, ":"), group)
	}
	return nil, false
}

func explicitList(parts []string, identify func(string) string) ([]string, bool) {
	if len(parts) == 0 {
		return nil, false
	}
	values := make([]string, 0, len(parts))
	for _, part := range parts {
		value := identify(strings.TrimSpace(part))
		if value == "" {
			return nil, false
		}
		values = append(values, value)
	}
	return values, true
}

func cipher(value string, tls13 bool) string {
	name := value
	if !tls13 {
		name = cmp.Or(cipherAliases[name], name)
	}
	code, ok := cdxprops.Code(name)
	if !ok || !strings.HasPrefix(name, "TLS_") || strings.HasSuffix(name, "_SCSV") {
		return ""
	}
	isTLS13 := code >= 0x1301 && code <= 0x13ff
	switch code {
	case cdxprops.TLS_SM4_GCM_SM3, cdxprops.TLS_SM4_CCM_SM3, cdxprops.TLS_SHA256_SHA256, cdxprops.TLS_SHA384_SHA384:
		isTLS13 = true
	}
	if isTLS13 != tls13 {
		return ""
	}
	return name
}

// These aliases each name one suite. Selector aliases and expressions are unresolved.
var cipherAliases = map[string]string{
	"AES128-GCM-SHA256":             "TLS_RSA_WITH_AES_128_GCM_SHA256",
	"AES256-GCM-SHA384":             "TLS_RSA_WITH_AES_256_GCM_SHA384",
	"AES128-SHA":                    "TLS_RSA_WITH_AES_128_CBC_SHA",
	"AES256-SHA":                    "TLS_RSA_WITH_AES_256_CBC_SHA",
	"DHE-RSA-AES128-GCM-SHA256":     "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
	"DHE-RSA-AES256-GCM-SHA384":     "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
	"ECDHE-ECDSA-AES128-GCM-SHA256": "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
	"ECDHE-ECDSA-AES256-GCM-SHA384": "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
	"ECDHE-ECDSA-CHACHA20-POLY1305": "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
	"ECDHE-RSA-AES128-GCM-SHA256":   "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
	"ECDHE-RSA-AES256-GCM-SHA384":   "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
	"ECDHE-RSA-CHACHA20-POLY1305":   "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
}

func group(value string) string {
	name := strings.ToLower(value)
	switch name {
	case "x25519", "x448", "secp256k1", "brainpoolp256r1", "brainpoolp384r1", "brainpoolp512r1",
		"ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192", "curvesm2":
		return name
	case "secp256r1", "p-256", "prime256v1":
		return "secp256r1"
	case "secp384r1", "p-384":
		return "secp384r1"
	case "secp521r1", "p-521":
		return "secp521r1"
	case "x25519mlkem768":
		return "X25519MLKEM768"
	case "secp256r1mlkem768":
		return "SecP256r1MLKEM768"
	case "secp384r1mlkem1024":
		return "SecP384r1MLKEM1024"
	case "curvesm2mlkem768":
		return "curveSM2MLKEM768"
	case "x25519kyber768draft00":
		return "X25519Kyber768Draft00"
	case "mlkem512":
		return "MLKEM512"
	case "mlkem768":
		return "MLKEM768"
	case "mlkem1024":
		return "MLKEM1024"
	}
	return ""
}
