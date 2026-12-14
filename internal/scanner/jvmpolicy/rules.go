package jvmpolicy

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	maxConditionsPerRule = 16
	rsaPSS               = "RSASSA-PSS"
	digestSHA256         = "SHA-256"
	digestSHA384         = "SHA-384"
	digestSHA512         = "SHA-512"
)

type ConditionKind string

const (
	KeySize   ConditionKind = "keySize"
	Usage     ConditionKind = "usage"
	DenyAfter ConditionKind = "denyAfter"
	JDKCA     ConditionKind = "jdkCA"
)

// Condition is one member of a conjunction. Usage lists alternatives.
type Condition struct {
	Kind     ConditionKind `json:"kind"`
	Operator string        `json:"operator,omitempty"`
	Bits     *int          `json:"bits,omitempty"`
	Usage    []string      `json:"usage,omitempty"`
	Date     string        `json:"date,omitempty"`
}

// Rule describes one static clause. Unresolved rules can omit the algorithm or
// contain only conditions the parser could identify.
type Rule struct {
	Property   Property    `json:"property"`
	Purpose    Purpose     `json:"purpose"`
	Algorithm  string      `json:"algorithm,omitempty"`
	Conditions []Condition `json:"conditions,omitempty"`
	Status     Status      `json:"status"`
	Line       int         `json:"line"`
}

func parseRule(rule Rule, value string) Rule {
	algorithm, conditions, constrained := strings.Cut(trimJavaSpace(value), " ")
	rule.Algorithm = algorithmName(algorithm)
	if rule.Algorithm == "" {
		rule.Status = Unresolved
		return rule
	}
	if !constrained {
		rule.Status = Unconditional
		return rule
	}
	if strings.Count(conditions, "&") >= maxConditionsPerRule {
		rule.Status = Unresolved
		return rule
	}
	rule.Status = Conditional
	seen := make(map[ConditionKind]bool)
	for raw := range strings.SplitSeq(conditions, "&") {
		condition, ok := parseCondition(trimJavaSpace(raw))
		if !ok || ((condition.Kind == JDKCA || condition.Kind == DenyAfter) && seen[condition.Kind]) {
			rule.Status = Unresolved
			continue
		}
		rule.Conditions = append(rule.Conditions, condition)
		seen[condition.Kind] = true
	}
	return rule
}

const (
	javaTokenizerSpace = " \t\n\r\f"
	javaRegexSpace     = javaTokenizerSpace + "\v"
)

func parseCondition(value string) (Condition, bool) {
	end := strings.IndexAny(value, javaRegexSpace)
	if end < 0 {
		end = len(value)
	}
	switch value[:end] {
	case string(KeySize):
		fields := strings.FieldsFunc(value, func(r rune) bool { return strings.ContainsRune(javaTokenizerSpace, r) })
		if len(fields) != 3 || fields[0] != string(KeySize) || !slices.Contains([]string{"<", "<=", "==", "!=", ">=", ">"}, fields[1]) {
			break
		}
		bits, err := strconv.ParseInt(fields[2], 10, 32)
		if err == nil && bits >= 0 {
			return Condition{Kind: KeySize, Operator: fields[1], Bits: new(int(bits))}, true
		}
	case string(DenyAfter):
		fields := strings.FieldsFunc(value[end:], func(r rune) bool { return strings.ContainsRune(javaRegexSpace, r) })
		if len(fields) == 1 {
			return parseDenyAfter(fields[0])
		}
	case string(Usage):
		return parseUsage(strings.FieldsFunc(trimJavaSpace(value[end:]), func(r rune) bool { return r == ' ' }))
	default:
		if strings.EqualFold(value, string(JDKCA)) {
			return Condition{Kind: JDKCA}, true
		}
	}
	return Condition{}, false
}

func parseDenyAfter(value string) (Condition, bool) {
	date, err := time.Parse(time.DateOnly, value)
	if err != nil || date.Format(time.DateOnly) != value {
		return Condition{}, false
	}
	return Condition{Kind: DenyAfter, Date: value}, true
}

func parseUsage(values []string) (Condition, bool) {
	var usages []string
	for _, raw := range values {
		var usage string
		switch strings.ToLower(raw) {
		case "tlsserver":
			usage = "TLSServer"
		case "tlsclient":
			usage = "TLSClient"
		case "signedjar":
			usage = "SignedJAR"
		default:
			return Condition{}, false
		}
		if !slices.Contains(usages, usage) {
			usages = append(usages, usage)
		}
	}
	if len(usages) == 0 {
		return Condition{}, false
	}
	return Condition{Kind: Usage, Usage: usages}, true
}

// MatchesKeySize reports whether a known observed bit length meets this
// restriction. Unknown sizes and conditions of other kinds are unevaluated.
func (c Condition) MatchesKeySize(bits int) (matches, known bool) {
	if c.Kind != KeySize || c.Bits == nil || bits <= 0 {
		return false, false
	}
	threshold := *c.Bits
	switch c.Operator {
	case "<":
		return bits < threshold, true
	case "<=":
		return bits <= threshold, true
	case "==":
		return bits == threshold, true
	case "!=":
		return bits != threshold, true
	case ">":
		return bits > threshold, true
	case ">=":
		return bits >= threshold, true
	default:
		return false, false
	}
}

// MatchesAlgorithm compares a resolved selector with an independently observed
// name. It does not evaluate conditions or establish purpose or installation.
func (r Rule) MatchesAlgorithm(name string) bool {
	if r.Status == Unresolved || r.Algorithm == "" {
		return false
	}
	name = strings.ToUpper(name)
	observed := algorithmName(name)
	if matchesSelector(r.Algorithm, observed) {
		return true
	}
	digest, key, signature := strings.Cut(observed, "with")
	if signature && (key == rsaPSS || r.Property == CertPathDisabledAlgorithms) && matchesSelector(r.Algorithm, key) {
		return true
	}
	if signature && r.Property == CertPathDisabledAlgorithms && r.Algorithm == digest {
		return true
	}

	return r.matchesKeyParameter(name)
}

func matchesSelector(selector, observed string) bool {
	if selector == observed {
		return true
	}
	switch selector {
	case "EC":
		return observed == "ECDSA"
	case "EDDSA":
		return observed == "ED25519" || observed == "ED448"
	default:
		return false
	}
}

func (r Rule) matchesKeyParameter(name string) bool {
	family, param, ok := strings.Cut(name, "-")
	if !ok {
		return false
	}
	switch family {
	case "ECDSA":
		curve := algorithmName(param)
		if strings.HasPrefix(curve, "secp") {
			return matchesSelector(r.Algorithm, family) || r.Algorithm == curve
		}
	case "RSA", "DSA", "DH":
		bits, err := strconv.ParseUint(param, 10, 31)
		return err == nil && bits > 0 && r.Algorithm == family
	}
	return false
}

// Algorithm names are allowlisted so unsupported selectors and expressions
// cannot publish arbitrary text from a property file.
func algorithmName(name string) string {
	name = strings.ToUpper(name)
	switch name {
	case "MD2", "MD5", "RSA", "DSA", "EC", "ECDSA", "ECDH", "DHE", "ECDHE", "EDDSA",
		"ED25519", "ED448", "X25519", "X448", "DES", "AES", "RC2", "RC4", "NULL":
		return name
	case "DIFFIEHELLMAN", "DH":
		return "DH"
	case "DESEDE", "3DES", "TRIPLEDES":
		return "3DES"
	case "3DES_EDE_CBC":
		return name
	case "ARCFOUR":
		return "RC4"
	case "ANON":
		return "anon"
	case "SSLV3":
		return "SSLv3"
	case "TLSV1", "TLSV1.1", "TLSV1.2", "TLSV1.3":
		return "TLSv" + name[4:]
	case rsaPSS, "RSA-PSS":
		return rsaPSS
	case "P-224", "SECP224R1":
		return "secp224r1"
	case "P-256", "SECP256R1", "PRIME256V1":
		return "secp256r1"
	case "P-384", "SECP384R1":
		return "secp384r1"
	case "P-521", "SECP521R1":
		return "secp521r1"
	case "SECP256K1":
		return "secp256k1"
	}
	if digest := digestName(name); digest != "" {
		return digest
	}

	digest, key, java := strings.Cut(name, "WITH")
	if !java {
		digest, key = signatureParts(name)
	}
	digest = digestName(digest)
	switch key {
	case "RSA", "DSA", "ECDSA":
		if digest != "" {
			return digest + "with" + key
		}
	case rsaPSS:
		switch digest {
		case digestSHA256, digestSHA384, digestSHA512:
			return digest + "with" + key
		}
	}
	return ""
}

func digestName(name string) string {
	switch name {
	case "MD2", "MD5":
		return name
	case "SHA", "SHA1", "SHA-1":
		return "SHA-1"
	case "SHA224", "SHA-224":
		return "SHA-224"
	case "SHA256", digestSHA256:
		return digestSHA256
	case "SHA384", digestSHA384:
		return digestSHA384
	case "SHA512", digestSHA512:
		return digestSHA512
	}
	return ""
}

func signatureParts(name string) (string, string) {
	if digest, ok := strings.CutSuffix(name, "-RSAPSS"); ok {
		return digest, rsaPSS
	}
	if digest, ok := strings.CutSuffix(name, "-RSA"); ok {
		return digest, "RSA"
	}
	if digest, ok := strings.CutPrefix(name, "DSA-"); ok {
		return digest, "DSA"
	}
	if digest, ok := strings.CutPrefix(name, "ECDSA-"); ok {
		return digest, "ECDSA"
	}
	return "", ""
}
