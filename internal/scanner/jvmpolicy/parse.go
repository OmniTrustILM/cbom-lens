package jvmpolicy

import (
	"errors"
	"io"
	"path"
	"strconv"
	"strings"
)

// MaxFileSize bounds the number of bytes accepted from a policy file.
const MaxFileSize = 256 * 1024

const maxRulesPerProperty = 256

// ErrLimit indicates that the policy exceeded a static parsing limit.
var ErrLimit = errors.New("JVM security policy exceeds parsing limits")

type Property string

const (
	TLSDisabledAlgorithms      Property = "jdk.tls.disabledAlgorithms"
	CertPathDisabledAlgorithms Property = "jdk.certpath.disabledAlgorithms"
)

type Purpose string

const (
	TLS                   Purpose = "tls"
	CertificateValidation Purpose = "certificate-validation"
)

type Status string

const (
	Unconditional Status = "unconditional"
	Conditional   Status = "conditional"
	Unresolved    Status = "unresolved"
)

// Policy describes the two allowlisted properties from one file. An incomplete
// result can contain useful rules alongside unresolved rules or overrides.
type Policy struct {
	Rules      []Rule
	Incomplete bool
}

// InstallationRoot recognizes modern and legacy locations under a Java home.
// Paths use forward slashes and are relative to the source root or absolute.
func InstallationRoot(name string) (string, bool) {
	if name == "" || strings.ContainsAny(name, "\\\x00") || path.Clean(name) != name ||
		strings.HasPrefix(name, "../") || path.Base(name) != "java.security" {
		return "", false
	}
	security := path.Dir(name)
	layout := path.Dir(security)
	if path.Base(security) != "security" || (path.Base(layout) != "conf" && path.Base(layout) != "lib") {
		return "", false
	}
	return path.Dir(layout), true
}

type assignment struct {
	value string
	line  int
	valid bool
}

// Parse reads literal security properties. It does not open other files or
// evaluate runtime overrides, and never returns partially parsed oversized input.
func Parse(r io.Reader) (Policy, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxFileSize+1))
	if err != nil {
		return Policy{}, err
	}
	if len(data) > MaxFileSize {
		return Policy{}, ErrLimit
	}
	assignments, lastInclude := readAssignments(string(data))
	var policy Policy
	for _, property := range []Property{TLSDisabledAlgorithms, CertPathDisabledAlgorithms} {
		item := assignments[property]
		if strings.Count(item.value, ",") >= maxRulesPerProperty {
			return Policy{}, ErrLimit
		}
		policy.readRules(property, item, lastInclude)
	}
	return policy, nil
}

func (p *Policy) readRules(property Property, item assignment, lastInclude int) {
	purpose := TLS
	if property == CertPathDisabledAlgorithms {
		purpose = CertificateValidation
	}
	base := Rule{Property: property, Purpose: purpose, Line: item.line}
	if item.line > 0 && !item.valid {
		p.addUnresolved(base)
	}
	value := item.value
	trimmed := trimJavaSpace(value)
	if len(trimmed) >= 2 && trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"' {
		value = trimmed[1 : len(trimmed)-1]
	}
	for clause := range strings.SplitSeq(value, ",") {
		if trimJavaSpace(clause) == "" {
			continue
		}
		rule := parseRule(base, clause)
		if lastInclude > item.line {
			// A later file include may replace the whole property.
			rule.Status = Unresolved
		}
		p.Incomplete = p.Incomplete || rule.Status == Unresolved
		p.Rules = append(p.Rules, rule)
	}
	if lastInclude > item.line {
		base.Line = lastInclude
		p.addUnresolved(base)
	}
}

// Java String.trim removes characters through ASCII space.
func trimJavaSpace(value string) string {
	return strings.TrimFunc(value, func(r rune) bool { return r <= ' ' })
}

func (p *Policy) addUnresolved(rule Rule) {
	rule.Status = Unresolved
	p.Incomplete = true
	p.Rules = append(p.Rules, rule)
}

func readAssignments(data string) (map[Property]assignment, int) {
	assignments := make(map[Property]assignment, 2)
	lastInclude := 0
	store := func(logicalLine string, line int, complete bool) {
		key, value := splitProperty(logicalLine)
		switch key {
		case "include":
			lastInclude = line
		case string(TLSDisabledAlgorithms), string(CertPathDisabledAlgorithms):
			item := assignment{line: line}
			if complete {
				item.value, item.valid = decodeProperty(value)
			}
			assignments[Property(key)] = item
		}
	}

	data = strings.ReplaceAll(strings.ReplaceAll(data, "\r\n", "\n"), "\r", "\n")
	var logical strings.Builder
	line, start := 0, 0
	for raw := range strings.SplitSeq(strings.TrimSuffix(data, "\n"), "\n") {
		line++
		raw = strings.TrimLeft(raw, " \t\f")
		if start == 0 {
			if raw == "" || raw[0] == '#' || raw[0] == '!' {
				continue
			}
			start = line
		}
		if trailingEscapes(raw)%2 == 1 {
			logical.WriteString(raw[:len(raw)-1])
			continue
		}
		logical.WriteString(raw)
		store(logical.String(), start, true)
		logical.Reset()
		start = 0
	}
	if start != 0 {
		store(logical.String(), start, false)
	}
	return assignments, lastInclude
}

func trailingEscapes(line string) int {
	return len(line) - len(strings.TrimRight(line, "\\"))
}

func splitProperty(line string) (string, string) {
	i := 0
	for i < len(line) && !strings.ContainsRune("=: \t\f", rune(line[i])) {
		if line[i] == '\\' && i+1 < len(line) {
			i++
		}
		i++
	}
	key, _ := decodeProperty(line[:i])
	value := strings.TrimLeft(line[i:], " \t\f")
	if len(value) != 0 && (value[0] == '=' || value[0] == ':') {
		value = strings.TrimLeft(value[1:], " \t\f")
	}
	return key, value
}

func decodeProperty(value string) (string, bool) {
	if !strings.ContainsRune(value, '\\') {
		return value, true
	}
	var decoded strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] != '\\' {
			decoded.WriteByte(value[i])
			continue
		}
		i++
		if i >= len(value) {
			return "", false
		}
		switch value[i] {
		case 'u':
			if i+4 >= len(value) {
				return "", false
			}
			codepoint, err := strconv.ParseUint(value[i+1:i+5], 16, 16)
			if err != nil {
				return "", false
			}
			decoded.WriteRune(rune(codepoint))
			i += 4
		case 't':
			decoded.WriteByte('\t')
		case 'n':
			decoded.WriteByte('\n')
		case 'r':
			decoded.WriteByte('\r')
		case 'f':
			decoded.WriteByte('\f')
		default:
			decoded.WriteByte(value[i])
		}
	}
	return decoded.String(), true
}
