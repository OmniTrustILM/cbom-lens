// Package tlsconfig reads configured TLS settings from section-based ssl_conf files.
package tlsconfig

import (
	"bufio"
	"bytes"
	"cmp"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	maxFileBytes  = 256 << 10
	maxTotalBytes = 1 << 20
	maxLineBytes  = 16 << 10
	maxFiles      = 64
	maxDepth      = 8
	maxProfiles   = 128
	maxIssues     = 64
)

const sectionNamePunctuation = "_.-"

var (
	ErrRoot  = errors.New("cannot open TLS configuration root")
	ErrEntry = errors.New("cannot read TLS configuration entry")
	ErrLimit = errors.New("TLS configuration entry exceeds the input limit")
)

// Position identifies a configuration statement. File is relative to the
// authorized root. Line is the first physical line of the statement, from 1.
type Position struct {
	File    string
	Section string
	Line    int
}

// IssueCode identifies an input problem without exposing its contents.
type IssueCode string

const (
	Malformed          IssueCode = "malformed"
	UnsupportedSyntax  IssueCode = "unsupported-syntax"
	UnresolvedSection  IssueCode = "unresolved-section"
	IncludeUnavailable IssueCode = "include-unavailable"
	IncludeCycle       IssueCode = "include-cycle"
	InputLimit         IssueCode = "input-limit"
)

// Issue locates a problem in section selection or input traversal.
type Issue struct {
	Code   IssueCode
	Source Position
}

// Profile contains settings directly configured in a named ssl_conf profile.
type Profile struct {
	Name       string
	Reference  Position
	Configured []Setting
}

// Result is static evidence. Incomplete means the parser could not determine
// the full selection or precedence. Individual values can also be unresolved.
type Result struct {
	Profiles     []Profile
	Issues       []Issue
	Incomplete   bool
	inputLimited bool
}

// Parse reads entry and its literal includes inside root. The caller chooses
// both the authorized directory and the entry path. Paths use root-relative
// slash notation. If the entry cannot be read, Parse returns an error. For
// recoverable problems it returns partial evidence and source-only issues.
func Parse(root, entry string) (Result, error) {
	dir, err := os.OpenRoot(root)
	if err != nil {
		return Result{}, ErrRoot
	}
	defer func() { _ = dir.Close() }()

	result, _, err := parseRoot(dir, entry)
	return result, err
}

// parseRoot borrows an open root and reports whether a configuration was
// selected, even if no profile could be resolved.
func parseRoot(dir *os.Root, entry string) (Result, bool, error) {
	p := parser{root: dir, sections: make(map[string]section), section: "default"}
	if problem := p.read(entry); problem != "" {
		if problem == InputLimit {
			return Result{}, false, ErrLimit
		}
		return Result{}, false, ErrEntry
	}

	recognized := p.selectProfiles()
	return p.result, recognized, nil
}

type assignment struct {
	key   string
	value string
	order int
	at    Position
}

type section map[string]assignment

func (s section) ordered() []assignment {
	entries := make([]assignment, 0, len(s))
	for _, item := range s {
		entries = append(entries, item)
	}
	slices.SortFunc(entries, func(a, b assignment) int { return cmp.Compare(a.order, b.order) })
	return entries
}

type parser struct {
	root     *os.Root
	sections map[string]section
	section  string
	order    int
	total    int
	files    int
	active   []fs.FileInfo
	result   Result
}

func (p *parser) report(code IssueCode, at Position) {
	p.result.Incomplete = true
	// Retain input limits even when the diagnostic buffer is full.
	p.result.inputLimited = p.result.inputLimited || code == InputLimit
	if len(p.result.Issues) < maxIssues {
		p.result.Issues = append(p.result.Issues, Issue{Code: code, Source: at})
	}
}

func (p *parser) read(path string) IssueCode {
	if len(p.active) >= maxDepth || p.files >= maxFiles || p.total >= maxTotalBytes {
		return InputLimit
	}
	if strings.ContainsAny(path, "$\\\x00") {
		return UnsupportedSyntax
	}
	name, err := filepath.Localize(path)
	if err != nil || name == "." {
		return IncludeUnavailable
	}
	p.files++

	// Reject special files before opening. Recheck the opened descriptor in
	// case the path changed. Root confines relative symlink resolution.
	info, err := p.root.Stat(name)
	if err != nil || !info.Mode().IsRegular() {
		return IncludeUnavailable
	}
	f, err := p.root.OpenFile(name, openFileFlags, 0)
	if err != nil {
		return IncludeUnavailable
	}
	defer func() { _ = f.Close() }()
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return IncludeUnavailable
	}
	for _, active := range p.active {
		if os.SameFile(info, active) {
			return IncludeCycle
		}
	}
	limit := min(maxFileBytes, maxTotalBytes-p.total)
	if info.Size() > int64(limit) {
		return InputLimit
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return IncludeUnavailable
	}
	p.total += len(data)
	if len(data) > limit {
		return InputLimit
	}

	p.active = append(p.active, info)
	p.scan(path, data)
	p.active = p.active[:len(p.active)-1]
	return ""
}

func (p *parser) scan(path string, data []byte) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), maxLineBytes+2)
	var logical strings.Builder
	start, line := 1, 1
	for ; scanner.Scan(); line++ {
		part := scanner.Text()
		at := Position{File: path, Section: p.section, Line: start}
		if logical.Len()+len(part) > maxLineBytes {
			p.report(InputLimit, at)
			return
		}
		if trailingEscape(part) {
			logical.WriteString(part[:len(part)-1])
			continue
		}
		logical.WriteString(part)
		p.statement(strings.TrimSpace(stripComment(logical.String())), at)
		logical.Reset()
		start = line + 1
	}
	at := Position{File: path, Section: p.section, Line: start}
	if scanner.Err() != nil {
		p.report(InputLimit, at)
	} else if start < line {
		p.report(Malformed, at)
	}
}

func trailingEscape(line string) bool {
	return (len(line)-len(strings.TrimRight(line, "\\")))%2 != 0
}

func stripComment(line string) string {
	var quote byte
	for i := 0; i < len(line); i++ {
		switch {
		case line[i] == '\\':
			i++
		case quote != 0:
			if line[i] == quote {
				quote = 0
			}
		case line[i] == '\'' || line[i] == '"':
			quote = line[i]
		case line[i] == '#':
			return line[:i]
		}
	}
	return line
}

func (p *parser) statement(line string, at Position) {
	switch {
	case line == "":
		return
	case strings.HasPrefix(line, "["):
		name := strings.TrimSpace(strings.TrimSuffix(line[1:], "]"))
		if !strings.HasSuffix(line, "]") || !identifier(name, sectionNamePunctuation) {
			p.section = ""
			p.report(Malformed, at)
			return
		}
		p.section = name
		p.ensureSection(name)
	case hasDirectivePrefix(line, ".include"):
		value := strings.TrimSpace(line[len(".include"):])
		value = strings.TrimSpace(strings.TrimPrefix(value, "="))
		path, ok := literal(value)
		if !ok || path == "" {
			p.report(UnsupportedSyntax, at)
			return
		}
		// Remove only dot directories so Localize can still reject parent traversal.
		parts := strings.Split(path, "/")
		file := parts[len(parts)-1]
		dirs := slices.DeleteFunc(parts[:len(parts)-1], func(part string) bool { return part == "." })
		if problem := p.read(strings.Join(append(dirs, file), "/")); problem != "" {
			p.report(problem, at)
		}
	case hasDirectivePrefix(line, ".pragma"):
		p.report(UnsupportedSyntax, at)
	default:
		key, value, ok := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !ok || !identifier(key, "_.-,;") {
			p.report(Malformed, at)
			return
		}
		if p.section == "" {
			return
		}
		p.order++
		p.ensureSection(p.section)[key] = assignment{key: key, value: value, order: p.order, at: at}
	}
}

func hasDirectivePrefix(line, key string) bool {
	rest, found := strings.CutPrefix(line, key)
	return found && (rest == "" || strings.ContainsRune("= \t", rune(rest[0])))
}

func identifier(value, punctuation string) bool {
	return value != "" && strings.IndexFunc(value, func(r rune) bool {
		allowed := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			strings.ContainsRune(punctuation, r)
		return !allowed
	}) < 0
}

func literal(raw string) (string, bool) {
	value := strings.TrimSpace(raw)
	if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[0] == value[len(value)-1] {
		value = value[1 : len(value)-1]
	}
	return value, !strings.ContainsAny(value, "'\"$\\\x00")
}

func (p *parser) ensureSection(name string) section {
	if p.sections[name] == nil {
		p.sections[name] = make(section)
	}
	return p.sections[name]
}

func (p *parser) referencedSection(ref assignment) section {
	name, ok := literal(ref.value)
	if !ok || !identifier(name, sectionNamePunctuation) || p.sections[name] == nil {
		p.report(UnresolvedSection, ref.at)
		return nil
	}
	return p.sections[name]
}

func (p *parser) selectProfiles() bool {
	init, ok := p.sections["default"]["openssl_conf"]
	if !ok {
		return false
	}
	ref, ok := p.referencedSection(init)["ssl_conf"]
	if !ok {
		return false
	}
	for i, item := range p.referencedSection(ref).ordered() {
		if i >= maxProfiles {
			p.report(InputLimit, item.at)
			break
		}
		if selected := p.referencedSection(item); selected != nil {
			p.result.Profiles = append(p.result.Profiles, Profile{
				Name: item.key, Reference: item.at, Configured: configuredSettings(selected),
			})
		}
	}
	return true
}
