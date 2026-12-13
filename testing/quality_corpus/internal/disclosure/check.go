package disclosure

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// A finding identifies a synthetic fixture and a structural path. Field names
// from the artifact are never used as diagnostics because they may be sensitive.
type Finding struct {
	FixtureID string `json:"fixtureId"`
	Path      string `json:"path"`
}

type Probe struct {
	ids      []string
	patterns [][][]byte
}

func NewProbe(fixtures []Fixture) Probe {
	var probe Probe
	for _, fixture := range fixtures {
		probe.ids = append(probe.ids, fixture.ID)
		var patterns [][]byte
		for _, value := range fixture.values {
			if len(value) == 0 {
				continue
			}
			patterns = append(patterns, value)
			for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
				patterns = append(patterns, []byte(encoding.EncodeToString(value)))
			}
			encoded := hex.EncodeToString(value)
			patterns = append(patterns, []byte(encoded), []byte(strings.ToUpper(encoded)), []byte(url.QueryEscape(string(value))))
		}
		if fixture.Material == "credential" {
			if user, password, ok := strings.Cut(string(fixture.Copy), ":"); ok {
				patterns = append(patterns,
					[]byte(url.UserPassword(user, password).String()),
					[]byte(strings.TrimPrefix(url.UserPassword("", password).String(), ":")),
				)
			}
		}
		probe.patterns = append(probe.patterns, patterns)
	}
	return probe
}

var quotedString = regexp.MustCompile(`"(?:[^"\\\r\n]|\\.)*"`)

const (
	maxEmbeddedJSONDepth = 8
	maxEmbeddedJSONBytes = 8 << 20
)

var (
	errEmbeddedJSONDepth = errors.New("embedded JSON depth limit exceeded")
	errEmbeddedJSONBytes = errors.New("embedded JSON byte limit exceeded")
	errDisclosureJSON    = errors.New("could not finish disclosure JSON inspection")
)

// Inspect checks the raw artifact and decoded JSON strings, including keys
// and strings in logs. An error means the artifact could not be fully checked.
// A partial inspection still returns any confirmed findings.
func (p Probe) Inspect(raw []byte) ([]Finding, error) {
	if len(p.ids) == 0 {
		return nil, nil
	}
	paths := make([]string, len(p.ids))
	inspect := func(value []byte, path string) {
		for i, patterns := range p.patterns {
			if paths[i] == "" && slices.ContainsFunc(patterns, func(pattern []byte) bool {
				return bytes.Contains(value, pattern)
			}) {
				paths[i] = path
			}
		}
	}
	scan := artifactScan{inspect: inspect, remainingEmbeddedBytes: maxEmbeddedJSONBytes}
	err := scan.artifact(raw)
	inspect(raw, "$/bytes")
	var findings []Finding
	for i, path := range paths {
		if path != "" {
			findings = append(findings, Finding{FixtureID: p.ids[i], Path: path})
		}
	}
	return findings, err
}

type artifactScan struct {
	inspect                func([]byte, string)
	remainingEmbeddedBytes int
}

func (s *artifactScan) artifact(raw []byte) error {
	if json.Valid(raw) {
		return s.scanJSON(raw, "$", 0)
	}
	for index, line := range bytes.Split(raw, []byte{'\n'}) {
		path := fmt.Sprintf("$/line/%d", index)
		if err := s.line(line, path); err != nil {
			return err
		}
	}
	return nil
}

func (s *artifactScan) line(raw []byte, path string) error {
	if json.Valid(raw) {
		return s.scanJSON(raw, path, 0)
	}
	for i, token := range quotedString.FindAll(raw, -1) {
		var value string
		if json.Unmarshal(token, &value) == nil {
			if err := s.inspectString(value, fmt.Sprintf("%s/quoted/%d", path, i), 0); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *artifactScan) inspectString(value string, path string, depth int) error {
	raw := []byte(value)
	s.inspect(raw, path)
	candidate := bytes.Trim(raw, " \t\r\n")
	if len(candidate) == 0 || strings.IndexByte("{[\"", candidate[0]) < 0 || !json.Valid(candidate) {
		return nil
	}
	if depth >= maxEmbeddedJSONDepth {
		return errEmbeddedJSONDepth
	}
	if len(candidate) > s.remainingEmbeddedBytes {
		return errEmbeddedJSONBytes
	}
	s.remainingEmbeddedBytes -= len(candidate)
	return s.scanJSON(candidate, path+"/json", depth+1)
}

func (s *artifactScan) scanJSON(data []byte, path string, depth int) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	return s.walk(decoder, path, depth)
}

func (s *artifactScan) walk(dec *json.Decoder, path string, depth int) error {
	token, err := dec.Token()
	if err != nil {
		return errDisclosureJSON
	}
	switch token {
	case json.Delim('{'):
		return s.walkObject(dec, path, depth)
	case json.Delim('['):
		for i := 0; dec.More(); i++ {
			if err := s.walk(dec, fmt.Sprintf("%s/array/%d", path, i), depth); err != nil {
				return err
			}
		}
		return finishContainer(dec)
	default:
		if value, ok := token.(string); ok {
			return s.inspectString(value, path, depth)
		}
	}
	return nil
}

// Visit fields in input order so duplicate keys are inspected and artifact
// strings stay out of paths.
func (s *artifactScan) walkObject(dec *json.Decoder, path string, depth int) error {
	for i := 0; dec.More(); i++ {
		field, err := dec.Token()
		name, ok := field.(string)
		if err != nil || !ok {
			return errDisclosureJSON
		}
		fieldPath := fmt.Sprintf("%s/object/%d", path, i)
		if err := s.inspectString(name, fieldPath+"/key", depth); err != nil {
			return err
		}
		if err := s.walk(dec, fieldPath+"/value", depth); err != nil {
			return err
		}
	}
	return finishContainer(dec)
}

func finishContainer(dec *json.Decoder) error {
	if _, err := dec.Token(); err != nil {
		return errDisclosureJSON
	}
	return nil
}
