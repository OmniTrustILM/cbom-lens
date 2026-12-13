package disclosure

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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

// Inspect checks the raw artifact and the decoded strings, including object
// keys and the JSON strings in newline-delimited or ordinary text logs.
func (p Probe) Inspect(raw []byte) []Finding {
	if len(p.ids) == 0 {
		return nil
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
	scanArtifact(raw, inspect)
	inspect(raw, "$/bytes")
	var findings []Finding
	for i, path := range paths {
		if path != "" {
			findings = append(findings, Finding{FixtureID: p.ids[i], Path: path})
		}
	}
	return findings
}

func scanArtifact(raw []byte, inspect func([]byte, string)) {
	if json.Valid(raw) {
		scanJSON(raw, "$", inspect)
		return
	}
	for index, line := range bytes.Split(raw, []byte{'\n'}) {
		path := fmt.Sprintf("$/line/%d", index)
		if json.Valid(line) {
			scanJSON(line, path, inspect)
			continue
		}
		for i, token := range quotedString.FindAll(line, -1) {
			var value string
			if json.Unmarshal(token, &value) == nil {
				inspect([]byte(value), fmt.Sprintf("%s/quoted/%d", path, i))
			}
		}
	}
}

func scanJSON(data []byte, path string, inspect func([]byte, string)) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	walk(decoder, path, inspect)
}

// The caller passes a syntactically valid JSON value. Object fields use input
// order so duplicate fields are checked and artifact strings stay out of paths.
func walk(dec *json.Decoder, path string, inspect func([]byte, string)) {
	token, err := dec.Token()
	if err != nil {
		return
	}
	switch token {
	case json.Delim('{'):
		for i := 0; dec.More(); i++ {
			field, _ := dec.Token()
			fieldPath := fmt.Sprintf("%s/object/%d", path, i)
			if name, ok := field.(string); ok {
				inspect([]byte(name), fieldPath+"/key")
			}
			walk(dec, fieldPath+"/value", inspect)
		}
		_, _ = dec.Token()
	case json.Delim('['):
		for i := 0; dec.More(); i++ {
			walk(dec, fmt.Sprintf("%s/array/%d", path, i), inspect)
		}
		_, _ = dec.Token()
	default:
		if value, ok := token.(string); ok {
			inspect([]byte(value), path)
		}
	}
}
