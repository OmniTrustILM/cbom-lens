// Package tlsrecords imports sanitized, offline TLS connection evidence.
package tlsrecords

import (
	"bufio"
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

type IssueCode string

const (
	InvalidRecord       IssueCode = "invalid-record"
	InvalidConnection   IssueCode = "invalid-connection"
	InvalidRequest      IssueCode = "invalid-request"
	MissingSide         IssueCode = "missing-side"
	UnkeyedConnection   IssueCode = "unkeyed-connection"
	AmbiguousConnection IssueCode = "ambiguous-connection"
	UnmatchedRequest    IssueCode = "unmatched-request"
	InputLimit          IssueCode = "input-limit"
	ReadFailure         IssueCode = "read-failure"
	InvalidCapture      IssueCode = "invalid-capture"
	InvalidCaptureScope IssueCode = "invalid-capture-scope"
	UnsupportedCapture  IssueCode = "unsupported-capture"
	CaptureGap          IssueCode = "capture-gap"
	CaptureCancelled    IssueCode = "capture-cancelled"
	InvalidZeekScope    IssueCode = "invalid-zeek-scope"
)

// Issue identifies a physical line or capture packet without input text.
// A zero position refers to the whole input.
type Issue struct {
	Line int
	Code IssueCode
}

// Report accounts for imported records. Connections is nil when the number
// of distinct connection sides represented by the input is unknown.
type Report struct {
	Capture               bool // Row counts and exact connection totals are unavailable.
	Connections           *int
	RecordsRead           uint64 // Nonblank rows encountered within the processing limits.
	RecordsInspected      uint64 // Rows whose supplied connection or request fields were usable.
	RecordsExcluded       uint64 // Rows outside the selected listener or protocol scope.
	DuplicateObservations int
	MatchedRequests       int
	UnmatchedRequests     int
	Incomplete            bool // Reading stopped before a clean end of input.
	Issues                []Issue
}

type limits struct {
	bytes, lineBytes, lines int
}

func (l limits) exceeded(raw []byte, err error, line, bytesRead int) bool {
	lineSize := len(bytes.TrimSuffix(raw, []byte{'\n'}))
	return bytesRead > l.bytes || lineSize > l.lineBytes || err == bufio.ErrBufferFull || (len(raw) > 0 && line > l.lines)
}

var connectionRecordLimits = limits{bytes: 8 << 20, lineBytes: 32 << 10, lines: 10000}

// Import reads one bounded export. Usable observations preceding malformed
// records or a read failure are included in the result.
func Import(reader io.Reader) ([]model.Detection, Report) {
	return importRecords(reader, connectionRecordLimits)
}

func importRecords(reader io.Reader, limit limits) ([]model.Detection, Report) {
	return importRows(reader, limit, (*importer).read)
}

func importRows(reader io.Reader, limit limits, read func(*importer, int, []byte) bool) ([]model.Detection, Report) {
	capped := &io.LimitedReader{R: reader, N: int64(limit.bytes) + 1}
	buffer := bufio.NewReaderSize(capped, limit.lineBytes+1)
	importer := importer{byKey: make(map[connectionKey]map[claim]struct{})}
	var bytesRead int
	for line := 1; ; line++ {
		raw, err := buffer.ReadSlice('\n')
		bytesRead += len(raw)
		if limit.exceeded(raw, err, line, bytesRead) {
			importer.stop(line, InputLimit)
			break
		}
		record := bytes.TrimSpace(raw)
		readFailed := err != nil && err != io.EOF
		if !readFailed || jsontext.Value(record).IsValid() {
			importer.inspectRow(line, record, read)
		}
		if readFailed {
			importer.stop(line, ReadFailure)
		}
		if err != nil {
			break
		}
	}

	importer.matchRequests()
	if len(importer.report.Issues) == 0 {
		importer.report.Connections = new(len(importer.detections))
	}
	return importer.detections, importer.report
}

type record struct {
	Version      int            `json:"version"`
	Kind         string         `json:"kind"`
	Source       model.SourceID `json:"source"`
	Scope        model.SourceID `json:"scope"`
	Side         string         `json:"side"`
	Connection   jsontext.Value `json:"connection"`
	ClientFacing jsontext.Value `json:"clientFacing"`
	Backend      jsontext.Value `json:"backend"`
}

type importer struct {
	byKey      map[connectionKey]map[claim]struct{}
	requests   []request
	detections []model.Detection
	report     Report
}

type request struct {
	key  connectionKey
	line int
}

func (i *importer) stop(line int, issue IssueCode) {
	i.report.Incomplete = true
	i.addIssue(line, issue)
}

func (i *importer) inspectRow(line int, record []byte, read func(*importer, int, []byte) bool) {
	if len(record) == 0 {
		return
	}
	i.report.RecordsRead++
	if read(i, line, record) {
		i.report.RecordsInspected++
	}
}

func (i *importer) matchRequests() {
	for _, request := range i.requests {
		if len(i.byKey[request.key]) == 1 {
			i.report.MatchedRequests++
		} else {
			i.report.UnmatchedRequests++
			i.addIssue(request.line, UnmatchedRequest)
		}
	}
}

func (i *importer) read(line int, raw []byte) bool {
	var r record
	if err := json.Unmarshal(raw, &r); err != nil || r.Version != 1 || !r.Source.Valid() || !r.Scope.Valid() {
		i.addIssue(line, InvalidRecord)
		return false
	}
	key := connectionKey{Source: r.Source, Scope: r.Scope}
	if r.Kind == "paired" {
		return i.readPair(line, key, r)
	}
	key.Side = inputSide(r.Side)
	if key.Side == "" {
		i.addIssue(line, InvalidRecord)
		return false
	}
	switch r.Kind {
	case "connection":
		return i.readConnection(line, key, r.Connection)
	case "request":
		var identity connectionIdentity
		if err := json.Unmarshal(r.Connection, &identity); err != nil || !identity.valid() || identity.ID == "" {
			i.addIssue(line, InvalidRequest)
			return false
		}
		i.requests = append(i.requests, request{key.with(identity), line})
		return true
	default:
		i.addIssue(line, InvalidRecord)
		return false
	}
}

func (i *importer) readPair(line int, key connectionKey, r record) bool {
	front, back := r.ClientFacing.Kind() > 0 && r.ClientFacing.Kind() != 'n',
		r.Backend.Kind() > 0 && r.Backend.Kind() != 'n'
	if !front && !back {
		i.addIssue(line, InvalidRecord)
		return false
	}
	if !front || !back {
		i.addIssue(line, MissingSide)
	}
	var frontInspected, backInspected bool
	if front {
		key.Side = model.ConnectionClientFacing
		frontInspected = i.readConnection(line, key, r.ClientFacing)
	}
	if back {
		key.Side = model.ConnectionServerFacing
		backInspected = i.readConnection(line, key, r.Backend)
	}
	return (!front || frontInspected) && (!back || backInspected)
}

func (i *importer) readConnection(line int, key connectionKey, raw jsontext.Value) bool {
	var r connectionRecord
	if err := json.Unmarshal(raw, &r); err != nil || !r.valid() {
		i.addIssue(line, InvalidConnection)
		return false
	}
	key = key.with(r.connectionIdentity)
	c, ok := r.claim()
	if !ok {
		i.addIssue(line, InvalidConnection)
		return false
	}
	i.addClaim(line, key, c)
	return true
}

func (i *importer) addClaim(line int, key connectionKey, c claim) *model.Detection {
	if key.ID == "" {
		i.addIssue(line, UnkeyedConnection)
	} else if !i.track(line, key, c) {
		return nil
	}
	i.detections = append(i.detections, c.detection(key, line))
	return &i.detections[len(i.detections)-1]
}

// track returns true for each distinct claim. Conflicting claims remain visible.
func (i *importer) track(line int, key connectionKey, c claim) bool {
	seen := i.byKey[key]
	if seen == nil {
		seen = make(map[claim]struct{})
		i.byKey[key] = seen
	}
	if _, replay := seen[c]; replay {
		i.report.DuplicateObservations++
		return false
	}
	if len(seen) == 1 {
		i.addIssue(line, AmbiguousConnection)
	}
	seen[c] = struct{}{}
	return true
}

func (i *importer) addIssue(line int, code IssueCode) {
	i.report.Issues = append(i.report.Issues, Issue{Line: line, Code: code})
}
