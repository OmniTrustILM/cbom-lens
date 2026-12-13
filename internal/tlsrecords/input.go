package tlsrecords

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"path/filepath"
	"strings"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

const inputProbeBytes = 64 << 10

var ErrInputProbe = errors.New("could not read TLS records input")

// InputFormat recognizes capture magic or complete text rows in a bounded prefix.
// A format returned with ErrInputProbe was inferred from a partial read.
func InputFormat(reader io.ReaderAt, name string, explicit model.TLSRecordsFormat) (model.TLSRecordsFormat, error) {
	var probe [inputProbeBytes]byte
	n, err := reader.ReadAt(probe[:], 0)
	failed := err != nil && !errors.Is(err, io.EOF)
	if failed && n == 0 {
		return "", ErrInputProbe
	}
	format, err := probeInputFormat(probe[:n], name, explicit, !failed && n == len(probe))
	if failed && err == nil {
		err = ErrInputProbe
	}
	return format, err
}

func probeInputFormat(prefix []byte, name string, explicit model.TLSRecordsFormat, truncated bool) (model.TLSRecordsFormat, error) {
	if IsCaptureMagic(prefix) {
		if explicit != "" && explicit != model.TLSRecordsCapture {
			return "", errors.New("tls_records.format conflicts with the packet capture header")
		}
		return model.TLSRecordsCapture, nil
	}
	if explicit != "" {
		return explicit, nil
	}
	format, err := probeTextFormat(prefix, truncated)
	if err != nil || format != "" {
		return format, err
	}
	return formatByFilename(name), nil
}

func probeTextFormat(prefix []byte, truncated bool) (model.TLSRecordsFormat, error) {
	var format model.TLSRecordsFormat
	for line := range bytes.Lines(prefix) {
		if truncated && !bytes.HasSuffix(line, []byte{'\n'}) {
			break
		}
		candidate := textRecordFormat(line)
		if candidate == "" {
			continue
		}
		if format != "" && candidate != format {
			return "", errors.New("TLS records input has mixed JSONL and Zeek rows; set tls_records.format for the intended input")
		}
		format = candidate
	}
	return format, nil
}

func formatByFilename(name string) model.TLSRecordsFormat {
	switch strings.ToLower(filepath.Base(name)) {
	case "ssl.log", "ssl.json", "ssl.jsonl":
		return model.TLSRecordsZeek
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".pcap", ".pcapng":
		return model.TLSRecordsCapture
	default:
		return model.TLSRecordsJSONL
	}
}

func textRecordFormat(raw []byte) model.TLSRecordsFormat {
	var fields map[string]jsontext.Value
	if raw = bytes.TrimSpace(raw); len(raw) == 0 || json.Unmarshal(raw, &fields) != nil {
		return ""
	}
	switch string(fields["kind"]) {
	case `"paired"`, `"connection"`, `"request"`:
		return model.TLSRecordsJSONL
	}
	if fields["id.resp_h"].Kind() != '"' || fields["id.resp_p"].Kind() != '0' {
		return ""
	}
	for _, key := range []string{"version", "cipher", "curve", "established", "resumed", "cert_chain_fuids", "cert_chain_fps"} {
		if _, exists := fields[key]; exists {
			return model.TLSRecordsZeek
		}
	}
	return ""
}

// DefaultScope derives an opaque namespace from the bounded input prefix.
// An alias returned with ErrInputProbe covers only the readable prefix.
func DefaultScope(reader io.ReaderAt, format model.TLSRecordsFormat) (model.SourceID, error) {
	limit := connectionRecordLimits.bytes
	if format == model.TLSRecordsCapture {
		limit = maxCaptureBytes
	}
	digest := sha256.New()
	_, _ = io.WriteString(digest, string(format)+"\x00")
	n, err := io.Copy(digest, io.NewSectionReader(reader, 0, int64(limit)+1))
	sum := digest.Sum(nil)
	if err != nil {
		if n == 0 {
			return "", ErrInputProbe
		}
		partial := sha256.Sum256(append([]byte("read-failure\x00"), sum...))
		return model.SourceID("input-" + hex.EncodeToString(partial[:])), ErrInputProbe
	}
	return model.SourceID("input-" + hex.EncodeToString(sum)), nil
}
