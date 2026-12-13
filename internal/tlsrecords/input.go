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
func InputFormat(reader io.ReaderAt, name string, explicit model.TLSRecordsFormat) (model.TLSRecordsFormat, error) {
	var probe [inputProbeBytes]byte
	n, err := reader.ReadAt(probe[:], 0)
	if err != nil && err != io.EOF {
		return "", ErrInputProbe
	}
	if IsCaptureMagic(probe[:n]) {
		if explicit != "" && explicit != model.TLSRecordsCapture {
			return "", errors.New("tls_records.format conflicts with the packet capture header")
		}
		return model.TLSRecordsCapture, nil
	}
	if explicit != "" {
		return explicit, nil
	}
	var format model.TLSRecordsFormat
	for line := range bytes.Lines(probe[:n]) {
		if n == len(probe) && !bytes.HasSuffix(line, []byte{'\n'}) {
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
	if format != "" {
		return format, nil
	}
	switch strings.ToLower(filepath.Base(name)) {
	case "ssl.log", "ssl.json", "ssl.jsonl":
		return model.TLSRecordsZeek, nil
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".pcap", ".pcapng":
		return model.TLSRecordsCapture, nil
	default:
		return model.TLSRecordsJSONL, nil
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
func DefaultScope(reader io.ReaderAt, format model.TLSRecordsFormat) (model.SourceID, error) {
	limit := connectionRecordLimits.bytes
	if format == model.TLSRecordsCapture {
		limit = maxCaptureBytes
	}
	digest := sha256.New()
	_, _ = io.WriteString(digest, string(format)+"\x00")
	if _, err := io.Copy(digest, io.NewSectionReader(reader, 0, int64(limit)+1)); err != nil {
		return "", err
	}
	return model.SourceID("input-" + hex.EncodeToString(digest.Sum(nil))), nil
}
