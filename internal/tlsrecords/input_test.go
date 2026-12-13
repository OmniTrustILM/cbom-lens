package tlsrecords

import (
	"bytes"
	"strings"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

func TestTLSInputFormat(t *testing.T) {
	const zeek = `{"uid":"sample","id.resp_h":"192.0.2.20","id.resp_p":443,"established":false}` + "\n"
	jsonl := string(fixture(t, "paired"))
	for _, test := range []struct {
		name, filename, data string
		explicit, want       model.TLSRecordsFormat
		failure              string
	}{
		{"capture magic", "sample.jsonl", "\xd4\xc3\xb2\xa1", "", model.TLSRecordsCapture, ""},
		{"pcapng magic", "sample", "\x0a\x0d\x0d\x0a", "", model.TLSRecordsCapture, ""},
		{"truncated capture", "saved.PCAPNG", "\x0a\x0d", "", model.TLSRecordsCapture, ""},
		{"legacy with malformed first line", "ssl.log", "{bad\n" + jsonl, "", model.TLSRecordsJSONL, ""},
		{"zeek with malformed first line", "saved.jsonl", "{bad\n" + zeek, "", model.TLSRecordsZeek, ""},
		{"zeek filename", "ssl.log", "\n", "", model.TLSRecordsZeek, ""},
		{"known text overrides suffix", "sample.pcap", zeek, "", model.TLSRecordsZeek, ""},
		{"default", "records.jsonl", "{bad\n", "", model.TLSRecordsJSONL, ""},
		{"mixed input", "ssl.log", zeek + jsonl, "", "", "mixed JSONL and Zeek"},
		{"explicit choice resolves mixed", "ssl.log", zeek + jsonl, model.TLSRecordsZeek, model.TLSRecordsZeek, ""},
		{"explicit text conflicts with capture", "saved", "\xd4\xc3\xb2\xa1", model.TLSRecordsJSONL, "", "conflicts"},
		{"bounded recognition", "records.jsonl", strings.Repeat("\n", inputProbeBytes) + zeek, "", model.TLSRecordsJSONL, ""},
		{"ordinary cutoff omits final object", "records.jsonl", strings.Repeat("\n", inputProbeBytes-len(zeek)+1) + zeek, "", model.TLSRecordsJSONL, ""},
		{"incomplete final object", "records.jsonl", zeek[:len(zeek)-2], "", model.TLSRecordsJSONL, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := InputFormat(strings.NewReader(test.data), test.filename, test.explicit)
			if test.failure != "" {
				require.ErrorContains(t, err, test.failure)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, test.want, got)
		})
	}
}

func TestTLSDefaultScopeIsBoundedAndStable(t *testing.T) {
	data := bytes.Repeat([]byte{1}, connectionRecordLimits.bytes+2)
	first, err := DefaultScope(bytes.NewReader(data), model.TLSRecordsZeek)
	require.NoError(t, err)
	require.True(t, first.Valid())
	data[len(data)-1] = 2
	second, err := DefaultScope(bytes.NewReader(data), model.TLSRecordsZeek)
	require.NoError(t, err)
	require.Equal(t, first, second)
	data[0] = 2
	third, err := DefaultScope(bytes.NewReader(data), model.TLSRecordsZeek)
	require.NoError(t, err)
	require.NotEqual(t, first, third)
}
