package tlsrecords

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

// ImportZeek reads the JSON form of Zeek's ssl.log for the selected responder.
func ImportZeek(reader io.Reader, scope ImportScope) ([]model.Detection, Report) {
	if !scope.valid() {
		return nil, Report{Incomplete: true, Issues: []Issue{{Code: InvalidZeekScope}}}
	}
	scope.Listener = netip.AddrPortFrom(scope.Listener.Addr().Unmap(), scope.Listener.Port())
	return importRows(reader, connectionRecordLimits, func(i *importer, line int, raw []byte) bool {
		return i.readZeek(line, raw, scope)
	})
}

type zeekResponder struct {
	Address netip.Addr `json:"id.resp_h"`
	Port    uint16     `json:"id.resp_p"`
}

type zeekRecord struct {
	UID         string         `json:"uid"`
	Timestamp   jsontext.Value `json:"ts"`
	Version     string         `json:"version"`
	Cipher      string         `json:"cipher"`
	Curve       string         `json:"curve"`
	Established *bool          `json:"established"`
	Resumed     *bool          `json:"resumed"`
	ServerFUIDs []string       `json:"cert_chain_fuids"`
	ClientFUIDs []string       `json:"client_cert_chain_fuids"`
	ServerFPs   []string       `json:"cert_chain_fps"`
	ClientFPs   []string       `json:"client_cert_chain_fps"`
}

func (i *importer) readZeek(line int, raw []byte, scope ImportScope) bool {
	var responder zeekResponder
	if err := json.Unmarshal(raw, &responder); err != nil || !responder.Address.IsValid() || responder.Address.Zone() != "" || responder.Port == 0 {
		i.addIssue(line, InvalidRecord)
		return false
	}
	if netip.AddrPortFrom(responder.Address.Unmap(), responder.Port) != scope.Listener {
		i.report.RecordsExcluded++
		return false
	}
	var row zeekRecord
	if err := json.Unmarshal(raw, &row); err != nil {
		i.addIssue(line, InvalidConnection)
		return false
	}
	if strings.HasPrefix(row.Version, "DTLS") || strings.HasPrefix(row.Version, "SSL") {
		i.report.RecordsExcluded++
		return false
	}
	fields := negotiation{
		Outcome: "unknown", TLSVersion: zeekVersion(row.Version), Cipher: connectionCipher(row.Cipher), Group: groupName(row.Curve),
		ServerCertificate: zeekCertificate(scope, row.ServerFUIDs, row.ServerFPs),
		ClientCertificate: zeekCertificate(scope, row.ClientFUIDs, row.ClientFPs),
	}
	versionKnown := row.Version == "" || fields.TLSVersion != ""
	if versionKnown && row.Established != nil && *row.Established && row.Resumed != nil {
		fields.Outcome = "success"
		if *row.Resumed {
			fields.Outcome = "resumed"
		}
	}
	at, timestampOK := zeekTimestamp(row.Timestamp)
	usable := timestampOK && versionKnown && (row.Cipher == "" || fields.Cipher != "") && (row.Curve == "" || fields.Group != "")
	if !usable {
		i.addIssue(line, InvalidConnection)
	}
	key := scope.key(zeekAlias(scope, "uid", row.UID))
	if detection := i.addClaim(line, key, claim{Negotiation: fields, ObservedAt: at}); detection != nil {
		detection.Observations[0].Context.Method = "offline-zeek-ssl-log"
		detection.Observations[0].Context.Detector = "zeek-ssl-log"
	}
	return usable
}

func zeekVersion(version string) string {
	switch version {
	case "TLSv10":
		return "1.0"
	case "TLSv11":
		return "1.1"
	case "TLSv12":
		return "1.2"
	case "TLSv13":
		return "1.3"
	default:
		return ""
	}
}

func zeekAlias(scope ImportScope, kind, value string) model.SourceID {
	if value == "" {
		return ""
	}
	digest := sha256.Sum256([]byte(kind + "\x00" + string(scope.Source) + "\x00" + string(scope.Scope) + "\x00" + value))
	return model.SourceID("zeek-" + hex.EncodeToString(digest[:]))
}

func zeekCertificate(scope ImportScope, fuids, fingerprints []string) model.SourceID {
	if len(fuids) != 0 && fuids[0] != "" {
		return zeekAlias(scope, "certificate-id", fuids[0])
	}
	if len(fingerprints) != 0 {
		value := strings.ToLower(strings.ReplaceAll(fingerprints[0], ":", ""))
		switch len(value) {
		case 32, 40, 64, 96, 128:
			if _, err := hex.DecodeString(value); err == nil {
				return zeekAlias(scope, "certificate-fingerprint", value)
			}
		}
	}
	return ""
}

func zeekTimestamp(value jsontext.Value) (time.Time, bool) {
	var observed time.Time
	var ok bool
	switch value.Kind() {
	case 0, 'n':
		return time.Time{}, true
	case '"':
		var timestamp string
		if err := json.Unmarshal(value, &timestamp); err != nil {
			return time.Time{}, false
		}
		var err error
		observed, err = time.Parse(time.RFC3339Nano, timestamp)
		ok = err == nil
	case '0':
		observed, ok = zeekEpoch(string(value))
	default:
		return time.Time{}, false
	}
	observed = observed.UTC()
	if !ok || observed.Year() < 0 || observed.Year() > 9999 {
		return time.Time{}, false
	}
	return observed, true
}

func zeekEpoch(number string) (time.Time, bool) {
	var exponent int64
	if e := strings.IndexAny(number, "eE"); e >= 0 {
		var err error
		// Exponents beyond 32 bits already exceed any useful shift of a bounded input row.
		exponent, err = strconv.ParseInt(number[e+1:], 10, 32)
		if err != nil && !errors.Is(err, strconv.ErrRange) {
			return time.Time{}, false
		}
		number = number[:e]
	}
	mantissa, negative := strings.CutPrefix(number, "-")
	whole, fraction, _ := strings.Cut(mantissa, ".")
	digits := whole + fraction
	significant := strings.TrimLeft(digits, "0")
	point := int64(len(whole)) + exponent - int64(len(digits)-len(significant))
	if significant == "" || point <= -9 {
		return time.Unix(0, 0), true
	}
	if point > 12 {
		return time.Time{}, false
	}
	seconds, nanos := epochParts(significant, int(point))
	if negative {
		seconds, nanos = -seconds, -nanos
	}
	return time.Unix(seconds, nanos), true
}

func epochParts(digits string, point int) (seconds, nanos int64) {
	// Consume the seconds and exactly nine fractional digits, padding with zero
	// on either side of the significant digits as the shifted point requires.
	for i := min(point, 0); i < point+9; i++ {
		var digit int64
		if 0 <= i && i < len(digits) {
			digit = int64(digits[i] - '0')
		}
		if i < point {
			seconds = seconds*10 + digit
		} else {
			nanos = nanos*10 + digit
		}
	}
	return seconds, nanos
}
