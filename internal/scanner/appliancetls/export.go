// Package appliancetls reads offline appliance TLS configuration snapshots.
package appliancetls

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

const (
	F5Format            = "f5-bigip-icontrol-rest-v1"
	ExportProperty      = "cbom-lens:appliance-tls:export:v1"
	maxExportBytes      = 2 << 20
	maxJSONDepth        = 64
	maxObjects          = 4096
	maxInheritance      = 32
	maxCertificateChain = 16
)

var (
	ErrInvalid = errors.New("invalid appliance TLS export")
	ErrLimit   = errors.New("appliance TLS export exceeds an input limit")
	ErrRead    = errors.New("cannot read appliance TLS export")
)

// F5Snapshot is the selected configuration from one BIG-IP snapshot.
type F5Snapshot struct {
	Format            string                  `json:"format"`
	Source            model.SourceID          `json:"source"`
	Revision          model.SourceID          `json:"revision"`
	Virtuals          F5Collection[F5Virtual] `json:"virtuals"`
	ClientSSLProfiles F5Collection[F5Profile] `json:"clientSSLProfiles"`
	ServerSSLProfiles F5Collection[F5Profile] `json:"serverSSLProfiles"`
	Certificates      F5Collection[F5Object]  `json:"certificates"`
	NonTLSProfiles    []string                `json:"nonTLSProfiles"`
	Passthrough       []string                `json:"passthrough"`

	DeclaredProfileFields bool `json:"declaredProfileFields"`
}

// F5Collection holds the objects in one BIG-IP configuration collection.
type F5Collection[T any] struct {
	Items []T `json:"items"`
}

// F5Object carries the exact BIG-IP object identity.
type F5Object struct {
	FullPath string `json:"fullPath"`
}

func (o F5Object) ref() string { return o.FullPath }

// F5Virtual carries a listener and its complete binding subcollection.
type F5Virtual struct {
	F5Object
	Pool     string                  `json:"pool"`
	Profiles F5Collection[F5Binding] `json:"profilesReference"`
}

// F5Binding identifies a profile bound to a listener and its context.
type F5Binding struct {
	F5Object
	Context string `json:"context"`
}

// F5Profile carries the supported fields from a client or server SSL profile.
type F5Profile struct {
	F5Object
	DefaultsFrom          string                   `json:"defaultsFrom"`
	Mode                  *string                  `json:"mode"`
	Ciphers               *string                  `json:"ciphers"`
	CipherGroup           *string                  `json:"cipherGroup"`
	ProxySSL              *string                  `json:"proxySsl"`
	ProxySSLPassthrough   *string                  `json:"proxySslPassthrough"`
	SSLForwardProxy       *string                  `json:"sslForwardProxy"`
	SSLForwardProxyBypass *string                  `json:"sslForwardProxyBypass"`
	Cert                  *string                  `json:"cert"`
	CertKeyChain          []F5CertificateReference `json:"certKeyChain"`
}

// F5CertificateReference identifies a certificate in a profile's key chain.
type F5CertificateReference struct {
	Cert string `json:"cert"`
}

// Export holds configuration evidence and source positions from one snapshot.
type Export struct {
	Format string         `json:"format"`
	Source model.SourceID `json:"source,omitempty"`
	model.TLSConfiguration
}

type object = model.TLSConfigurationObject
type issue = model.TLSConfigurationIssue

// Property renders the source snapshot as a standalone CycloneDX metadata property.
func (e Export) Property() (cdx.Property, error) {
	data, err := json.Marshal(e)
	if err != nil {
		return cdx.Property{}, err
	}
	return cdx.Property{Name: ExportProperty, Value: string(data)}, nil
}

// Parse reads one bounded JSON export. Parse errors do not include input text.
func Parse(reader io.Reader) (Export, error) {
	data, err := io.ReadAll(io.LimitReader(reader, maxExportBytes+1))
	if err != nil {
		return Export{}, ErrRead
	}
	if len(data) > maxExportBytes {
		return Export{}, ErrLimit
	}
	if err := checkJSONDepth(data); err != nil {
		return Export{}, err
	}

	var input F5Snapshot
	if jsonv2.Unmarshal(data, &input) != nil {
		return Export{}, ErrInvalid
	}
	return ResolveF5Snapshot(input)
}

// ResolveF5Snapshot validates selected BIG-IP objects and resolves their configuration evidence.
func ResolveF5Snapshot(input F5Snapshot) (Export, error) {
	if input.Format != F5Format || input.Virtuals.Items == nil ||
		(input.Source != "" && !input.Source.Valid()) || (input.Revision != "" && !input.Revision.Valid()) {
		return Export{}, ErrInvalid
	}
	if count, ok := input.objectCount(); !ok || count > maxObjects {
		return Export{}, ErrLimit
	}
	return resolve(input), nil
}

func checkJSONDepth(data []byte) error {
	decoder := jsontext.NewDecoder(bytes.NewReader(data))
	for {
		_, err := decoder.ReadToken()
		switch err {
		case nil:
			if decoder.StackDepth() > maxJSONDepth {
				return ErrLimit
			}
		case io.EOF:
			return nil
		default:
			return ErrInvalid
		}
	}
}

func (f F5Snapshot) objectCount() (int, bool) {
	count := len(f.Virtuals.Items) + len(f.ClientSSLProfiles.Items) + len(f.ServerSSLProfiles.Items) +
		len(f.Certificates.Items) + len(f.Passthrough) + len(f.NonTLSProfiles)
	for _, virtual := range f.Virtuals.Items {
		count += len(virtual.Profiles.Items)
	}
	for _, profiles := range [][]F5Profile{f.ClientSSLProfiles.Items, f.ServerSSLProfiles.Items} {
		for _, profile := range profiles {
			if len(profile.CertKeyChain) > maxCertificateChain {
				return 0, false
			}
			count += len(profile.CertKeyChain)
		}
	}
	return count, true
}

type definition[T any] struct {
	object
	raw       T
	ambiguous bool
}

var pathPart = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)

// ValidF5Reference reports whether a path is a scoped BIG-IP object reference.
func ValidF5Reference(ref string) bool {
	if len(ref) > 256 || !strings.HasPrefix(ref, "/") {
		return false
	}
	parts := strings.Split(ref[1:], "/")
	if len(parts) < 2 {
		return false
	}
	for _, part := range parts {
		if !pathPart.MatchString(part) {
			return false
		}
	}
	return true
}

func addIssue(e *Export, code, owner, ref, position string, side model.ConnectionSide) {
	e.Issues = append(e.Issues, issue{Code: code, Owner: owner, Reference: ref, Position: position, Side: side})
}

func index[T interface{ ref() string }](e *Export, items []T, collection, kind string, side model.ConnectionSide) map[string]definition[T] {
	out := make(map[string]definition[T], len(items))
	for i, raw := range items {
		ref := raw.ref()
		position := fmt.Sprintf("/%s/items/%d", collection, i)
		if !ValidF5Reference(ref) {
			addIssue(e, "invalid-"+kind, "", "", position, side)
			continue
		}
		partition, _, _ := strings.Cut(ref[1:], "/")
		definition := definition[T]{object: object{Ref: ref, Scope: partition, Position: position}, raw: raw}
		if previous, found := out[ref]; found {
			if !previous.ambiguous {
				addIssue(e, "conflicting-"+kind, ref, ref, previous.Position, side)
			}
			addIssue(e, "conflicting-"+kind, ref, ref, position, side)
			definition.ambiguous = true
		}
		out[ref] = definition
	}
	return out
}
