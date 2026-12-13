package tlsconfig

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

const propertyPrefix = "cbom-lens:tls-config:"

type configuration struct {
	root     string
	entry    string
	location string
	sourceID string
	result   Result
}

var errIncomplete = errors.New("TLS configuration inspection was incomplete")

// DetectEntry looks for section-based TLS configuration in a filesystem entry.
func DetectEntry(ctx context.Context, entry model.Entry) []model.Detection {
	detections, _ := detectEntry(ctx, entry, "")
	return detections
}

// EntryDetector binds TLS configuration references to the local source namespace.
func EntryDetector(sourceID string) func(context.Context, model.Entry) []model.Detection {
	return func(ctx context.Context, entry model.Entry) []model.Detection {
		detections, _ := detectEntry(ctx, entry, sourceID)
		return detections
	}
}

// EntryDetectorWithError also reports when TLS configuration inspection was incomplete.
func EntryDetectorWithError(sourceID string) func(context.Context, model.Entry) ([]model.Detection, error) {
	return func(ctx context.Context, entry model.Entry) ([]model.Detection, error) {
		return detectEntry(ctx, entry, sourceID)
	}
}

func detectEntry(ctx context.Context, entry model.Entry, sourceID string) ([]model.Detection, error) {
	config, ok, err := discoverEntry(ctx, entry)
	if err == nil && config.result.Incomplete {
		err = errIncomplete
		if slices.ContainsFunc(config.result.Issues, func(issue Issue) bool { return issue.Code == InputLimit }) {
			err = ErrLimit
		}
	}
	if !ok {
		return nil, err
	}
	config.sourceID = sourceID
	return []model.Detection{config.detection()}, err
}

func discoverEntry(ctx context.Context, entry model.Entry) (configuration, bool, error) {
	source, ok := entry.(interface{ FilesystemSource() (*os.Root, string) })
	if !ok {
		return configuration{}, false, nil
	}
	root, name := source.FilesystemSource()
	if root == nil {
		return configuration{}, false, nil
	}
	switch strings.ToLower(path.Ext(name)) {
	case ".cnf", ".conf":
	default:
		return configuration{}, false, nil
	}

	result, recognized, err := parseRoot(root, name)
	if err != nil {
		code := IssueCode("entry-unavailable")
		if err == ErrLimit {
			code = InputLimit
		}
		slog.DebugContext(ctx, "TLS configuration entry could not be parsed", "code", code)
		return configuration{}, false, err
	}
	if !recognized {
		return configuration{result: result}, false, nil
	}

	rootName, err := filepath.Abs(root.Name())
	if err != nil {
		rootName = filepath.Clean(root.Name())
	}
	return configuration{root: rootName, entry: name, location: entry.Location(), result: result}, true, nil
}

type positionRecord struct {
	File    string `json:"file"`
	Section string `json:"section"`
	Line    int    `json:"line,omitempty"`
}

type sourceRecord struct {
	Root      string          `json:"root"`
	Entry     string          `json:"entry"`
	Profile   string          `json:"profile,omitempty"`
	Reference *positionRecord `json:"reference,omitempty"`
}

type settingRecord struct {
	Kind   Kind           `json:"kind"`
	Status string         `json:"status"`
	Source positionRecord `json:"source"`
	Values []string       `json:"values,omitempty"`
}

type issueRecord struct {
	Code   IssueCode      `json:"code"`
	Source positionRecord `json:"source"`
}

func (c configuration) detection() model.Detection {
	detection := model.Detection{Source: "TLS-CONFIG", Location: c.location}
	entrySource := sourceRecord{Root: c.root, Entry: c.entry}
	for _, profile := range c.result.Profiles {
		source := entrySource
		reference := positionRecord(profile.Reference)
		source.Profile, source.Reference = profile.Name, &reference
		component := c.component(source, "profile", "TLS configuration "+profile.Name)
		detection.Components = append(detection.Components, component)
		detection.Observations = append(detection.Observations, c.observation(source, component.BOMRef, profile.Reference))

		for _, setting := range profile.Configured {
			record := settingRecord{Kind: setting.Kind, Status: "resolved", Source: positionRecord(setting.Source)}
			if setting.Unresolved {
				record.Status = "unresolved"
			}
			ref := component.BOMRef
			switch setting.Kind {
			case CipherString, Ciphersuites:
				cipher := c.cipherComponent(source, setting)
				*cipher.Properties = append(*cipher.Properties, recordProperty("setting", record))
				detection.Components = append(detection.Components, cipher)
				ref = cipher.BOMRef
			default:
				record.Values = setting.Values
				*component.Properties = append(*component.Properties, recordProperty("setting", record))
			}
			detection.Observations = append(detection.Observations, c.observation(source, ref, setting.Source))
		}
	}
	if c.result.Incomplete {
		diagnostics := c.component(entrySource, "diagnostics", "TLS configuration diagnostics")
		for _, issue := range c.result.Issues {
			record := issueRecord{Code: issue.Code, Source: positionRecord(issue.Source)}
			*diagnostics.Properties = append(*diagnostics.Properties, recordProperty("issue", record))
			detection.Observations = append(detection.Observations, c.observation(entrySource, diagnostics.BOMRef, issue.Source))
		}
		detection.Components = append(detection.Components, diagnostics)
	}
	return detection
}

func (c configuration) observation(s sourceRecord, assetRef string, position Position) model.Observation {
	observation := model.FilesystemObservation(s.Root, cmp.Or(position.File, s.Entry))
	observation.AssetRef = assetRef
	observation.Symbol = position.Section
	if position.Line > 0 {
		observation.Line = new(position.Line)
	}
	observation.Context.Method = "file-parse"
	observation.Context.Detector = "tls-config"
	observation.Context.Role = model.EvidenceConfiguration
	observation.Context.Origin.Source = c.sourceID
	observation.Context.Target.Ref = url.PathEscape(s.Entry)
	if s.Profile != "" {
		observation.Context.Target.Ref += "#" + url.PathEscape(s.Profile)
	}
	return observation
}

func (c configuration) cipherComponent(source sourceRecord, setting Setting) cdx.Component {
	scope, version := "tls-1.2-and-earlier", ""
	if setting.Kind == Ciphersuites {
		scope, version = "tls-1.3", "1.3"
	}
	component := c.component(source, scope, "TLS configuration "+source.Profile+" "+string(setting.Kind))
	*component.Properties = append(*component.Properties, cdx.Property{Name: propertyPrefix + "scope", Value: scope})
	protocol := component.CryptoProperties.ProtocolProperties
	protocol.Version = version
	if !setting.Unresolved {
		suites := make([]cdx.CipherSuite, len(setting.Values))
		for i, name := range setting.Values {
			suites[i] = cdx.CipherSuite{Name: name}
		}
		protocol.CipherSuites = &suites
	}
	return component
}

func (c configuration) component(source sourceRecord, scope, name string) cdx.Component {
	ref := "crypto/protocol/tls-config@" + url.PathEscape(source.Root) + "/" +
		url.PathEscape(source.Entry) + "/" + url.PathEscape(source.Profile) + "/" + scope
	if c.sourceID != "" {
		ref += "/source/" + url.PathEscape(c.sourceID)
	}
	properties := []cdx.Property{
		{Name: propertyPrefix + "evidence", Value: "configured"},
		recordProperty("source", source),
	}
	if c.result.Incomplete {
		properties = append(properties, cdx.Property{Name: propertyPrefix + "incomplete", Value: "true"})
	}
	return cdx.Component{
		BOMRef: ref, Name: name, Type: cdx.ComponentTypeCryptographicAsset, Properties: &properties,
		CryptoProperties: &cdx.CryptoProperties{
			AssetType:          cdx.CryptoAssetTypeProtocol,
			ProtocolProperties: &cdx.CryptoProtocolProperties{Type: cdx.CryptoProtocolTypeTLS},
		},
	}
}

func recordProperty(suffix string, record any) cdx.Property {
	encoded, _ := json.Marshal(record) // Records contain only JSON-compatible fields.
	return cdx.Property{Name: propertyPrefix + suffix, Value: string(encoded)}
}
