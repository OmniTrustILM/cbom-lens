//go:build !sensor_minimal

package dscvrv2

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	mdl "github.com/OmniTrustILM/go-sdk/connector/model/discovery/v2"
	discovery "github.com/OmniTrustILM/go-sdk/connector/provider/discovery/v2"
	"github.com/OmniTrustILM/go-sdk/connector/shared"
	"github.com/google/uuid"
)

const (
	configUUID = "eb87e85b-297c-44f9-8f69-eebc86bf7c65"
	configName = "cbom_lens_scan_configuration"
	linkUUID   = "a29d6d07-17ab-4211-bc66-6c95f9e38842"
	linkName   = "cbom_lens_result_repository_uri"

	checkpointAttributeUUID = "ee025f00-cd89-4d83-b429-b4b93cc40641"
	checkpointAttributeName = "cbom_lens_checkpoint"
)

type checkpoint struct {
	Run     string     `json:"run"`
	Config  string     `json:"config"`
	Source  string     `json:"source"`
	Since   *time.Time `json:"since,omitempty"`
	Until   time.Time  `json:"until,omitzero"`
	Outcome Outcome    `json:"outcome,omitempty"`
}

func (c checkpoint) serial() string {
	return uuid.NewSHA1(uuid.NameSpaceURL, []byte("cbom-lens/discovery/"+c.Run)).URN()
}

type scanScope struct {
	resources     []mdl.Resource
	attributes    []mdl.RequestAttribute
	resourceAttrs map[string][]mdl.RequestAttribute
}

// The model config loaders share a CUE context.
var scanConfigMu sync.Mutex

func configurationAttribute() mdl.BaseAttributeDto {
	attr := mdl.NewDataAttributeV3(configUUID, configName, 3, mdl.ATTRIBUTETYPE_DATA, mdl.ATTRIBUTECONTENTTYPE_CODEBLOCK,
		*mdl.NewDataAttributeProperties("CBOM-Lens scan configuration", true, false, false, false, false, false), mdl.ATTRIBUTEVERSION_V3)
	attr.Description = new("Optional YAML scan settings. When omitted, the Lens startup scan settings apply.")
	definition := mdl.DataAttributeV3AsBaseAttributeDtoV3(attr)
	return mdl.BaseAttributeDtoV3AsBaseAttributeDto(&definition)
}

func (p *Provider) SupportedResources(context.Context) ([]mdl.DiscoverySupportedResourceDto, error) {
	return []mdl.DiscoverySupportedResourceDto{{Resource: mdl.RESOURCE_CERTIFICATES}}, nil
}

func (p *Provider) RunAttributes(context.Context) ([]mdl.BaseAttributeDto, error) {
	return []mdl.BaseAttributeDto{configurationAttribute()}, nil
}

func (p *Provider) ResourceAttributes(_ context.Context, resource mdl.Resource) ([]mdl.BaseAttributeDto, error) {
	if resource != mdl.RESOURCE_CERTIFICATES {
		return nil, discovery.ErrResourceNotSupported
	}
	return nil, nil
}

func (p *Provider) resolve(run string, scope scanScope) (model.Scan, string, error) {
	if uuid.Validate(run) != nil {
		return model.Scan{}, "", invalid("runId must be a UUID")
	}
	if len(scope.resources) != 1 || scope.resources[0] != mdl.RESOURCE_CERTIFICATES {
		return model.Scan{}, "", invalid("select the certificates compatibility resource")
	}
	for resource, attrs := range scope.resourceAttrs {
		if resource != string(mdl.RESOURCE_CERTIFICATES) || len(attrs) != 0 {
			return model.Scan{}, "", invalid("the compatibility resource has no resource attributes")
		}
	}
	scan, err := p.loadScan(scope.attributes)
	if err != nil {
		return model.Scan{}, "", err
	}
	bindingScan := scan
	bindingScan.Service = model.ServiceFields{}
	raw, err := json.Marshal(bindingScan)
	if err != nil {
		return model.Scan{}, "", shared.Internal("INTERNAL_SERVER_ERROR", "cannot identify the scan configuration")
	}
	binding := p.sign("config", []byte(run), []byte(p.repo.uploadURL.String()), raw)
	return scan, base64.RawURLEncoding.EncodeToString(binding), nil
}

func (p *Provider) loadScan(attrs []mdl.RequestAttribute) (model.Scan, error) {
	if len(attrs) == 0 {
		return p.cfg.DefaultScan, nil
	}
	if len(attrs) != 1 {
		return model.Scan{}, invalid("at most one CBOM-Lens scan configuration attribute is supported")
	}
	code, ok := configurationCode(attrs[0])
	if !ok {
		return model.Scan{}, invalid("expected the CBOM-Lens YAML scan configuration attribute")
	}
	if code == "" {
		return p.cfg.DefaultScan, nil
	}
	if len(code) > base64.StdEncoding.EncodedLen(maxConfigurationBytes) {
		return model.Scan{}, invalid("the CBOM-Lens scan configuration is too large")
	}
	raw, err := base64.StdEncoding.DecodeString(code)
	if err != nil || len(raw) > maxConfigurationBytes {
		return model.Scan{}, invalid("the CBOM-Lens scan configuration must be base64-encoded YAML")
	}

	scanConfigMu.Lock()
	defer scanConfigMu.Unlock()
	cfg, err := model.LoadScanConfig(bytes.NewReader(raw))
	if err != nil {
		return model.Scan{}, invalid("the CBOM-Lens scan configuration YAML is invalid")
	}
	return cfg, nil
}

const maxConfigurationBytes = 64 * 1024

func configurationCode(attr mdl.RequestAttribute) (string, bool) {
	v := attr.RequestAttributeV3
	if v == nil || v.Uuid != configUUID || v.Name != configName ||
		v.ContentType != mdl.ATTRIBUTECONTENTTYPE_CODEBLOCK || len(v.Content) > 1 {
		return "", false
	}
	if len(v.Content) == 0 {
		return "", true
	}
	c := v.Content[0].CodeBlockAttributeContentV3
	if c == nil || c.Reference != nil || c.ContentType != mdl.ATTRIBUTECONTENTTYPE_CODEBLOCK {
		return "", false
	}
	return c.Data.Code, c.Data.Language == mdl.PROGRAMMINGLANGUAGEENUM_YAML
}

func stringMetadata(id, name, label, value string, visible bool) mdl.MetadataAttribute {
	attr := mdl.NewMetadataAttributeV3(id, name, 3, mdl.ATTRIBUTETYPE_META, mdl.ATTRIBUTECONTENTTYPE_STRING,
		*mdl.NewMetadataAttributeProperties(label, visible), mdl.ATTRIBUTEVERSION_V3)
	attr.Content = []mdl.BaseAttributeContentDtoV3{mdl.StringAttributeContentV3AsBaseAttributeContentDtoV3(
		mdl.NewStringAttributeContentV3(value, mdl.ATTRIBUTECONTENTTYPE_STRING),
	)}
	return mdl.MetadataAttributeV3AsMetadataAttribute(attr)
}

func (p *Provider) source(ctx context.Context, cfg model.Scan) (string, error) {
	if ctx.Err() != nil {
		return "", discovery.ErrBusy
	}
	if p.cfg.SourceIdentity == nil {
		return "", nil
	}
	source, err := p.cfg.SourceIdentity(ctx, cfg)
	if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return "", discovery.ErrBusy
	}
	if err != nil {
		return "", invalid("cannot identify the configured scan inputs")
	}
	return base64.RawURLEncoding.EncodeToString(p.sign("source", []byte(source))), nil
}

func (p *Provider) matchSource(ctx context.Context, cp checkpoint, scan model.Scan) error {
	source, err := p.source(ctx, scan)
	if err != nil {
		return err
	}
	if !hmac.Equal([]byte(source), []byte(cp.Source)) {
		return invalid("the discovery source identity changed")
	}
	return nil
}

func (p *Provider) replayRun(req *mdl.DiscoveryRunRequestDto) (checkpoint, error) {
	scope := scanScope{req.Resources, req.Attributes, req.ResourceAttributes}
	cp, _, err := p.replay(req.RunId, req.Checkpoint, scope)
	return cp, err
}

func (p *Provider) replay(run string, attrs []mdl.MetadataAttribute, scope scanScope) (checkpoint, model.Scan, error) {
	cp, ok := p.decode(attrs)
	if !ok || cp.Run != run {
		return checkpoint{}, model.Scan{}, invalid("invalid discovery checkpoint for this run")
	}
	scan, binding, err := p.resolve(run, scope)
	if err != nil {
		return checkpoint{}, model.Scan{}, err
	}
	if !hmac.Equal([]byte(binding), []byte(cp.Config)) {
		return checkpoint{}, model.Scan{}, invalid("the discovery source configuration changed")
	}
	return cp, scan, nil
}

func (p *Provider) encode(cp checkpoint) []mdl.MetadataAttribute {
	// All time values come from the clock or a decoded ISO-8601 timestamp.
	raw, _ := json.Marshal(cp)
	text := base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString(p.sign("checkpoint", raw))
	return []mdl.MetadataAttribute{stringMetadata(checkpointAttributeUUID, checkpointAttributeName, "Lens checkpoint", text, false)}
}

func (p *Provider) decode(attrs []mdl.MetadataAttribute) (checkpoint, bool) {
	var cp checkpoint
	if len(attrs) != 1 || attrs[0].MetadataAttributeV3 == nil {
		return cp, false
	}
	attr := attrs[0].MetadataAttributeV3
	if attr.Uuid != checkpointAttributeUUID || attr.Name != checkpointAttributeName || attr.ContentType != mdl.ATTRIBUTECONTENTTYPE_STRING ||
		attr.Type != mdl.ATTRIBUTETYPE_META || len(attr.Content) != 1 {
		return cp, false
	}
	content := attr.Content[0].StringAttributeContentV3
	if content == nil || len(content.Data) > 1024 {
		return cp, false
	}
	payload, signature, ok := strings.Cut(content.Data, ".")
	if !ok {
		return cp, false
	}
	raw, rawErr := base64.RawURLEncoding.DecodeString(payload)
	mac, macErr := base64.RawURLEncoding.DecodeString(signature)
	if rawErr != nil || macErr != nil || !hmac.Equal(mac, p.sign("checkpoint", raw)) {
		return cp, false
	}
	if err := json.Unmarshal(raw, &cp); err != nil {
		return cp, false
	}
	return cp, true
}

func (p *Provider) sign(domain string, parts ...[]byte) []byte {
	mac := hmac.New(sha256.New, p.cfg.CheckpointKey)
	mac.Write([]byte("cbom-lens-discovery-v2/" + domain + "\x00"))
	for _, part := range parts {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(part)))
		mac.Write(size[:])
		mac.Write(part)
	}
	return mac.Sum(nil)
}
