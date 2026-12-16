//go:build !sensor_minimal

package dscvrv2

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	attrmodel "github.com/OmniTrustILM/go-sdk/connector/model/attributes/v2"
	mdl "github.com/OmniTrustILM/go-sdk/connector/model/discovery/v2"
	attributes "github.com/OmniTrustILM/go-sdk/connector/provider/attributes/v2"
	discovery "github.com/OmniTrustILM/go-sdk/connector/provider/discovery/v2"
	"github.com/OmniTrustILM/go-sdk/connector/shared"
	"github.com/OmniTrustILM/go-sdk/connector/shared/handlerbase"
)

const (
	checkpointed            = mdl.DISCOVERYDELIVERYMODE_CHECKPOINTED
	revisionConflictMessage = "the repository revision conflicts with this run"
	resultsTimeout          = 18 * time.Second
	publicationReserve      = 2 * repositoryRequestTimeout
)

var errScanBudget = errors.New("discovery scan exceeded its work budget")

// Window is the time range fixed by the checkpoint. Since is exclusive, Until
// inclusive. A nil Since requests a full scan.
type Window struct {
	Since *time.Time
	Until time.Time
}

// Outcome distinguishes useful coverage, an empty full scan, incomplete
// coverage and an incremental window with no changes.
type Outcome string

const (
	OutcomeComplete  Outcome = "Complete"
	OutcomeEmpty     Outcome = "Empty scan"
	OutcomePartial   Outcome = "Partial coverage"
	OutcomeNoChanges Outcome = "No changes"
	scanFailed       Outcome = "Scan failed"
	uploadFailed     Outcome = "Publication failed"
	incompleteWindow Outcome = "Incomplete incremental coverage"
)

func (o Outcome) failed() bool {
	return o == scanFailed || o == uploadFailed || o == incompleteWindow
}

func (o Outcome) published() bool {
	return o == OutcomeComplete || o == OutcomeEmpty || o == OutcomePartial
}

type ScanResult struct {
	Document []byte
	Outcome  Outcome
}

// Config supplies the same defaults and key to each replica. Scan and
// SourceIdentity must honour context cancellation, and treat their scan
// configuration as read-only.
type Config struct {
	DefaultScan      model.Scan
	RepositoryURL    *url.URL
	CheckpointKey    []byte
	ConnectorVersion string
	Incremental      func(model.Scan) bool
	SourceIdentity   func(context.Context, model.Scan) (string, error)
	Scan             func(context.Context, model.Scan, Window) (ScanResult, error)
	// CopyPublished optionally mirrors authenticated repository bytes locally.
	CopyPublished func(context.Context, string, []byte) error
}

type Provider struct {
	cfg  Config
	repo repository
	now  func() time.Time
}

var _ discovery.Provider = (*Provider)(nil)

func New(cfg Config) (*Provider, error) {
	if len(cfg.CheckpointKey) < 32 {
		return nil, errors.New("discovery checkpoint key must contain at least 32 bytes")
	}
	if cfg.Scan == nil {
		return nil, errors.New("discovery scan function is required")
	}
	repo, err := newRepository(cfg.RepositoryURL)
	if err != nil {
		return nil, err
	}
	cfg.CheckpointKey = append([]byte(nil), cfg.CheckpointKey...)
	if cfg.DefaultScan.CBOM.Version == "" {
		cfg.DefaultScan.CBOM.Version = "1.7"
	}
	if cfg.ConnectorVersion == "" {
		cfg.ConnectorVersion = "dev"
	}
	return &Provider{cfg: cfg, repo: repo, now: time.Now}, nil
}

// Handler mounts SDK discovery and common connector routes.
func (p *Provider) Handler() (http.Handler, error) {
	features := []string{"stateless", "discoveryStopResume"}
	if p.supportsIncremental(p.cfg.DefaultScan) {
		features = append(features, "discoveryIncremental")
	}
	h, err := discovery.NewHandler(p, discovery.Base(handlerbase.WithFeatures(features...)))
	if err != nil {
		return nil, err
	}
	// The SDK generates independent Go model types for the same attribute
	// schema. Convert the definition by its common wire representation.
	raw, err := json.Marshal(configurationAttribute())
	if err != nil {
		return nil, err
	}
	var definition attrmodel.BaseAttributeDto
	if err := json.Unmarshal(raw, &definition); err != nil {
		return nil, err
	}
	attrs, err := attributes.NewHandler(p.cfg.ConnectorVersion, []attributes.Definition{{Attribute: definition}})
	if err != nil {
		return nil, err
	}
	connector, err := shared.New(
		shared.WithInfo(shared.Info{ID: "cbom-lens", Name: "CBOM-Lens", Version: p.cfg.ConnectorVersion}),
		shared.WithMetrics(shared.DefaultPrometheus(shared.BuildInfo{Version: p.cfg.ConnectorVersion})),
		shared.Register(h),
		shared.Register(attrs),
	)
	if err != nil {
		return nil, err
	}
	return connector.Handler(), nil
}

func (p *Provider) supportsIncremental(scan model.Scan) bool {
	return p.cfg.Incremental != nil && p.cfg.Incremental(scan)
}

func (p *Provider) Initiate(ctx context.Context, req *mdl.DiscoveryInitiateRequestDto) (*mdl.DiscoveryInitiateResponseDto, error) {
	if ctx.Err() != nil {
		return nil, discovery.ErrBusy
	}
	mode, err := discovery.ChooseDeliveryMode(req.DeliveryModes, checkpointed)
	if err != nil {
		return nil, err
	}
	if len(req.Checkpoint) != 0 {
		return nil, invalid("initiation does not accept a checkpoint")
	}
	scope := scanScope{req.Resources, req.Attributes, req.ResourceAttributes}
	scan, binding, err := p.resolve(req.RunId, scope)
	if ctx.Err() != nil {
		return nil, discovery.ErrBusy
	}
	if err != nil {
		return nil, err
	}
	cp := checkpoint{Run: req.RunId, Config: binding}
	if req.DiscoverSince != nil {
		if !p.supportsIncremental(p.cfg.DefaultScan) || !p.supportsIncremental(scan) {
			return nil, invalid("the configured inputs do not support discoverSince")
		}
		cp.Since = new(req.DiscoverSince.UTC())
		if cp.Since.After(p.now()) {
			return nil, invalid("discoverSince must not be in the future")
		}
	}
	cp.Source, err = p.source(ctx, scan)
	if err != nil {
		return nil, err
	}
	return &mdl.DiscoveryInitiateResponseDto{
		DeliveryMode: &mode,
		Stoppable:    new(true),
		Checkpoint:   p.encode(cp),
	}, nil
}

func (p *Provider) Status(_ context.Context, req *mdl.DiscoveryRunRequestDto) (*mdl.DiscoveryStatusResponseDto, error) {
	cp, err := p.replayRun(req)
	if err != nil {
		return nil, err
	}
	phase := "Preparing scan"
	if !cp.Until.IsZero() {
		phase = "Scanning and publishing"
	}
	out := &mdl.DiscoveryStatusResponseDto{State: mdl.DISCOVERYRUNSTATE_RUNNING}
	if cp.Outcome != "" {
		phase = string(cp.Outcome)
		out.State = mdl.DISCOVERYRUNSTATE_COMPLETED
		if cp.Outcome.failed() {
			out.State = mdl.DISCOVERYRUNSTATE_FAILED
		}
		if cp.Outcome.published() {
			out.Meta = []mdl.MetadataAttribute{stringMetadata(linkUUID, linkName, "CBOM Repository revision", p.repo.revision(cp.serial()).String(), true)}
		}
	}
	out.Progress = &mdl.DiscoveryProgressDto{Phase: &phase}
	if cp.TargetsFailed > 0 {
		out.Progress.TargetsFailed = &cp.TargetsFailed
	}
	if cp.Outcome == OutcomePartial && (cp.CoverageIncomplete || cp.TargetsFailed == 0) {
		out.Progress.AdditionalProperties = map[string]any{coverageIncompleteProperty: true}
	}
	return out, nil
}

func (p *Provider) Results(ctx context.Context, req *mdl.DiscoveryDrainRequestDto) (*mdl.DiscoveryResultsResponseDto, error) {
	if !discovery.Offers(req.DeliveryModes, checkpointed) {
		return nil, discovery.ErrCheckpointedNotOffered
	}
	if req.GetAfterSequence() != 0 {
		return nil, discovery.ErrDiscoveryNotFound
	}
	deadline := time.Now().Add(resultsTimeout)
	sliceCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	scope := scanScope{req.Resources, req.Attributes, req.ResourceAttributes}
	cp, scan, err := p.replay(req.RunId, req.Checkpoint, scope)
	if ctx.Err() != nil {
		return nil, discovery.ErrBusy
	}
	if err != nil {
		return nil, err
	}
	switch {
	case cp.Outcome != "":
		// Core may drain again after the last page.
	case cp.Until.IsZero():
		// Core stores this boundary before any side effects. Retries of this
		// page can select a new boundary until one checkpoint is accepted.
		cp.Until = p.now().UTC()
		if cp.Since != nil && cp.Since.After(cp.Until) {
			return nil, discovery.ErrBusy
		}
	default:
		cp.completion, err = p.complete(sliceCtx, deadline.Add(-publicationReserve), cp, scan)
		if ctx.Err() != nil {
			return nil, discovery.ErrBusy
		}
		if err != nil {
			return nil, err
		}
	}
	return &mdl.DiscoveryResultsResponseDto{
		Items:      []mdl.DiscoveredItemDto{},
		More:       cp.Outcome == "",
		Checkpoint: p.encode(cp),
	}, nil
}

func (p *Provider) complete(ctx context.Context, scanDeadline time.Time, cp checkpoint, scan model.Scan) (completion, error) {
	document, err := p.repo.get(ctx, cp.serial())
	switch {
	case err == nil:
		if outcome, valid := p.verifyPublication(cp, document, scan.CBOM.Version); valid {
			p.copyPublished(ctx, cp, document)
			return publishedCompletion(outcome, document, scan), nil
		}
		return completion{}, invalid(revisionConflictMessage)
	case errors.Is(err, errRepositoryRetry):
		return completion{}, discovery.ErrBusy
	case errors.Is(err, errPublicationConflict):
		return completion{}, invalid(revisionConflictMessage)
	case !errors.Is(err, errRevisionMissing):
		slog.WarnContext(ctx, "Cannot read the discovery repository revision")
		return completion{Outcome: uploadFailed}, nil
	}

	workCtx, cancel := context.WithDeadlineCause(ctx, scanDeadline, errScanBudget)
	result, err := p.scanAndSeal(workCtx, cp, scan)
	cause := context.Cause(workCtx)
	cancel()
	switch {
	case cause != nil && !errors.Is(cause, errScanBudget):
		return completion{}, discovery.ErrBusy
	case !time.Now().Before(scanDeadline):
		slog.WarnContext(ctx, "Discovery scan exceeded its work budget")
		return completion{Outcome: scanFailed}, nil
	case err != nil:
		return completion{}, err
	case len(result.Document) == 0:
		return completion{Outcome: result.Outcome}, nil
	}

	if err := p.repo.publish(ctx, cp.serial(), scan.CBOM.Version, result.Document); err != nil {
		switch {
		case errors.Is(err, errPublicationConflict):
			return completion{}, invalid(revisionConflictMessage)
		case errors.Is(err, errRepositoryRetry):
			return completion{}, discovery.ErrBusy
		default:
			slog.WarnContext(ctx, "Publishing discovery CBOM failed")
			return completion{Outcome: uploadFailed}, nil
		}
	}
	p.copyPublished(ctx, cp, result.Document)
	return publishedCompletion(result.Outcome, result.Document, scan), nil
}

func (p *Provider) scanAndSeal(ctx context.Context, cp checkpoint, scan model.Scan) (ScanResult, error) {
	if err := p.matchSource(ctx, cp, scan); err != nil {
		return ScanResult{}, err
	}
	result, err := p.cfg.Scan(ctx, scan, Window{Since: cp.Since, Until: cp.Until})
	if ctx.Err() != nil {
		return ScanResult{}, discovery.ErrBusy
	}
	if err != nil {
		slog.WarnContext(ctx, "Discovery scan failed")
		return ScanResult{Outcome: scanFailed}, nil
	}
	if err := p.matchSource(ctx, cp, scan); err != nil {
		return ScanResult{}, err
	}
	if result.Outcome == OutcomePartial && cp.Since != nil {
		return ScanResult{Outcome: incompleteWindow}, nil
	}
	if result.Outcome == OutcomeNoChanges && cp.Since != nil && len(result.Document) == 0 {
		return result, nil
	}

	result.Document, err = p.sealPublication(cp, result, scan.CBOM.Version)
	if err != nil {
		slog.WarnContext(ctx, "Discovery produced an invalid publication")
		return ScanResult{Outcome: scanFailed}, nil
	}
	return result, nil
}

func (p *Provider) copyPublished(ctx context.Context, cp checkpoint, raw []byte) {
	if p.cfg.CopyPublished != nil && p.cfg.CopyPublished(ctx, cp.serial(), raw) != nil {
		slog.WarnContext(ctx, "Cannot write the optional local copy of the published discovery revision")
	}
}

func (p *Provider) Stop(ctx context.Context, req *mdl.DiscoveryRunRequestDto) (*mdl.DiscoveryStopResponseDto, error) {
	if err := p.canInterrupt(ctx, req); err != nil {
		return nil, err
	}
	return &mdl.DiscoveryStopResponseDto{}, nil
}

func (p *Provider) Resume(_ context.Context, req *mdl.DiscoveryRunRequestDto) (*mdl.DiscoveryInitiateResponseDto, error) {
	mode, err := discovery.ChooseDeliveryMode(req.DeliveryModes, checkpointed)
	if err != nil {
		return nil, err
	}
	if len(req.Checkpoint) == 0 {
		return nil, discovery.ErrCheckpointLost
	}
	cp, err := p.replayRun(req)
	if err != nil {
		return nil, err
	}
	return &mdl.DiscoveryInitiateResponseDto{DeliveryMode: &mode, Stoppable: new(cp.Outcome == "")}, nil
}

func (p *Provider) Cancel(ctx context.Context, req *mdl.DiscoveryRunRequestDto) error {
	return p.canInterrupt(ctx, req)
}

// Core fences checkpointed drains on stop and cancellation. The provider has
// no background worker to stop and no local job record to mutate.
func (p *Provider) canInterrupt(ctx context.Context, req *mdl.DiscoveryRunRequestDto) error {
	scope := scanScope{req.Resources, req.Attributes, req.ResourceAttributes}
	cp, scan, err := p.replay(req.RunId, req.Checkpoint, scope)
	if err != nil {
		return err
	}
	if cp.Outcome != "" {
		return discovery.ErrPastPointOfNoReturn
	}
	if cp.Until.IsZero() {
		return nil
	}

	document, err := p.repo.get(ctx, cp.serial())
	switch {
	case errors.Is(err, errRevisionMissing):
		return nil
	case err != nil:
		return discovery.ErrBusy
	}
	if _, ok := p.verifyPublication(cp, document, scan.CBOM.Version); !ok {
		return invalid(revisionConflictMessage)
	}
	return discovery.ErrPastPointOfNoReturn
}

func invalid(detail string) error {
	return shared.Invalid("VALIDATION_FAILED", "%s", detail)
}

func validRepositoryURL(u *url.URL) bool {
	return u != nil && u.Hostname() != "" && (u.Scheme == "http" || u.Scheme == "https") &&
		u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.Opaque == "" &&
		!strings.Contains(u.Path, "\\")
}
