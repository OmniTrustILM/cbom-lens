package artifact

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

const (
	maxArtifactBytes = 16 << 20
	inspectionTime   = 5 * time.Second
	maxCandidates    = 128
	maxReferences    = 128
	propertyPrefix   = "cbom-lens:artifact:"
)

type status string

const (
	complete    status = "complete"
	partial     status = "partial"
	unsupported status = "unsupported"
	encrypted   status = "encrypted"
)

type artifactFile struct {
	name         string
	member       string
	memberIndex  *int
	scope        string
	digest       string
	format       string
	architecture string
	elfClass     string
	byteOrder    string
	buildID      string
	status       status
	reason       string
	hint         *model.Observation
}

type inventory struct {
	detections []model.Detection
	converter  cdxprops.Converter
	candidates int
	references int
}

// Scan performs bounded static inspection of one local artifact snapshot.
func Scan(ctx context.Context, name string, input io.Reader) ([]model.Detection, error) {
	scanCtx, cancel := context.WithTimeout(ctx, inspectionTime)
	defer cancel()

	data, err := readBounded(scanCtx, input, maxArtifactBytes+1)
	if callerErr := ctx.Err(); callerErr != nil {
		return nil, callerErr
	}
	readDeadline := scanCtx.Err()
	if err != nil && !errors.Is(err, readDeadline) {
		return nil, fmt.Errorf("reading artifact: %w", err)
	}

	snapshot := inventory{converter: cdxprops.NewConverter(), candidates: maxCandidates, references: maxReferences}
	root := artifactFile{name: name, scope: "artifact://local/" + url.PathEscape(name), status: complete}
	switch {
	case readDeadline != nil:
		root.incomplete(partial, "time-limit")
	case len(data) > maxArtifactBytes:
		root.incomplete(partial, "input-size-limit")
	default:
		root.digest = fingerprint(data)
		root.scope = "artifact://sha256/" + root.digest + "/" + url.PathEscape(name)
		switch {
		case isELF(data):
			snapshot.inspectELF(scanCtx, &root, data)
		case isZIP(data):
			snapshot.inspectZIP(scanCtx, &root, data)
		default:
			root.incomplete(unsupported, "unsupported-format")
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if scanCtx.Err() != nil {
		root.incomplete(partial, "time-limit")
	}
	return append(snapshot.detections, root.detection(root.digest)), nil
}

func fingerprint(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (f *artifactFile) incomplete(value status, reason string) {
	if f.status == complete {
		f.status, f.reason = value, reason
	}
}

func (f artifactFile) location() string {
	if f.member == "" {
		return f.scope
	}
	member := url.URL{Path: f.member}
	return f.scope + "!/" + member.EscapedPath()
}

func (f artifactFile) ref() string {
	key := "artifact@" + f.digest
	if f.digest == "" {
		key = "artifact@" + f.scope
	}
	if f.memberIndex != nil {
		key += "/" + strconv.Itoa(*f.memberIndex)
	}
	return key
}

func (f artifactFile) observation(role model.EvidenceRole, detector, section string, offset *int) model.Observation {
	origin := model.ObservationOrigin{Kind: model.OriginFile, Scope: f.scope, Member: f.member}
	if f.digest != "" {
		origin.Digest = "sha256:" + f.digest
	}
	if f.memberIndex != nil {
		origin.Kind = model.OriginArchive
	}
	return model.Observation{
		Location: f.location(),
		Offset:   offset,
		Context: model.ObservationContext{
			Origin:   origin,
			Target:   model.ObservationTarget{Ref: f.ref()},
			Method:   "static-analysis",
			Detector: detector,
			Role:     role,
			Artifact: model.ObservationArtifact{
				Format: f.format, Architecture: f.architecture, BuildID: f.buildID,
				ELFClass: f.elfClass, ByteOrder: f.byteOrder,
				Section: section, MemberIndex: f.memberIndex,
			},
		},
	}
}

// hash is for this component, while the observation digest identifies the outer artifact.
func (f artifactFile) detection(hash string) model.Detection {
	properties := []cdx.Property{{Name: propertyPrefix + "status", Value: string(f.status)}}
	for _, property := range []cdx.Property{
		{Name: propertyPrefix + "format", Value: f.format},
		{Name: propertyPrefix + "reason", Value: f.reason},
		{Name: propertyPrefix + "architecture", Value: f.architecture},
		{Name: propertyPrefix + "elf-class", Value: f.elfClass},
		{Name: propertyPrefix + "byte-order", Value: f.byteOrder},
		{Name: propertyPrefix + "build-id", Value: f.buildID},
		{Name: propertyPrefix + "member", Value: f.member},
	} {
		if property.Value != "" {
			properties = append(properties, property)
		}
	}
	if f.memberIndex != nil {
		properties = append(properties, cdx.Property{
			Name: propertyPrefix + "member-index", Value: strconv.Itoa(*f.memberIndex),
		})
	}
	component := cdx.Component{
		Type: cdx.ComponentTypeFile, Name: f.name, BOMRef: f.ref(), Properties: &properties,
	}
	if hash != "" {
		component.Hashes = &[]cdx.Hash{{Algorithm: cdx.HashAlgoSHA256, Value: hash}}
	}
	observations := []model.Observation{f.observation(model.EvidenceStoredArtifact, "artifact-format", "", nil)}
	if f.hint != nil {
		observations = append(observations, *f.hint)
	}
	return model.Detection{
		Source:       "ARTIFACT",
		Location:     f.location(),
		Components:   []cdx.Component{component},
		Observations: observations,
	}
}

type readerFunc func([]byte) (int, error)

func (r readerFunc) Read(data []byte) (int, error) {
	return r(data)
}

func readBounded(ctx context.Context, input io.Reader, limit int64) ([]byte, error) {
	read := readerFunc(func(data []byte) (int, error) {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		return input.Read(data)
	})
	return io.ReadAll(io.LimitReader(read, limit))
}
