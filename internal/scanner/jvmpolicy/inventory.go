package jvmpolicy

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"net/url"
	"path"
	"strings"
	"sync"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/opencontainers/go-digest"
)

// Inventory collects policy files and independent certificate material from
// opted-in scans. Collection order does not affect the rendered properties.
type Inventory struct {
	mu         sync.Mutex
	files      map[installation]map[string]policyFile
	candidates map[candidate]struct{}
}

type sourceScope struct {
	kind         model.OriginKind
	host         string
	source       string
	scope        string
	digest       string
	configDigest string
	platform     string
	image        model.ImageIdentity
}

type installation struct {
	scope sourceScope
	root  string
}

type location struct {
	scope sourceScope
	path  string
	url   string
}

// EntryAnalysis collects independently detected certificates and reads matching
// JVM policy files. The callback is safe to use from concurrent scan workers.
func (i *Inventory) EntryAnalysis(sourceID string) func(context.Context, model.Entry, fs.FileInfo, []model.Detection) (int, error) {
	return func(_ context.Context, entry model.Entry, info fs.FileInfo, detections []model.Detection) (int, error) {
		if !info.Mode().IsRegular() {
			return 0, nil
		}
		i.recordCandidates(detections)
		observed, ok := entry.(model.ObservedEntry)
		if !ok {
			return 0, nil
		}
		observation := observed.Observation()
		observation.Context.Origin.Source = cmp.Or(observation.Context.Origin.Source, sourceID)
		loc, ok := scopedLocation(observation)
		if !ok {
			return 0, nil
		}
		root, ok := InstallationRoot(loc.path)
		if !ok {
			return 0, nil
		}

		policy, err := readPolicyFile(entry, info)
		file := policyFile{
			Location: loc.url, Installation: root, Origin: observation.Context.Origin,
			Activity: "unknown", Rules: policy.Rules, Incomplete: policy.Incomplete || err != nil,
		}
		i.recordPolicy(installation{scope: loc.scope, root: root}, file)
		return len(file.Rules), err
	}
}

func readPolicyFile(entry model.Entry, info fs.FileInfo) (Policy, error) {
	if info.Size() > MaxFileSize {
		return Policy{}, model.ErrTooBig
	}
	reader, err := entry.Open()
	if err != nil {
		return Policy{}, err
	}
	defer func() { _ = reader.Close() }()
	policy, err := Parse(reader)
	if errors.Is(err, ErrLimit) {
		return Policy{}, model.ErrTooBig
	}
	return policy, err
}

func (i *Inventory) recordPolicy(home installation, file policyFile) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.files == nil {
		i.files = make(map[installation]map[string]policyFile)
	}
	if i.files[home] == nil {
		i.files[home] = make(map[string]policyFile)
	}
	i.files[home][file.Location] = file
}

func scopedLocation(observation model.Observation) (location, bool) {
	origin := observation.Context.Origin
	if origin.Scope == "" {
		return location{}, false
	}
	uri, err := url.Parse(observation.Location)
	if err != nil || uri.User != nil || uri.RawQuery != "" || uri.Fragment != "" ||
		!strings.HasPrefix(uri.Path, "/") || strings.Contains(uri.Path, "!/") || path.Clean(uri.Path) != uri.Path {
		return location{}, false
	}

	kind := origin.Kind
	filePath := uri.Path
	switch uri.Scheme {
	case "filesystem":
		if (kind != model.OriginFile && kind != model.OriginKeystore) || uri.Host != "" {
			return location{}, false
		}
		kind = model.OriginFile
	case "container":
		if kind != model.OriginImage || uri.Host == "" {
			return location{}, false
		}
		imagePath, ok := strings.CutPrefix(uri.Path, "/"+origin.Scope+"/")
		if !ok {
			return location{}, false
		}
		filePath = "/" + imagePath
	default:
		return location{}, false
	}
	scope := sourceScope{
		kind: kind, host: uri.Host, source: origin.Source, scope: origin.Scope, digest: origin.Digest,
		configDigest: origin.ConfigDigest, platform: origin.Platform, image: origin.Image,
	}
	return location{scope: scope, path: filePath, url: uri.String()}, true
}

func (s sourceScope) supportsAssociation() bool {
	if s.kind != model.OriginImage || s.digest != "" || s.configDigest != "" || s.image.Digest != "" {
		return true
	}
	// Engines can supply the immutable configuration ID as the scope itself.
	_, err := digest.Parse(s.scope)
	return err == nil
}
