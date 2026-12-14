//go:build !sensor_minimal

package walk

import (
	"cmp"
	"context"
	"maps"
	"slices"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/anchore/stereoscope/pkg/image"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/moby/moby/client"
)

func resolvedImageOrigin(ctx context.Context, cli *client.Client, metadata image.Metadata, requested string, enumerated bool) model.ObservationOrigin {
	origin := imageOrigin(metadata, requested)
	if enumerated {
		origin.Scope = enumeratedImageScope(metadata)
	}
	origin.Image = inspectImageIdentity(ctx, cli, metadata, requested, origin.Scope)
	origin.Digest = origin.Image.Digest
	if enumerated && len(metadata.Tags) == 0 && origin.Image.Repository == "" {
		origin.Scope = metadata.ID
	}
	return origin
}

func enumeratedImageScope(metadata image.Metadata) string {
	if len(metadata.Tags) != 0 {
		return metadata.Tags[0].Name()
	}
	var scope string
	for _, value := range metadata.RepoDigests {
		ref, err := name.NewDigest(value)
		if err != nil {
			continue
		}
		if scope != "" && scope != ref.Name() {
			return metadata.ID
		}
		scope = ref.Name()
	}
	return cmp.Or(scope, metadata.ID)
}

func inspectImageIdentity(ctx context.Context, cli *client.Client, metadata image.Metadata, requested, scope string) model.ImageIdentity {
	if scope == "" || scope == metadata.ID {
		return model.ImageIdentity{}
	}
	// The mutable tag must still refer to the config that was actually read.
	// The repository digests from the earlier inspect may describe a different image.
	inspected, err := cli.ImageInspect(ctx, requested)
	if err != nil {
		return model.ImageIdentity{}
	}
	return verifiedImageIdentity(metadata, inspected, requested, scope)
}

func verifiedImageIdentity(metadata image.Metadata, inspected client.ImageInspectResult, requested, scope string) model.ImageIdentity {
	if inspected.ID == "" || inspected.ID != metadata.ID || scope == metadata.ID || scope == metadata.ManifestDigest {
		return model.ImageIdentity{}
	}
	ref, err := name.ParseReference(scope)
	if err != nil {
		return model.ImageIdentity{}
	}
	repository := ref.Context()
	var selectedDigest string
	if digest, ok := ref.(name.Digest); ok {
		selectedDigest = digest.DigestStr()
		if requestedRef, err := name.NewDigest(requested); err == nil && requestedRef.Name() == digest.Name() &&
			selectedDigest == metadata.ManifestDigest {
			return model.ImageIdentity{Repository: repository.Name(), Digest: selectedDigest}
		}
	}
	digest := verifiedRepoDigest(repository, selectedDigest, metadata.ManifestDigest, inspected.RepoDigests)
	if digest == "" {
		return model.ImageIdentity{}
	}
	return model.ImageIdentity{Repository: repository.Name(), Digest: digest}
}

func verifiedRepoDigest(repository name.Repository, selectedDigest, manifestDigest string, refs []string) string {
	matching := make(map[string]struct{})
	for _, value := range refs {
		ref, err := name.NewDigest(value)
		if err != nil || ref.Context().Name() != repository.Name() {
			continue
		}
		digest := ref.DigestStr()
		if digest == selectedDigest || selectedDigest == "" && digest == manifestDigest {
			return digest
		}
		if selectedDigest == "" {
			matching[digest] = struct{}{}
		}
	}
	if len(matching) != 1 {
		return ""
	}
	return slices.Collect(maps.Keys(matching))[0]
}
