package bom

import (
	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/google/uuid"
)

func (b *Builder) recordImage(identity model.ImageIdentity) {
	if identity.Repository == "" || identity.Digest == "" {
		return
	}
	ref := uuid.NewSHA1(uuid.NameSpaceURL, []byte(identity.Repository+"@"+identity.Digest))
	b.images[identity] = cdx.Component{
		BOMRef:  "container:" + ref.String(),
		Type:    cdx.ComponentTypeContainer,
		Name:    identity.Repository,
		Version: identity.Digest,
	}
}
