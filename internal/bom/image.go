package bom

import (
	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/google/uuid"
)

func (b *Builder) recordImage(identity model.ImageIdentity) string {
	if identity.Repository == "" || identity.Digest == "" {
		return ""
	}
	if component, ok := b.images[identity]; ok {
		return component.BOMRef
	}
	ref := "container:" + uuid.NewSHA1(uuid.NameSpaceURL, []byte(identity.Repository+"@"+identity.Digest)).String()
	b.images[identity] = cdx.Component{
		BOMRef:  ref,
		Type:    cdx.ComponentTypeContainer,
		Name:    identity.Repository,
		Version: identity.Digest,
	}
	return ref
}
