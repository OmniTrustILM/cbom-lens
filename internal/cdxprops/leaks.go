package cdxprops

import (
	"context"
	"fmt"
	"reflect"
	"strings"

	"github.com/OmniTrustILM/cbom-lens/internal/model"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

// leakDetectionType derives the Detection.Type a leak finding reports from the
// material type its gitleaks rule resolved to.
//
// Deriving the detection type from the RULE rather than from the produced
// components is what makes the two private-key branches agree: a private-key
// finding that carries a PEM bundle delegates to PEMBundle and produces
// certificates and algorithms, none of which describe the finding, so reading
// the type back off the first component labelled the same gitleaks hit
// "PRIVATE-KEY" without a bundle and "" with one.
//
// Deriving it by uppercasing, rather than looking it up in a table, is what
// makes it stay correct. A table covers the material types whoever wrote it
// remembered; add a case to leakMaterialType -- say a
// certificate rule resolving to RelatedCryptoMaterialTypeCertificate -- and
// the table's miss branch turns it into UNKNOWN with no log and no failing
// test. Uppercasing is right for every material type CycloneDX has or will
// have, and it reproduces all five values the table held exactly;
// TestLeakDetectionType_MatchesDeclaredConstants pins that against the
// declared model constants, which are what fix the vocabulary.
//
// jwt is absent on purpose. The switch resolves it to
// RelatedCryptoMaterialTypeToken, so a jwt finding has always reported "TOKEN"
// and model.DetectionTypeLeakJWT has never been reachable. Splitting it out
// would make TOKEN and JWT ambiguous for a "token"-ruled finding with no
// consumer asking for the distinction.
func leakDetectionType(cryptoType cdx.RelatedCryptoMaterialType) model.DetectionType {
	return model.DetectionType(strings.ToUpper(string(cryptoType)))
}

func leakMaterialType(ruleID string) cdx.RelatedCryptoMaterialType {
	switch ruleID {
	case "private-key":
		return cdx.RelatedCryptoMaterialTypePrivateKey
	case "digitalocean-pat", "github-fine-grained-pat", "github-oauth", "github-pat",
		"gitlab-pat", "gitlab-pat-routable", "gitlab-ptt", "gitlab-rrt", "gitlab-session-cookie":
		return cdx.RelatedCryptoMaterialTypeToken
	case "adobe-client-secret", "asana-client-secret", "azure-ad-client-secret", "bitbucket-client-secret",
		"curl-auth-header", "curl-auth-user", "discord-client-secret", "facebook-secret",
		"finicity-client-secret", "gitlab-oauth-app-secret", "intra42-client-secret", "linear-client-secret",
		"linkedin-client-secret", "looker-client-secret", "microsoft-teams-webhook", "sidekiq-secret",
		"sidekiq-sensitive-url", "slack-webhook-url", "twitter-access-secret", "twitter-api-secret":
		return cdx.RelatedCryptoMaterialTypeCredential
	case "shopify-shared-secret":
		return cdx.RelatedCryptoMaterialTypeSharedSecret
	}

	switch {
	case strings.Contains(ruleID, "jwt"), strings.Contains(ruleID, "token"):
		return cdx.RelatedCryptoMaterialTypeToken
	case strings.Contains(ruleID, "key"):
		return cdx.RelatedCryptoMaterialTypeKey
	case strings.Contains(ruleID, "password"):
		return cdx.RelatedCryptoMaterialTypePassword
	default:
		return cdx.RelatedCryptoMaterialTypeUnknown
	}
}

func (c Converter) leakFinding(ctx context.Context, location string, finding model.Finding) model.Detection {
	cryptoType := leakMaterialType(finding.RuleID)
	detectionType := leakDetectionType(cryptoType)

	if cryptoType == cdx.RelatedCryptoMaterialTypePrivateKey && !isZero(finding.PEMBundle) {
		d := c.PEMBundle(ctx, finding.PEMBundle)
		for i := range d.Components {
			component := &d.Components[i]
			if props := component.CryptoProperties; finding.StartLine > 0 && props != nil &&
				props.RelatedCryptoMaterialProperties != nil && props.RelatedCryptoMaterialProperties.Type == cryptoType {
				d.Observations = append(d.Observations, model.Observation{
					AssetRef: component.BOMRef, Location: location, Line: new(finding.StartLine),
				})
			}
		}
		if len(d.Components) != 0 {
			d.Type = detectionType
			return *d
		}
	}

	// The ref is a digest of the leaked secret itself, which is what lets the
	// same secret found in two files dedupe to one asset. It also makes this
	// the sharpest case of the derivation recorded on the private-key ref in
	// pem.go: Builder.safeRef rewrites the digest to a UUIDv5 that is
	// deterministic over the raw ref, so the emitted value is reproducible
	// from a candidate secret. Unlike a post-quantum key file, a password or
	// token is low-entropy, so the reproduction is a guessing attack rather
	// than a confirmation of something the attacker already holds.
	bomRef := fmt.Sprintf("crypto/%s/%s", string(cryptoType), c.bomRefHasher([]byte(finding.Secret)))

	compo := cdx.Component{
		BOMRef:      bomRef,
		Name:        finding.RuleID,
		Description: finding.Description,
		Type:        cdx.ComponentTypeCryptographicAsset,
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeRelatedCryptoMaterial,
			RelatedCryptoMaterialProperties: &cdx.RelatedCryptoMaterialProperties{
				Type: cryptoType,
			},
		},
		Evidence: &cdx.Evidence{
			Occurrences: &[]cdx.EvidenceOccurrence{
				{
					Location: location,
					Line:     &finding.StartLine,
				},
			},
		},
	}

	return model.Detection{Type: detectionType, Components: []cdx.Component{compo}}
}

func isZero[T any](x T) bool {
	return reflect.ValueOf(x).IsZero()
}
