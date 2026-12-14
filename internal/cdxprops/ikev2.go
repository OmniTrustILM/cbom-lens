//go:build !sensor_minimal

package cdxprops

import (
	"fmt"
	"strconv"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/ikeprobe"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

const (
	ikev2Encryption = 1
	ikev2PRF        = 2
	ikev2Integrity  = 3
	ikev2Exchange   = 4
)

type ikev2TransformID struct {
	kind uint8
	id   uint16
}

// IANA IKEv2 transform identifiers offered by the native probe.
var ikev2Algorithms = map[ikev2TransformID]struct {
	name      string
	primitive cdx.CryptoPrimitive
}{
	{ikev2Encryption, 12}: {"ENCR_AES_CBC", cdx.CryptoPrimitiveBlockCipher},
	{ikev2Encryption, 20}: {"ENCR_AES_GCM_16", cdx.CryptoPrimitiveAE},
	{ikev2PRF, 5}:         {"PRF_HMAC_SHA2_256", cdx.CryptoPrimitiveMAC},
	{ikev2Integrity, 12}:  {"AUTH_HMAC_SHA2_256_128", cdx.CryptoPrimitiveMAC},
	{ikev2Exchange, 14}:   {"2048-bit MODP Group", cdx.CryptoPrimitiveKeyAgree},
}

// IKEv2Proposal converts an observed selection or explicit rejection to endpoint evidence.
func (c Converter) IKEv2Proposal(result ikeprobe.Result, observation model.ObservationContext) model.Detection {
	properties := []cdx.Property{{Name: "cbom-lens:ikev2:outcome", Value: string(result.Status)}}
	protocol := cdx.CryptoProtocolProperties{Type: cdx.CryptoProtocolTypeIKE, Version: "2.0"}
	var algorithms []cdx.Component
	switch result.Status {
	case ikeprobe.Selected:
		properties = append(properties, cdx.Property{
			Name: "cbom-lens:ikev2:proposal-number", Value: strconv.Itoa(int(result.ProposalNumber)),
		})
		transforms := cdx.IKEv2TransformTypes{}
		for _, transform := range result.Transforms {
			algorithm := ikev2Algorithm(transform)
			algorithms = append(algorithms, algorithm)
			ref := cdx.BOMReference(algorithm.BOMRef)
			switch transform.Type {
			case ikev2Encryption:
				transforms.Encr = &[]cdx.IKEv2Enc{{BOMRef: ref}}
			case ikev2PRF:
				transforms.PRF = &[]cdx.IKEv2Prf{{BOMRef: ref}}
			case ikev2Integrity:
				transforms.Integ = &[]cdx.IKEv2Integ{{BOMRef: ref}}
			case ikev2Exchange:
				transforms.KE = &[]cdx.IKEv2Ke{{BOMRef: ref}}
			}
		}
		protocol.IKEv2TransformTypes = &transforms
	case ikeprobe.Rejected:
		properties = append(properties, cdx.Property{Name: "cbom-lens:ikev2:notify", Value: "NO_PROPOSAL_CHOSEN"})
	default:
		return model.Detection{}
	}

	component := cdx.Component{
		Type:       cdx.ComponentTypeCryptographicAsset,
		Name:       "IKEv2",
		Properties: &properties,
		CryptoProperties: &cdx.CryptoProperties{
			AssetType:          cdx.CryptoAssetTypeProtocol,
			ProtocolProperties: &protocol,
		},
	}
	endpoint := observation.Target.Endpoint
	ref := "crypto/protocol/ikev2/" + endpoint + "/" + observation.Origin.Source + "/" + observation.Origin.NetworkID
	c.BOMRefHash(&component, ref)

	return model.Detection{
		Source:       observation.Detector,
		Type:         model.DetectionTypePort,
		Location:     endpoint,
		Components:   append([]cdx.Component{component}, algorithms...),
		Observations: []model.Observation{{AssetRef: component.BOMRef, Context: observation}},
	}
}

func ikev2Algorithm(transform ikeprobe.Transform) cdx.Component {
	info := ikev2Algorithms[ikev2TransformID{transform.Type, transform.ID}]
	if info.name == "" {
		info.name = fmt.Sprintf("IKEv2 transform %d/%d", transform.Type, transform.ID)
	}
	properties := []cdx.Property{
		{Name: "cbom-lens:ikev2:transform-type", Value: strconv.Itoa(int(transform.Type))},
		{Name: "cbom-lens:ikev2:transform-id", Value: strconv.Itoa(int(transform.ID))},
	}
	if transform.KeyLength != 0 {
		properties = append(properties, cdx.Property{Name: "cbom-lens:ikev2:key-length", Value: strconv.Itoa(int(transform.KeyLength))})
	}
	return cdx.Component{
		BOMRef:     fmt.Sprintf("crypto/algorithm/ikev2/%d/%d/%d", transform.Type, transform.ID, transform.KeyLength),
		Type:       cdx.ComponentTypeCryptographicAsset,
		Name:       info.name,
		Properties: &properties,
		CryptoProperties: &cdx.CryptoProperties{
			AssetType:           cdx.CryptoAssetTypeAlgorithm,
			AlgorithmProperties: &cdx.CryptoAlgorithmProperties{Primitive: info.primitive},
		},
	}
}
