package cdxprops

import (
	"slices"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

type cipherAlgorithmObservation struct {
	detector   string
	components []cdx.Component
}

func (cv Converter) addTLSCipherAlgorithms(target *cipherSuite, raw model.SSLCipher, suite CipherSuite, authKeyLen string, row model.SSLEnumCiphers) {
	observedOnly := row.LegacyProbe || row.STARTTLS != ""
	if len(raw.Observations) == 0 && (!observedOnly && !row.DirectProbe || len(raw.Detectors) == 0) {
		target.compos = cv.tlsCipherAlgorithms(suite, authKeyLen, observedOnly, row)
		return
	}

	observations := raw.Observations
	if len(observations) == 0 {
		for _, detector := range raw.Detectors {
			observations = append(observations, model.TLSCipherObservation{Detector: detector, KexInfo: raw.KexInfo})
		}
	}
	for _, observation := range observations {
		suite.KexInfo = observation.KexInfo
		components := cv.tlsCipherAlgorithms(suite, "", true, row)
		target.addAlgorithms(observation.Detector, components)
	}
	target.addAlgorithms(model.GoTLSCipherDetector, cv.tlsLeafSuiteAlgorithms(suite, authKeyLen, row))
}

func (cv Converter) tlsLeafSuiteAlgorithms(suite CipherSuite, authKeyLen string, row model.SSLEnumCiphers) []cdx.Component {
	if !row.DirectProbe || row.Certificate == nil || row.Certificate.Source != "TLS" ||
		uint16(suite.Code) != row.CertificateCipherSuite || authKeyLen == "" {
		return nil
	}
	// Go verified the exact suite and certificate but did not report an ephemeral group.
	suite.KexInfo = ""
	if suite.KeyExchange.Exchange != KexRSA {
		suite.KeyExchange.Exchange = ""
	}
	return cv.tlsCipherAlgorithms(suite, authKeyLen, false, row)
}

func (c *cipherSuite) addAlgorithms(detector string, components []cdx.Component) {
	if len(components) == 0 {
		return
	}
	c.observations = append(c.observations, cipherAlgorithmObservation{detector: detector, components: components})
	for _, component := range components {
		if !slices.ContainsFunc(c.compos, func(existing cdx.Component) bool { return existing.BOMRef == component.BOMRef }) {
			c.compos = append(c.compos, component)
		}
	}
}

func (c cipherSuite) recordAlgorithms(evidence *networkEvidence, row model.SSLEnumCiphers) {
	if len(c.observations) == 0 {
		evidence.recordTLSAlgorithms(c.compos, row, c.detectors)
		return
	}
	for _, observation := range c.observations {
		if observation.detector != "" {
			evidence.recordTLSAlgorithms(observation.components, row, []string{observation.detector})
		}
	}
}
