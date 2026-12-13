package cdxprops

import (
	"cmp"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

type networkEvidence struct {
	inventory    model.Nmap
	port         model.NmapPort
	origin       model.ObservationOrigin
	target       model.ObservationTarget
	observations []model.Observation
}

func newNetworkEvidence(inventory model.Nmap, port model.NmapPort) networkEvidence {
	evidence := networkEvidence{
		inventory: inventory,
		port:      port,
		origin:    model.ObservationOrigin{Kind: model.OriginNetwork},
	}
	if address, err := netip.ParseAddr(inventory.Address); err == nil {
		address = address.Unmap()
		evidence.origin.Scope = address.String()
		if address.IsLoopback() {
			evidence.origin.Source = inventory.LocalSourceID
		} else if inventory.NetworkID != "" {
			evidence.origin.NetworkID = inventory.NetworkID
			if address.IsLinkLocalUnicast() {
				evidence.origin.Source = inventory.LocalSourceID
			}
		}
		if port.Protocol != "" && port.PortNumber > 0 && port.PortNumber <= 65535 {
			uri := url.URL{Scheme: port.Protocol, Host: net.JoinHostPort(evidence.origin.Scope, strconv.Itoa(port.PortNumber))}
			evidence.target.Endpoint = uri.String()
		}
	}
	return evidence
}

func (e networkEvidence) location() string {
	if e.target.Endpoint != "" {
		return e.target.Endpoint
	}
	if len(e.observations) == 0 || e.port.PortNumber < 1 || e.port.PortNumber > 65535 {
		return ""
	}
	switch e.port.Protocol {
	case "tcp", "udp", "sctp":
		return e.port.Protocol + " port " + strconv.Itoa(e.port.PortNumber)
	default:
		return ""
	}
}

func (e *networkEvidence) recordSSH(components []cdx.Component) {
	if e == nil || len(components) == 0 {
		return
	}
	detector, native := "nmap:ssh-hostkey", e.inventory.Source == model.NativeTCPScanSource
	if native {
		detector = "native-ssh"
	}
	e.record(components, "ssh", "", "ssh-key-probe", detector, model.EvidenceSuccessfulProbe, native)
}

func (e *networkEvidence) recordCertificates(components []cdx.Component, row model.SSLEnumCiphers, source string) {
	if e == nil || len(components) == 0 {
		return
	}
	detector, method, role, native := source, "tls-certificate-probe", model.EvidenceSuccessfulProbe, true
	switch source {
	case "nmap:ssl-cert":
		native = false
	case "TLS":
		detector = model.GoTLSCipherDetector
	case "SSL":
		detector, method = model.SSLHelloCipherDetector, "ssl-hello"
	default:
		detector, method, role = "", "", ""
	}
	if row.STARTTLS != "" {
		method = "starttls-certificate-probe"
	}
	e.record(components, cmp.Or(row.STARTTLS, "tls"), row.Name, method, detector, role, native)
}

func (e *networkEvidence) recordTLSAlgorithms(components []cdx.Component, row model.SSLEnumCiphers, detectors []string) {
	if e == nil || len(components) == 0 {
		return
	}
	for _, detector := range detectors {
		e.recordTLS(components, row, detector)
	}
	if len(detectors) == 0 && e.nmapOnly(row) {
		e.recordTLS(components, row, model.NmapCipherDetector)
	}
}

func (e *networkEvidence) recordTLSProtocol(component cdx.Component, row model.SSLEnumCiphers) {
	if e == nil {
		return
	}
	var detectors []string
	if row.NmapReported || e.nmapOnly(row) {
		detectors = append(detectors, model.NmapCipherDetector)
	}
	if row.DirectProbe || row.STARTTLS != "" {
		detectors = append(detectors, model.OpenSSLCipherDetector)
	}
	for _, cipher := range row.Ciphers {
		for _, detector := range cipher.Detectors {
			if !slices.Contains(detectors, detector) {
				detectors = append(detectors, detector)
			}
		}
	}
	for _, detector := range detectors {
		e.recordTLS([]cdx.Component{component}, row, detector)
	}
}

func (e *networkEvidence) nmapOnly(row model.SSLEnumCiphers) bool {
	return e.inventory.Source != model.NativeTCPScanSource && !row.DirectProbe && !row.LegacyProbe && row.STARTTLS == ""
}

func (e *networkEvidence) recordTLS(components []cdx.Component, row model.SSLEnumCiphers, detector string) {
	method, role := "tls-capability-probe", model.EvidenceSuccessfulProbe
	switch {
	case detector == model.NmapCipherDetector:
		method = "tls-enumeration"
	case detector == model.SSLHelloCipherDetector:
		method, role = "ssl-hello", model.EvidenceAdvertisedOption
	case row.STARTTLS != "":
		method = "starttls-capability-probe"
	}
	e.record(components, cmp.Or(row.STARTTLS, "tls"), row.Name, method, detector, role, detector != model.NmapCipherDetector)
}

func (e *networkEvidence) record(components []cdx.Component, service, protocol, method, detector string, role model.EvidenceRole, native bool) {
	details := model.ObservationContext{
		Origin:   e.origin,
		Target:   e.target,
		Method:   method,
		Detector: detector,
		Role:     role,
		Protocol: protocol,
	}
	details.Target.Service = service
	if native {
		details.ObservedAt, details.ObservedUntil = observationInterval(e.port.ProbeStartedAt, e.port.ProbeEndedAt)
	} else {
		details.ObservedAt, details.ObservedUntil = observationInterval(e.inventory.ScanStartedAt, e.inventory.ScanEndedAt)
	}
	for _, component := range components {
		e.observations = append(e.observations, model.Observation{AssetRef: component.BOMRef, Context: details})
	}
}

func observationInterval(start, end time.Time) (time.Time, time.Time) {
	if !end.IsZero() && end.Before(start) {
		return start, time.Time{}
	}
	return start, end
}
