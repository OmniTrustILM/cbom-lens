package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"
)

const (
	syntheticProxySource = "synthetic-proxy"
	handshakeRecord      = "synthetic-handshake-record"
	configRecord         = "synthetic-config-read"
)

type proxyLeg struct {
	Side   string `json:"side"`
	Target string `json:"target"`
}

type proxyEvent struct {
	proxyLeg
	Kind              string `json:"kind"`
	Method            string `json:"method"`
	ObservedAt        string `json:"observedAt"`
	Protocol          string `json:"protocol"`
	ProtocolVersion   string `json:"protocolVersion"`
	Suite             string `json:"suite"`
	CertificateSHA256 string `json:"certificateSHA256"`
}

type proxyEvents struct {
	Version      int          `json:"version"`
	Scenario     string       `json:"scenario"`
	ExpectedLegs []proxyLeg   `json:"expectedLegs"`
	Events       []proxyEvent `json:"events"`
}

type proxyEvidenceReport struct {
	Visibility           string     `json:"visibility"`
	RawEvents            int        `json:"rawEvents"`
	DistinctHandshakes   int        `json:"distinctHandshakes"`
	ConfigurationRecords int        `json:"configurationRecords"`
	DuplicateReplays     int        `json:"duplicateReplays"`
	MissingHandshakeLegs []proxyLeg `json:"missingHandshakeLegs"`
}

func decodeProxyEvents(raw []byte) (*proxyEvents, error) {
	var records proxyEvents
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&records); err != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, fmt.Errorf("proxy evidence must be one event document with known fields")
	}
	if records.Version != 1 || records.Scenario == "" || len(records.ExpectedLegs) != 2 {
		return nil, fmt.Errorf("proxy evidence requires version 1, a scenario and two expected legs")
	}
	expected, err := proxyExpectedLegs(records.ExpectedLegs)
	if err != nil {
		return nil, err
	}
	for i, event := range records.Events {
		if !expected[event.proxyLeg] || !event.valid() {
			return nil, fmt.Errorf("proxy evidence events/%d has invalid observation fields", i)
		}
	}
	return &records, nil
}

func proxyExpectedLegs(legs []proxyLeg) (map[proxyLeg]bool, error) {
	expected := make(map[proxyLeg]bool, len(legs))
	sides, targets := make(map[string]bool, len(legs)), make(map[string]bool, len(legs))
	for i, leg := range legs {
		address, tcp := strings.CutPrefix(leg.Target, "tcp://")
		endpoint, err := netip.ParseAddrPort(address)
		if (leg.Side != "client-facing" && leg.Side != "backend") || !tcp || err != nil || endpoint.Port() == 0 ||
			sides[leg.Side] || targets[leg.Target] {
			return nil, fmt.Errorf("proxy evidence expectedLegs/%d must identify a distinct side and TCP endpoint", i)
		}
		sides[leg.Side], targets[leg.Target], expected[leg] = true, true, true
	}
	return expected, nil
}

func (event proxyEvent) valid() bool {
	_, timestampErr := time.Parse(time.RFC3339Nano, event.ObservedAt)
	kindMatchesMethod := (event.Kind == "handshake" && event.Method == handshakeRecord) ||
		(event.Kind == "configuration" && event.Method == configRecord)
	certificate := assetKey{kind: "certificate", value: event.CertificateSHA256}
	return kindMatchesMethod && timestampErr == nil && event.Protocol == "tls" &&
		event.ProtocolVersion != "" && event.Suite != "" && certificate.valid()
}

type proxyClaim struct {
	proxyLeg
	asset             assetKey
	method            string
	observedAt        string
	suite             string
	certificateSHA256 string
}

type proxyHandshakeClaims struct {
	index                 int
	protocol, certificate proxyClaim
}

func checkProxyEvidence(truth manifest, r *report) *proxyEvidenceReport {
	claims, eventClaims, evidence := truth.proxyEvents.observedClaims()
	truth.matchProxyClaims(claims, r)
	for _, event := range eventClaims {
		if !claims[event.protocol] || !claims[event.certificate] {
			r.addIssue("unaccounted-proxy-handshake", fmt.Sprintf("events/%d", event.index), "independent handshake lacks matching protocol or certificate truth")
		}
	}
	return evidence
}

func (records *proxyEvents) observedClaims() (map[proxyClaim]bool, []proxyHandshakeClaims, *proxyEvidenceReport) {
	evidence := &proxyEvidenceReport{
		Visibility: "complete", RawEvents: len(records.Events), MissingHandshakeLegs: []proxyLeg{},
	}
	seen := make(map[proxyEvent]bool)
	observedLegs := make(map[proxyLeg]bool)
	var eventClaims []proxyHandshakeClaims
	claims := make(map[proxyClaim]bool)
	for i, event := range records.Events {
		if seen[event] {
			evidence.DuplicateReplays++
			continue
		}
		seen[event] = true
		if event.Kind == "configuration" {
			evidence.ConfigurationRecords++
			continue
		}
		evidence.DistinctHandshakes++
		observedLegs[event.proxyLeg] = true
		certificateSHA256 := strings.ToLower(event.CertificateSHA256)
		certificate := proxyClaim{
			proxyLeg: event.proxyLeg, method: event.Method, observedAt: event.ObservedAt,
			asset: assetKey{kind: "certificate", value: certificateSHA256},
		}
		protocol := certificate
		protocol.asset = assetKey{kind: "protocol", value: event.Protocol, version: event.ProtocolVersion, target: event.Target}
		protocol.suite, protocol.certificateSHA256 = event.Suite, certificateSHA256
		claims[protocol], claims[certificate] = false, false
		eventClaims = append(eventClaims, proxyHandshakeClaims{index: i, protocol: protocol, certificate: certificate})
	}
	for _, leg := range records.ExpectedLegs {
		if !observedLegs[leg] {
			evidence.MissingHandshakeLegs = append(evidence.MissingHandshakeLegs, leg)
			evidence.Visibility = "partial"
		}
	}

	return claims, eventClaims, evidence
}

func (truth manifest) matchProxyClaims(claims map[proxyClaim]bool, r *report) {
	assets := make(map[string]expectedAsset)
	for _, asset := range truth.Assets {
		assets[asset.ID] = asset
	}
	for i, occurrence := range truth.Occurrences {
		if occurrence.Source != syntheticProxySource {
			continue
		}
		asset := assets[occurrence.Asset]
		claim := proxyClaim{
			proxyLeg: proxyLeg{Side: occurrence.Side, Target: occurrence.Target},
			asset:    asset.key(), method: occurrence.Method, observedAt: occurrence.ObservedAt,
		}
		code := "unsubstantiated-proxy-observation"
		if asset.Kind == "protocol" {
			code = "unsubstantiated-proxy-negotiation"
			claim.suite, claim.certificateSHA256 = proxyNegotiationLinks(truth.Relationships, assets, occurrence)
		}
		if _, supported := claims[claim]; occurrence.Location != occurrence.Target || !supported {
			r.addIssue(code, fmt.Sprintf("occurrences/%d", i), "proxy claim requires a matching independent handshake record")
			continue
		}
		claims[claim] = true
	}
}

func proxyNegotiationLinks(links []expectedRelation, assets map[string]expectedAsset, occurrence expectedOccurrence) (suite, certificateSHA256 string) {
	for _, link := range links {
		if link.Source != syntheticProxySource || link.From != occurrence.Asset || link.Target != occurrence.Target {
			continue
		}
		switch link.Type {
		case "cipher-suite":
			if suite != "" && suite != link.Suite {
				return "", ""
			}
			suite = link.Suite
		case "protocol-certificate":
			certificate := assets[link.To].key()
			if certificate.kind != "certificate" || (certificateSHA256 != "" && certificateSHA256 != certificate.value) {
				return "", ""
			}
			certificateSHA256 = certificate.value
		}
	}
	return suite, certificateSHA256
}
