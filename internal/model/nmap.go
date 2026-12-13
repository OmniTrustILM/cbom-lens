package model

import (
	"slices"
	"time"
)

// NativeTCPScanSource identifies inventory collected with direct TCP probes.
const NativeTCPScanSource = "TCP"

// TLS detectors associated with individual network capabilities.
const (
	NmapCipherDetector     = "nmap:ssl-enum-ciphers"
	OpenSSLCipherDetector  = "openssl"
	GoTLSCipherDetector    = "go-tls"
	SSLHelloCipherDetector = "ssl-hello"
)

// Nmap is a result of nmap scan on a given host/ip address
type Nmap struct {
	Address        string
	LocalSourceID  string
	NetworkID      string
	Status         string
	Ports          []NmapPort
	Source         string // defaults to NMAP
	ExplicitTarget bool   // result came from explicitly configured targets
	ScanStartedAt  time.Time
	ScanEndedAt    time.Time
}

// NmapPort contains nmap output for a given port
type NmapPort struct {
	PortNumber     int
	State          string
	Protocol       string // eg tcp
	Service        NmapService
	DirectTLS      bool // confirmed by a direct TLS or SSL probe
	Ciphers        []SSLEnumCiphers
	TLSCerts       []CertHit
	SSHHostKeys    []SSHHostKey
	Scripts        []NmapScript
	ProbeStartedAt time.Time
	ProbeEndedAt   time.Time
}

// HasTLSProbeEvidence reports whether a built-in probe verified TLS or SSL.
func (p NmapPort) HasTLSProbeEvidence() bool {
	return p.DirectTLS || slices.ContainsFunc(p.Ciphers, func(row SSLEnumCiphers) bool { return row.STARTTLS != "" })
}

type NmapService struct {
	Name    string
	Product string
	Tunnel  string // can be empty
	Version string
}

// STARTTLSProtocol identifies a plaintext mail service reported by nmap.
func (s NmapService) STARTTLSProtocol() string {
	if s.Tunnel != "" {
		return ""
	}
	switch s.Name {
	case "smtp", "submission":
		return "smtp"
	case "imap", "pop3":
		return s.Name
	default:
		return ""
	}
}

// SSHHostKey is an output of `ssh-hostkey` script of nmap
type SSHHostKey struct {
	Key         string
	Type        string
	Bits        string
	Fingerprint string
}

// SSLEnumCiphers is an output of `ssl-enum-ciphers` script of nmap
type SSLEnumCiphers struct {
	Name         string
	Ciphers      []SSLCipher
	LegacyProbe  bool
	DirectProbe  bool   // direct TLS capability verified at this protocol version
	STARTTLS     string // plaintext protocol used for the verified upgrade
	NmapReported bool   // protocol version present in ssl-enum-ciphers output

	Certificate            *CertHit // leaf observed at this protocol version
	CertificateCipherSuite uint16   // TLS suite negotiated when collecting the leaf, or zero when unavailable
}

type SSLCipher struct {
	Name                string   // eg TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
	KexInfo             string   // eg secp256r1
	Identifiers         []string // wire identifiers when available
	TLSGroups           []string
	TLSSignatureSchemes []string
	Detectors           []string
	Observations        []TLSCipherObservation
}

// TLSCipherObservation retains the key exchange as reported by a specific detector.
type TLSCipherObservation struct {
	Detector string
	KexInfo  string
}

// NmapScript is a raw output of nmap script, which is not
// handled
type NmapScript struct {
	ID    string
	Value string
}
