package cdxprops

import (
	"cmp"
	"context"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops/ilm"
	"github.com/OmniTrustILM/cbom-lens/internal/model"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

const (
	rsaIdentifier      = "rsa@1.2.840.113549.1.1.1"
	algorithmRefPrefix = "crypto/algorithm/"
)

var (
	cryptoFunctions = &[]cdx.CryptoFunction{cdx.CryptoFunctionVerify}
	algoMap         = map[string]cdx.CryptoAlgorithmProperties{
		"ecdsa-sha2-nistp256": {
			ParameterSetIdentifier: "nistp256@1.2.840.10045.3.1.7",
			Curve:                  "nistp256",
		},
		"ecdsa-sha2-nistp384": {
			ParameterSetIdentifier: "nistp384@1.3.132.0.34",
			Curve:                  "nistp384",
		},
		"ecdsa-sha2-nistp521": {
			ParameterSetIdentifier: "nistp521@1.3.132.0.35",
			Curve:                  "nistp521",
		},
		"ssh-ed25519": {
			ParameterSetIdentifier: "ed25519@1.3.101.112",
			Curve:                  "ed25519",
		},
		"rsa-sha2-256": {
			ParameterSetIdentifier: rsaIdentifier,
		},
		"rsa-sha2-512": {
			ParameterSetIdentifier: rsaIdentifier,
		},
		"ssh-rsa": { // legacy
			ParameterSetIdentifier: rsaIdentifier,
		},
	}
)

type TLSInfo struct {
	Name    string
	Version string
	OID     string
}

func (c Converter) parseNmap(ctx context.Context, address string, port model.NmapPort, evidence *networkEvidence) (compos []cdx.Component, deps []cdx.Dependency, services []cdx.Service, err error) {
	tunnelOrService := cmp.Or(port.Service.Tunnel, port.Service.Name)

	switch {
	case tunnelOrService == "ssh":
		compos = append(compos, c.sshToCompos(ctx, port)...)
		evidence.recordSSH(compos)
	case tunnelOrService == "ssl", tunnelOrService == "http", tunnelOrService == "https", tunnelOrService == "https-alt",
		port.HasTLSProbeEvidence(), hasMailTLSEvidence(port):
		compos = append(compos, c.tlsToCompos(ctx, address, port, evidence)...)
	default:
		slog.WarnContext(ctx, "can't parse unsupported nmap service: ignoring", "service_name", port.Service.Name, "tunnel", port.Service.Tunnel)
	}

	return
}

func hasMailTLSEvidence(port model.NmapPort) bool {
	return port.Service.STARTTLSProtocol() != "" && (len(port.TLSCerts) != 0 || slices.ContainsFunc(port.Ciphers, func(row model.SSLEnumCiphers) bool {
		return len(row.Ciphers) != 0
	}))
}

func (c Converter) sshToCompos(_ context.Context, port model.NmapPort) []cdx.Component {
	ret := make([]cdx.Component, 0, len(port.SSHHostKeys))
	for _, hkey := range port.SSHHostKeys {
		compo := c.ParseSSHHostKey(hkey)
		ret = append(ret, compo)
	}
	return ret
}

func (c Converter) tlsToCompos(ctx context.Context, address string, port model.NmapPort, evidence *networkEvidence) []cdx.Component {
	compos := c.tlsCertificates(ctx, port.TLSCerts)
	evidence.recordCertificates(compos, model.SSLEnumCiphers{}, "nmap:ssl-cert")
	portRefs, portAuth := tlsCertificateReference(compos)
	var endpoint string
	if c.tlsCapabilities || evidence != nil && evidence.origin.NetworkID != "" {
		endpoint = tlsProtocolEndpoint(address, port, evidence)
	}
	for _, cipher := range port.Ciphers {
		refs, auth := portRefs, portAuth
		if cipher.DirectProbe || cipher.LegacyProbe || cipher.STARTTLS != "" {
			refs, auth = nil, tlsAuthKey{}
		}
		if cipher.Certificate != nil {
			certificates := c.tlsCertificates(ctx, []model.CertHit{*cipher.Certificate})
			refs, auth = tlsCertificateReference(certificates)
			compos = append(compos, certificates...)
			evidence.recordCertificates(certificates, cipher, cipher.Certificate.Source)
		}
		compos = append(compos, c.tlsCipherToCompos(ctx, cipher, refs, auth, endpoint, evidence)...)
	}
	return compos
}

func tlsProtocolEndpoint(address string, port model.NmapPort, evidence *networkEvidence) string {
	endpoint := port.Protocol + "/" + net.JoinHostPort(address, strconv.Itoa(port.PortNumber))
	if evidence == nil {
		return endpoint
	}
	if evidence.origin.Source != "" {
		endpoint += "/source/" + url.PathEscape(evidence.origin.Source)
	}
	if evidence.origin.NetworkID != "" {
		endpoint += "/network/" + url.PathEscape(evidence.origin.NetworkID)
	}
	return endpoint
}

func (c Converter) tlsCertificates(ctx context.Context, hits []model.CertHit) []cdx.Component {
	var compos []cdx.Component
	for _, hit := range hits {
		detection := c.CertHit(ctx, hit)
		if detection == nil {
			slog.WarnContext(ctx, "can't convert nmap TLS certificate to components: ignoring", "location", hit.Location, "source", hit.Source)
			continue
		}
		compos = append(compos, detection.Components...)
	}
	return compos
}

type tlsAuthKey struct {
	size  string
	ecdsa *cdx.Component
}

func tlsCertificateReference(compos []cdx.Component) (*[]cdx.BOMReference, tlsAuthKey) {
	for _, compo := range compos {
		if compo.CryptoProperties == nil || compo.CryptoProperties.AssetType != cdx.CryptoAssetTypeCertificate {
			continue
		}
		var key tlsAuthKey
		if cert := compo.CryptoProperties.CertificateProperties; cert != nil {
			keyRef := string(cert.SubjectPublicKeyRef)
			key.size = publicKeySizeFromPkeyRef(keyRef)
			key.ecdsa = tlsECDSAKeyAlgorithm(compos, keyRef)
		}
		return &[]cdx.BOMReference{cdx.BOMReference(compo.BOMRef)}, key
	}
	return nil, tlsAuthKey{}
}

// The TLS suite names an authentication family. Its certificate's subject key
// can identify a curve, independently of the algorithm that signed the certificate.
func tlsECDSAKeyAlgorithm(components []cdx.Component, keyRef string) *cdx.Component {
	key := slices.IndexFunc(components, func(component cdx.Component) bool {
		return component.BOMRef == keyRef && component.CryptoProperties != nil &&
			component.CryptoProperties.RelatedCryptoMaterialProperties != nil
	})
	if key < 0 {
		return nil
	}
	ref := string(components[key].CryptoProperties.RelatedCryptoMaterialProperties.AlgorithmRef)
	if !strings.HasPrefix(ref, algorithmRefPrefix+"ecdsa-") {
		return nil
	}
	index := slices.IndexFunc(components, func(component cdx.Component) bool { return component.BOMRef == ref })
	if index < 0 {
		return nil
	}
	return &components[index]
}

func publicKeySizeFromPkeyRef(ref string) string {
	// Example: "crypto/algorithm/rsa-2048@sha256:..."
	//          "crypto/algorithm/ecdsa-secp256r1@sha256:..."
	parts := strings.Split(ref, "@")
	if len(parts) == 0 {
		return ""
	}
	// Accepts both shapes: the reference points at the key component
	// (crypto/key/...) since #204, and at the algorithm component in older
	// documents. Both encode the size in the same name suffix.
	algo := strings.TrimPrefix(parts[0], algorithmRefPrefix)
	algo = strings.TrimPrefix(algo, "crypto/key/")
	if ret, ok := strings.CutPrefix(algo, "rsa-"); ok {
		return ret // e.g., "2048"
	}
	if ret, ok := strings.CutPrefix(algo, "ecdsa-"); ok {
		return ret // e.g., "secp256r1"
	}
	return ""
}

func ParseTLSInfo(input string) TLSInfo {
	patterns := map[string]TLSInfo{
		"TLSv1.3": {Name: "tls", Version: "1.3", OID: "1.3.6.1.5.5.7.6.2"},
		"TLSv1.2": {Name: "tls", Version: "1.2", OID: "1.3.6.1.5.5.7.6.1"},
		"TLSv1.1": {Name: "tls", Version: "1.1", OID: "1.3.6.1.5.5.7.6.0"},
		"TLSv1.0": {Name: "tls", Version: "1.0", OID: "1.3.6.1.4.1.311.10.3.3"},
		"TLSv1":   {Name: "tls", Version: "1.0", OID: "1.3.6.1.4.1.311.10.3.3"},
		"SSLv3":   {Name: "ssl", Version: "3.0", OID: "1.3.6.1.4.1.311.10.3.2"},
		"SSLv2":   {Name: "ssl", Version: "2.0", OID: "1.3.6.1.4.1.311.10.3.1"},
		"TLS1.3":  {Name: "tls", Version: "1.3", OID: "1.3.6.1.5.5.7.6.2"},
		"TLS1.2":  {Name: "tls", Version: "1.2", OID: "1.3.6.1.5.5.7.6.1"},
		"TLS1.1":  {Name: "tls", Version: "1.1", OID: "1.3.6.1.5.5.7.6.0"},
		"TLS1.0":  {Name: "tls", Version: "1.0", OID: "1.3.6.1.4.1.311.10.3.3"},
		"TLS 1.3": {Name: "tls", Version: "1.3", OID: "1.3.6.1.5.5.7.6.2"},
		"TLS 1.2": {Name: "tls", Version: "1.2", OID: "1.3.6.1.5.5.7.6.1"},
		"TLS 1.1": {Name: "tls", Version: "1.1", OID: "1.3.6.1.5.5.7.6.0"},
		"TLS 1.0": {Name: "tls", Version: "1.0", OID: "1.3.6.1.4.1.311.10.3.3"},
	}
	if result, ok := patterns[input]; ok {
		return result
	}
	return TLSInfo{Name: "n/a", Version: "n/a", OID: "n/a"}
}

func (cv Converter) parseTLSCiphers(ctx context.Context, row model.SSLEnumCiphers, key tlsAuthKey) []cipherSuite {
	useWireEvidence := row.LegacyProbe || row.STARTTLS != "" || row.DirectProbe
	ret := make([]cipherSuite, 0, len(row.Ciphers))
	for _, c := range row.Ciphers {
		s := cipherSuite{name: c.Name, detectors: c.Detectors}
		if cv.tlsCapabilities {
			s.tlsGroups = sortedTLSNames(c.TLSGroups)
			s.tlsSignatureSchemes = sortedTLSNames(c.TLSSignatureSchemes)
		}
		suite, ok := ParseCipherSuite(c)
		if !ok {
			name := CanonicalCipherSuiteName(c.Name)
			s.identifiers = unparsedCipherIdentifiers(c, name, useWireEvidence, len(c.TLSGroups) != 0 || len(c.TLSSignatureSchemes) != 0)
			if len(s.identifiers) == 0 {
				slog.WarnContext(ctx, "cipher suite not supported: ignoring", "name", c.Name)
				continue
			}
			s.name = name
			ret = append(ret, s)
			continue
		}

		s.identifiers = cipherSuiteIdentifiers(suite.Code)
		if useWireEvidence && len(c.Identifiers) != 0 {
			s.identifiers = c.Identifiers
		}
		cv.addTLSCipherAlgorithms(&s, c, suite, key, row)
		ret = append(ret, s)
	}
	return ret
}

func (cv Converter) tlsCipherAlgorithms(suite CipherSuite, key tlsAuthKey, observedOnly bool, row model.SSLEnumCiphers) []cdx.Component {
	// Only the suite that negotiated the leaf can reuse its key parameters.
	if row.DirectProbe && (row.CertificateCipherSuite == 0 || uint16(suite.Code) != row.CertificateCipherSuite) {
		key = tlsAuthKey{}
	}
	compos := make([]cdx.Component, 0, 4)
	info, ok := tlsExchangeInfo(suite, key.size, observedOnly, row.DirectProbe)
	if ok {
		compo := info.componentWOBomRef(cv.ilm)
		setAlgorithmPrimitive(&compo, cdx.CryptoPrimitiveKeyAgree)
		cv.BOMRefHash(&compo, info.algorithmName)
		compos = append(compos, compo)
	}

	auth := suite.KeyExchange.Auth
	if !observedOnly && (!row.DirectProbe || key.size != "" && tlsAuthMatchesLeaf(auth, row.Certificate)) {
		if auth == KauthECDSA && key.ecdsa != nil {
			compos = append(compos, *key.ecdsa)
		} else if info, ok := auth.info(key.size); ok {
			compo := info.componentWOBomRef(cv.ilm)
			setAlgorithmPrimitive(&compo, cdx.CryptoPrimitiveSignature)
			cv.BOMRefHash(&compo, info.algorithmName)
			compos = append(compos, compo)
		}
	}

	info, ok = suite.Cipher.info(suite.KeyLen, suite.Mode)
	if ok {
		compo := info.componentWOBomRef(cv.ilm)
		setAlgorithmPrimitive(&compo, cdx.CryptoPrimitiveBlockCipher)
		cv.BOMRefHash(&compo, info.algorithmName)
		compos = append(compos, compo)
	}

	if suite.Hash != "" {
		compos = append(compos, cv.hashAlgorithmCompo(string(suite.Hash)))
	}
	return compos
}

func tlsAuthMatchesLeaf(auth KeyAuthenticationAlgorithm, leaf *model.CertHit) bool {
	if leaf == nil || leaf.Cert == nil {
		return false
	}
	switch leaf.Cert.PublicKeyAlgorithm {
	case x509.RSA:
		return auth == KauthRSA
	case x509.ECDSA:
		return auth == KauthECDSA
	default:
		return false
	}
}

func tlsExchangeInfo(suite CipherSuite, authKeyLen string, observedOnly, directProbe bool) (algorithmInfo, bool) {
	exchange := suite.KeyExchange.Exchange
	if directProbe && exchange == KexRSA {
		// The exact-version leaf supplies a bit count for RSA or a curve name for ECDSA.
		for _, candidate := range []string{suite.KexInfo, authKeyLen} {
			if size, err := strconv.Atoi(candidate); err == nil && size > 0 {
				return exchange.info(strconv.Itoa(size))
			}
		}
		return algorithmInfo{}, false
	}
	if suite.KexInfo == "" && (observedOnly || directProbe && exchange == KexDHE) {
		return algorithmInfo{}, false
	}
	return exchange.info(suite.KexInfo)
}

func unparsedCipherIdentifiers(c model.SSLCipher, name string, useWireEvidence, hasTLSParameters bool) []string {
	if useWireEvidence && len(c.Identifiers) != 0 {
		return c.Identifiers
	}
	if code, known := Code(name); known && (useWireEvidence || hasTLSParameters) {
		return cipherSuiteIdentifiers(code)
	}
	return nil
}

func cipherSuiteIdentifiers(code CipherSuiteCode) []string {
	return []string{
		fmt.Sprintf("0x%X", byte(code>>8)),
		fmt.Sprintf("0x%X", byte(code&0xFF)),
	}
}

type cipherSuite struct {
	detectors           []string
	name                string
	compos              []cdx.Component
	identifiers         []string
	tlsGroups           *[]string
	tlsSignatureSchemes *[]string
	observations        []cipherAlgorithmObservation
}

func sortedTLSNames(names []string) *[]string {
	if len(names) == 0 {
		return nil
	}
	names = slices.Clone(names)
	slices.Sort(names)
	names = slices.Compact(names)
	return &names
}

func (c cipherSuite) cdx() cdx.CipherSuite {
	var algos = make([]cdx.BOMReference, 0, len(c.compos))
	for _, compo := range c.compos {
		algos = append(algos, cdx.BOMReference(compo.BOMRef))
	}
	var algop *[]cdx.BOMReference
	if len(algos) != 0 {
		algop = &algos
	}
	return cdx.CipherSuite{
		Name:                c.name,
		Algorithms:          algop,
		Identifiers:         &c.identifiers,
		TLSGroups:           c.tlsGroups,
		TLSSignatureSchemes: c.tlsSignatureSchemes,
	}
}

func (c Converter) tlsCipherToCompos(ctx context.Context, cipher model.SSLEnumCiphers, cryptoRefArray *[]cdx.BOMReference, key tlsAuthKey, endpoint string, evidence *networkEvidence) []cdx.Component {
	info := ParseTLSInfo(cipher.Name)

	var compos []cdx.Component
	var suites []cdx.CipherSuite

	for _, cs := range c.parseTLSCiphers(ctx, cipher, key) {
		compos = append(compos, cs.compos...)
		suites = append(suites, cs.cdx())
		cs.recordAlgorithms(evidence, cipher)
	}

	var suitesp *[]cdx.CipherSuite
	if len(suites) != 0 {
		suitesp = &suites
	}

	ref := "crypto/protocol/" + info.Name + "@" + info.Version
	if endpoint != "" {
		ref += "/" + endpoint
	}
	protoCompo := cdx.Component{
		Name:   cipher.Name,
		Type:   cdx.ComponentTypeCryptographicAsset,
		BOMRef: ref,
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeProtocol,
			ProtocolProperties: &cdx.CryptoProtocolProperties{
				Type:           cdx.CryptoProtocolTypeTLS,
				Version:        info.Version,
				CipherSuites:   suitesp,
				CryptoRefArray: cryptoRefArray,
			},
			OID: info.OID,
		},
	}
	if c.tlsCapabilities {
		protoCompo.Description = startTLSDescription(cipher.STARTTLS)
	}
	evidence.recordTLSProtocol(protoCompo, cipher)
	return append([]cdx.Component{protoCompo}, compos...)
}

func startTLSDescription(protocol string) string {
	switch protocol {
	case "smtp":
		return "SMTP STARTTLS"
	case "imap":
		return "IMAP STARTTLS"
	case "pop3":
		return "POP3 STLS"
	default:
		return ""
	}
}

// ParseSSHAlgorithm returns CycloneDX crypto algorithm properties for a known SSH
// host key algorithm string. It reports ok=false if the algorithm is unsupported.
func parseSSHAlgorithm(algo string) cdx.CryptoAlgorithmProperties {
	p, ok := algoMap[algo]

	if !ok {
		p.ParameterSetIdentifier = "unknown"
		p.Curve = ""
	}

	p.Primitive = cdx.CryptoPrimitiveSignature
	p.CryptoFunctions = cryptoFunctions
	return p
}

func (c Converter) ParseSSHHostKey(key model.SSHHostKey) cdx.Component {
	algoProp := parseSSHAlgorithm(key.Type)
	compo := cdx.Component{
		BOMRef: algorithmRefPrefix + key.Type + "@" + key.Bits,
		Name:   key.Type,
		Type:   cdx.ComponentTypeCryptographicAsset,
		CryptoProperties: &cdx.CryptoProperties{
			AssetType:           cdx.CryptoAssetTypeAlgorithm,
			AlgorithmProperties: &algoProp,
			OID:                 algoProp.ParameterSetIdentifier,
		},
	}

	if c.ilm {
		props := ilm.SSHHostKeyProperties(nil, key)
		compo.Properties = &props
	}

	return compo
}
