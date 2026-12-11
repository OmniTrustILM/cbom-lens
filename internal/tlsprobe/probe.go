// Package tlsprobe verifies the TLS capabilities of TCP endpoints.
package tlsprobe

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/netendpoint"
	"github.com/OmniTrustILM/cbom-lens/internal/starttls"
	"golang.org/x/sync/errgroup"
)

const (
	scanTimeout            = 30 * time.Second
	windowsScanTimeout     = 60 * time.Second
	concurrentProbesPerSet = 4
)

// Suite holds the parameters observed for a particular IANA cipher suite.
type Suite struct {
	Name                string
	KexInfo             string
	TLSGroups           []string
	TLSSignatureSchemes []string
}

// Prober uses an OpenSSL 3.5 or later executable provided by the caller.
// Its catalogs are immutable and can be used by concurrent scans.
type Prober struct {
	run       commandRunner
	protocols map[uint16]profile
}

type profile struct {
	name    string
	option  string
	groups  []string
	schemes []string
	ciphers []cipher
	upgrade starttls.Protocol
}

type cipher struct {
	iana    string
	openssl string
	auth    string
}

// New loads the available groups, signature schemes and suites from OpenSSL.
func New(ctx context.Context, opensslPath string) (*Prober, error) {
	if !filepath.IsAbs(opensslPath) {
		return nil, fmt.Errorf("OpenSSL executable path must be absolute")
	}
	ctx, cancel := opensslCatalogContext(ctx, runtime.GOOS)
	defer cancel()
	return newProber(ctx, opensslRunner(opensslPath, runtime.GOOS))
}

// Scan measures a fixed TLS version on a TCP endpoint. An empty suites list
// discovers suites from the OpenSSL catalog. An inconclusive response discards
// the whole protocol result, including results for earlier suites.
func (p *Prober) Scan(ctx context.Context, address netip.AddrPort, version uint16, suites []string) ([]Suite, error) {
	return p.scan(ctx, address, "", version, suites)
}

// ScanSTARTTLS measures cipher suites on a TCP endpoint after the caller
// has confirmed that it offers the specified upgrade.
func (p *Prober) ScanSTARTTLS(ctx context.Context, address netip.AddrPort, mode starttls.Protocol, version uint16, suites []string) ([]Suite, error) {
	switch mode {
	case starttls.SMTP, starttls.IMAP, starttls.POP3:
		return p.scan(ctx, address, mode, version, suites)
	default:
		return nil, fmt.Errorf("unsupported STARTTLS protocol")
	}
}

func (p *Prober) scan(ctx context.Context, address netip.AddrPort, upgrade starttls.Protocol, version uint16, suites []string) ([]Suite, error) {
	if !netendpoint.Valid(address) {
		return nil, fmt.Errorf("TLS probe requires a unicast address and nonzero port")
	}
	address = netip.AddrPortFrom(address.Addr().Unmap(), address.Port())
	protocol, ok := p.protocols[version]
	if !ok {
		return nil, fmt.Errorf("TLS version 0x%04x is unsupported by the probe", version)
	}
	protocol.upgrade = upgrade
	remaining, err := selectCiphers(protocol.ciphers, suites)
	if err != nil {
		return nil, err
	}
	timeout := scanTimeout
	if runtime.GOOS == "windows" {
		timeout = windowsScanTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var result []Suite
	for len(remaining) > 0 {
		baseline, err := p.handshake(ctx, address, protocol, remaining, strings.Join(protocol.groups, ":"), strings.Join(protocol.schemes, ":"))
		if err != nil {
			return nil, err
		}
		if baseline.cipher == "" {
			if len(suites) != 0 {
				return nil, fmt.Errorf("OpenSSL could not negotiate all discovered %s cipher suites", protocol.name)
			}
			break
		}
		index := slices.IndexFunc(remaining, func(c cipher) bool { return c.openssl == baseline.cipher })
		suite, err := p.scanSuite(ctx, address, protocol, remaining[index], baseline)
		if err != nil {
			return nil, fmt.Errorf("verifying cipher suite %s: %w", remaining[index].iana, err)
		}
		result = append(result, suite)
		remaining = slices.Delete(remaining, index, index+1)
	}
	slices.SortFunc(result, func(left, right Suite) int { return strings.Compare(left.Name, right.Name) })
	return result, nil
}

func (p *Prober) scanSuite(ctx context.Context, address netip.AddrPort, protocol profile, selected cipher, baseline handshakeResult) (Suite, error) {
	suite := Suite{Name: selected.iana}
	if protocol.name == "TLSv1.2" && strings.HasPrefix(selected.iana, "TLS_ECDHE_") {
		suite.KexInfo = baseline.group
	}
	if protocol.upgrade != "" || len(protocol.schemes) == 0 {
		// STARTTLS retains the baseline cipher and exchange without enumerating parameters.
		// TLS 1.0 and 1.1 select signatures implicitly.
		return suite, nil
	}
	if protocol.name == "TLSv1.3" && (baseline.group == "" && !baseline.unnamedFFDHE || baseline.scheme == "") {
		return suite, fmt.Errorf("OpenSSL did not identify a TLS 1.3 group and signature scheme")
	}
	if baseline.group != "" || baseline.unnamedFFDHE {
		groups, err := p.scanParameters(ctx, address, protocol, selected, baseline.group, true)
		if err != nil {
			return suite, err
		}
		if len(groups) == 0 {
			return suite, fmt.Errorf("OpenSSL did not verify a TLS 1.3 finite-field group")
		}
		suite.TLSGroups = groups
	}
	if baseline.scheme != "" {
		schemes, err := p.scanParameters(ctx, address, protocol, selected, baseline.scheme, false)
		suite.TLSSignatureSchemes = schemes
		return suite, err
	}
	return suite, nil
}

func (p *Prober) scanParameters(ctx context.Context, address netip.AddrPort, protocol profile, selected cipher, baseline string, groups bool) ([]string, error) {
	candidates := protocol.schemes
	if groups {
		candidates = protocol.groups
	}
	verified, err := p.verifyParameters(ctx, address, protocol, selected, candidates, baseline, groups)
	if err != nil {
		return nil, err
	}
	var observed []string
	if baseline != "" {
		observed = append(observed, baseline)
	}
	for i, accepted := range verified {
		if accepted {
			observed = append(observed, candidates[i])
		}
	}
	slices.Sort(observed)
	return observed, nil
}

func (p *Prober) verifyParameters(ctx context.Context, address netip.AddrPort, protocol profile, selected cipher, candidates []string, baseline string, groups bool) ([]bool, error) {
	verified := make([]bool, len(candidates))
	probes, probeCtx := errgroup.WithContext(ctx)
	probes.SetLimit(concurrentProbesPerSet)
	for i, candidate := range candidates {
		if probeCtx.Err() != nil {
			break
		}
		if candidate == baseline || !groups && !selected.allowsScheme(candidate) {
			continue
		}
		probes.Go(func() error {
			accepted, err := p.verifyParameter(probeCtx, address, protocol, selected, candidate, groups)
			if err != nil {
				return fmt.Errorf("offering %s: %w", candidate, err)
			}
			verified[i] = accepted
			return nil
		})
	}
	if err := probes.Wait(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return verified, nil
}

func (p *Prober) verifyParameter(ctx context.Context, address netip.AddrPort, protocol profile, selected cipher, candidate string, group bool) (bool, error) {
	offeredGroups, offeredSchemes := strings.Join(protocol.groups, ":"), candidate
	if group {
		offeredGroups, offeredSchemes = candidate, strings.Join(protocol.schemes, ":")
	}
	result, err := p.handshake(ctx, address, protocol, []cipher{selected}, offeredGroups, offeredSchemes)
	if err == nil && result.cipher == "" && group && protocol.option != tls13Option && selected.auth == "ECDSA" {
		return p.verifyGroupWithCertificateCurves(ctx, address, protocol, selected, candidate, offeredSchemes)
	}
	if err != nil || result.cipher == "" {
		return false, err
	}
	negotiated := result.scheme
	if group {
		negotiated = result.group
		if result.unnamedFFDHE && strings.HasPrefix(candidate, "ffdhe") {
			// TLS 1.3 requires the server to select an offered group. This
			// successful handshake offered only the candidate.
			negotiated = candidate
		}
	}
	if negotiated != candidate {
		return false, fmt.Errorf("OpenSSL did not verify the offered parameter")
	}
	return true, nil
}

func (p *Prober) verifyGroupWithCertificateCurves(ctx context.Context, address netip.AddrPort, protocol profile, selected cipher, candidate, schemes string) (bool, error) {
	// TLS 1.2 servers can require the certificate curve in supported_groups.
	// Put the key-exchange candidate first and count only its exact negotiation.
	groups := []string{candidate}
	for _, curve := range protocol.groups {
		if curve != candidate && (strings.HasPrefix(curve, "secp") || strings.HasPrefix(curve, "sect") || strings.HasPrefix(curve, "brainpool")) {
			groups = append(groups, curve)
		}
	}
	for len(groups) > 1 {
		result, err := p.handshake(ctx, address, protocol, []cipher{selected}, strings.Join(groups, ":"), schemes)
		if err != nil || result.group == candidate {
			return result.group == candidate, err
		}
		index := slices.Index(groups, result.group)
		if index < 1 {
			break
		}
		groups = slices.Delete(groups, index, index+1)
	}
	return false, nil
}

func (c cipher) allowsScheme(scheme string) bool {
	// TLS 1.2 cipher suites name the authentication family. OpenSSL removes
	// incompatible suites from ClientHello before sending a single-scheme offer.
	switch c.auth {
	case "RSA":
		return strings.HasPrefix(scheme, "rsa_")
	case "ECDSA":
		return strings.HasPrefix(scheme, "ecdsa_") || scheme == "ed25519" || scheme == "ed448"
	case "DSS":
		return strings.HasPrefix(scheme, "dsa_")
	default:
		return true
	}
}

func selectCiphers(catalog []cipher, names []string) ([]cipher, error) {
	if len(names) == 0 {
		return slices.Clone(catalog), nil
	}
	selected := make([]cipher, 0, len(names))
	for _, name := range names {
		iana := canonicalCipher(name)
		index := slices.IndexFunc(catalog, func(c cipher) bool { return c.iana == iana })
		if index < 0 {
			return nil, fmt.Errorf("OpenSSL cannot test discovered suite %q", name)
		}
		if suite := catalog[index]; !slices.Contains(selected, suite) {
			selected = append(selected, suite)
		}
	}
	return selected, nil
}

func canonicalCipher(name string) string {
	if suffix, ok := strings.CutPrefix(name, "TLS_AKE_WITH_"); ok {
		return "TLS_" + suffix
	}
	switch name {
	case "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305":
		return name + "_SHA256"
	default:
		return name
	}
}
