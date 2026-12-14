package appliancetls

import (
	"fmt"
	"maps"
	"regexp"
	"slices"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

type profile model.TLSConfigurationProfile
type setting = model.TLSConfigurationSetting
type certificateBinding = model.TLSConfigurationCertificateReference

func resolve(input F5Snapshot) Export {
	e := Export{
		Format: input.Format, Source: input.Source,
		TLSConfiguration: model.TLSConfiguration{
			Revision: input.Revision, Role: model.EvidenceConfiguration, DeclaredProfileFields: input.DeclaredProfileFields,
		},
	}
	certs := index(&e, input.Certificates.Items, "certificates", "certificate", "")
	for _, ref := range slices.Sorted(maps.Keys(certs)) {
		if cert := certs[ref]; !cert.ambiguous {
			e.Certificates = append(e.Certificates, cert.object)
		}
	}

	client := resolveProfiles(&e, input.ClientSSLProfiles.Items, "clientSSLProfiles", model.ConnectionClientFacing, certs)
	backend := resolveProfiles(&e, input.ServerSSLProfiles.Items, "serverSSLProfiles", model.ConnectionServerFacing, certs)
	resolveListeners(&e, input, client, backend)
	return e
}

func resolveProfiles(e *Export, items []F5Profile, collection string, side model.ConnectionSide, certs map[string]definition[F5Object]) map[string]profile {
	indexed := index(e, items, collection, "profile", side)
	out := make(map[string]profile, len(indexed))
	for _, ref := range slices.Sorted(maps.Keys(indexed)) {
		def := indexed[ref]
		if def.ambiguous {
			out[ref] = profile{}
			continue
		}
		p := profile{TLSConfigurationObject: def.object, Side: side, Settings: make(map[string]setting)}
		chain, complete := profileChain(e, def, side, indexed)
		p.Incomplete = !complete
		if len(chain) > 1 {
			p.Parent = chain[1].Ref
		}
		if !e.DeclaredProfileFields {
			chain = chain[:1]
		}
		seenSettings := make(map[string]bool)
		for _, origin := range chain {
			p.takeSettings(e, origin, seenSettings)
		}
		for _, origin := range chain {
			if origin.raw.CertKeyChain != nil || origin.raw.Cert != nil {
				p.takeCertificates(e, origin, certs)
				break
			}
		}
		out[ref] = p
		e.Profiles = append(e.Profiles, model.TLSConfigurationProfile(p))
	}
	return out
}

func profileChain(e *Export, def definition[F5Profile], side model.ConnectionSide, indexed map[string]definition[F5Profile]) ([]definition[F5Profile], bool) {
	chain := []definition[F5Profile]{def}
	seen := map[string]bool{def.Ref: true}
	current := def
	for current.raw.DefaultsFrom != "" && current.raw.DefaultsFrom != "none" {
		ref := current.raw.DefaultsFrom
		position := current.Position + "/defaultsFrom"
		parent, found := indexed[ref]
		switch {
		case !ValidF5Reference(ref):
			addIssue(e, "invalid-parent", def.Ref, "", position, side)
		case !found:
			addIssue(e, "missing-parent", def.Ref, ref, position, side)
		case parent.ambiguous:
			addIssue(e, "conflicting-parent", def.Ref, ref, position, side)
		case seen[ref]:
			addIssue(e, "cyclic-inheritance", def.Ref, ref, position, side)
		case len(chain) >= maxInheritance:
			addIssue(e, "inheritance-limit", def.Ref, ref, position, side)
		default:
			chain = append(chain, parent)
			seen[ref] = true
			current = parent
			continue
		}
		return chain[:1], false
	}
	return chain, true
}

var cipherExpression = regexp.MustCompile(`^[A-Za-z0-9!@+_=:., -]{1,256}$`)

func (p *profile) takeSettings(e *Export, def definition[F5Profile], seen map[string]bool) {
	raw := def.raw
	for _, flag := range []struct {
		name  string
		value *string
	}{
		{"mode", raw.Mode},
		{"proxySsl", raw.ProxySSL},
		{"proxySslPassthrough", raw.ProxySSLPassthrough},
		{"sslForwardProxy", raw.SSLForwardProxy},
		{"sslForwardProxyBypass", raw.SSLForwardProxyBypass},
	} {
		p.takeSetting(e, def, seen, flag.name, flag.value, func(value string) bool {
			return value == "enabled" || value == "disabled"
		})
	}
	p.takeSetting(e, def, seen, "ciphers", raw.Ciphers, cipherExpression.MatchString)
	p.takeSetting(e, def, seen, "cipherGroup", raw.CipherGroup, func(value string) bool {
		return value == "none" || ValidF5Reference(value)
	})
}

func (p *profile) takeSetting(e *Export, def definition[F5Profile], seen map[string]bool, name string, value *string, accept func(string) bool) {
	if value == nil || seen[name] {
		return
	}
	seen[name] = true
	position := def.Position + "/" + name
	if !accept(*value) {
		p.Incomplete = true
		addIssue(e, "invalid-setting", p.Ref, "", position, p.Side)
		return
	}
	p.Settings[name] = setting{Value: *value, Profile: e.declaringProfile(def.Ref), Position: position}
}

func (p *profile) takeCertificates(e *Export, def definition[F5Profile], certs map[string]definition[F5Object]) {
	if references := def.raw.CertKeyChain; references != nil {
		for i, entry := range references {
			p.takeCertificate(e, def, entry.Cert, fmt.Sprintf("%s/certKeyChain/%d/cert", def.Position, i), certs)
		}
		return
	}
	p.takeCertificate(e, def, *def.raw.Cert, def.Position+"/cert", certs)
}

func (p *profile) takeCertificate(e *Export, def definition[F5Profile], ref, position string, certs map[string]definition[F5Object]) {
	cert, found := certs[ref]
	switch {
	case ref == "" || ref == "none":
	case !ValidF5Reference(ref):
		addIssue(e, "invalid-certificate-reference", p.Ref, "", position, p.Side)
	case !found:
		addIssue(e, "missing-certificate", p.Ref, ref, position, p.Side)
	case cert.ambiguous:
		addIssue(e, "conflicting-certificate", p.Ref, ref, position, p.Side)
	default:
		p.Certificates = append(p.Certificates, certificateBinding{Ref: ref, Profile: e.declaringProfile(def.Ref), Position: position})
	}
}

func (e *Export) declaringProfile(ref string) string {
	if e.DeclaredProfileFields {
		return ref
	}
	return ""
}

func (p profile) simpleTLSEnabled() bool {
	if p.Incomplete || p.Settings["mode"].Value != "enabled" {
		return false
	}
	for _, name := range []string{"proxySsl", "proxySslPassthrough", "sslForwardProxy", "sslForwardProxyBypass"} {
		if p.Settings[name].Value != "disabled" {
			return false
		}
	}
	return true
}
