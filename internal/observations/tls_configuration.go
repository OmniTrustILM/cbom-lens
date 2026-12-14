package observations

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

// WriteTLSConfiguration validates and writes a v1 TLS configuration snapshot
// supplied by a collector for a named appliance and scope.
func WriteTLSConfiguration(output io.Writer, collector model.ExternalCollector, sourceID model.SourceID, scope string, evidence model.TLSConfiguration) error {
	envelope := struct {
		Version int `json:"version"`
		tlsConfigurationClaim
	}{
		Version: 1,
		tlsConfigurationClaim: tlsConfigurationClaim{
			provenance: provenance{
				Collector: collector,
				Source:    source{Kind: model.OriginNetwork, Scope: scope, ID: string(sourceID)},
			},
			TLSConfiguration: &evidence,
		},
	}
	raw, err := json.Marshal(envelope)
	if err != nil {
		return errors.New("cannot encode TLS configuration observation")
	}
	if _, err := Read(bytes.NewReader(raw)); err != nil {
		return err
	}
	if _, err := output.Write(raw); err != nil {
		return errors.New("cannot write TLS configuration observation")
	}
	return nil
}

type tlsProfileKey struct {
	ref  string
	side model.ConnectionSide
}

func (d *Document) checkTLSConfiguration() error {
	evidence := d.data.TLSConfiguration
	if evidence == nil {
		return nil
	}
	profiles := make(map[tlsProfileKey]model.TLSConfigurationProfile, len(evidence.Profiles))
	for i, profile := range evidence.Profiles {
		key := tlsProfileKey{ref: profile.Ref, side: profile.Side}
		if !registerTLSObject(profiles, key, profile.TLSConfigurationObject, profile) {
			return fmt.Errorf("/tlsConfiguration/profiles/%d requires a unique scoped profile and side", i)
		}
	}
	certificates := make(map[string]struct{}, len(evidence.Certificates))
	for i, cert := range evidence.Certificates {
		if !registerTLSObject(certificates, cert.Ref, cert, struct{}{}) {
			return fmt.Errorf("/tlsConfiguration/certificates/%d requires a unique scoped certificate", i)
		}
	}
	if err := checkTLSListeners(evidence.Listeners, profiles); err != nil {
		return err
	}
	for i, profile := range evidence.Profiles {
		if err := checkTLSProfile(profile, profiles, certificates); err != nil {
			return fmt.Errorf("/tlsConfiguration/profiles/%d: %w", i, err)
		}
	}
	return nil
}

func checkTLSListeners(listeners []model.TLSConfigurationListener, profiles map[tlsProfileKey]model.TLSConfigurationProfile) error {
	registered := make(map[string]struct{}, len(listeners))
	for i, listener := range listeners {
		if !registerTLSObject(registered, listener.Ref, listener.TLSConfigurationObject, struct{}{}) {
			return fmt.Errorf("/tlsConfiguration/listeners/%d requires a unique scoped listener", i)
		}
		for j, binding := range listener.Bindings {
			if _, ok := profiles[tlsProfileKey{ref: binding.Profile, side: binding.Side}]; !ok {
				return fmt.Errorf("/tlsConfiguration/listeners/%d/bindings/%d requires a resolved profile and side", i, j)
			}
		}
	}
	return nil
}

func registerTLSObject[K comparable, V any](objects map[K]V, key K, object model.TLSConfigurationObject, value V) bool {
	scope, _, _ := strings.Cut(strings.TrimPrefix(object.Ref, "/"), "/")
	if _, exists := objects[key]; exists || scope != object.Scope {
		return false
	}
	objects[key] = value
	return true
}

func checkTLSProfile(profile model.TLSConfigurationProfile, profiles map[tlsProfileKey]model.TLSConfigurationProfile, certificates map[string]struct{}) error {
	const maxProfileChain = 32
	chain := map[string]bool{profile.Ref: true}
	for parent := profile.Parent; parent != ""; {
		definition, found := profiles[tlsProfileKey{ref: parent, side: profile.Side}]
		if !found || chain[parent] || len(chain) == maxProfileChain {
			return errors.New("parents require a resolved acyclic inheritance chain on the same side")
		}
		chain[parent] = true
		parent = definition.Parent
	}
	for _, setting := range profile.Settings {
		if setting.Profile != "" && !chain[setting.Profile] {
			return errors.New("setting declaration must resolve in the profile's inheritance chain")
		}
	}
	for _, binding := range profile.Certificates {
		if _, found := certificates[binding.Ref]; !found {
			return errors.New("certificate must resolve in this input")
		}
		if binding.Profile != "" && !chain[binding.Profile] {
			return errors.New("certificate declaration must resolve in the profile's inheritance chain")
		}
	}
	return nil
}
