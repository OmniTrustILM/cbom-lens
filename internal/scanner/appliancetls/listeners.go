package appliancetls

import (
	"fmt"
	"maps"
	"slices"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

type listener struct {
	object
	Mode     string    `json:"mode"`
	Backend  string    `json:"backend,omitempty"`
	Bindings []binding `json:"bindings,omitempty"`
}

type binding struct {
	Side     model.ConnectionSide `json:"side"`
	Profile  string               `json:"profile"`
	Position string               `json:"position"`
}

func resolveListeners(e *Export, input f5Export, client, backend map[string]profile) {
	virtuals := index(e, input.Virtuals.Items, "virtuals", "listener", "")
	passthrough := declarationRefs(e, input.Passthrough, "passthrough")
	nonTLS := declarationRefs(e, input.NonTLSProfiles, "nonTLSProfiles")
	for _, ref := range slices.Sorted(maps.Keys(passthrough)) {
		if l, found := virtuals[ref]; !found || l.ambiguous {
			addIssue(e, "unresolved-passthrough-listener", ref, "", passthrough[ref], "")
		}
	}
	for _, ref := range slices.Sorted(maps.Keys(virtuals)) {
		def := virtuals[ref]
		if def.ambiguous {
			continue
		}
		l := listener{object: def.object, Mode: "unknown"}
		switch pool := def.raw.Pool; {
		case pool == "" || pool == "none":
		case validRef(pool):
			l.Backend = pool
		default:
			addIssue(e, "invalid-backend-reference", l.Ref, "", l.Position+"/pool", "")
		}
		l.resolveBindings(e, def.raw.Profiles.Items, passthrough[ref], nonTLS, client, backend)
		e.Listeners = append(e.Listeners, l)
	}
}

func declarationRefs(e *Export, items []string, name string) map[string]string {
	out := make(map[string]string, len(items))
	for i, ref := range items {
		position := fmt.Sprintf("/%s/%d", name, i)
		if !validRef(ref) {
			addIssue(e, "invalid-declaration", "", "", position, "")
			continue
		}
		out[ref] = position
	}
	return out
}

func (l *listener) resolveBindings(e *Export, entries []f5Binding, passthrough string, nonTLS map[string]string, client, backend map[string]profile) {
	if entries == nil {
		addIssue(e, "incomplete-profiles", l.Ref, "", l.Position+"/profilesReference/items", "")
		return
	}
	var hasClient, hasBackend, uncertain bool
	for i, entry := range entries {
		position := fmt.Sprintf("%s/profilesReference/items/%d", l.Position, i)
		resolved, isTLS, ok := l.resolveBinding(e, entry, position, nonTLS, client, backend)
		uncertain = uncertain || !ok
		if !isTLS {
			continue
		}
		l.Bindings = append(l.Bindings, binding{Side: resolved.Side, Profile: resolved.Ref, Position: position})
		uncertain = uncertain || !resolved.simpleTLSEnabled(e.DeclaredProfileFields)
		hasClient = hasClient || resolved.Side == model.ConnectionClientFacing
		hasBackend = hasBackend || resolved.Side == model.ConnectionServerFacing
	}

	switch {
	case passthrough != "" && (hasClient || hasBackend):
		addIssue(e, "passthrough-conflict", l.Ref, "", passthrough, "")
	case passthrough != "" && !uncertain:
		l.Mode = "passthrough"
	case passthrough != "" || uncertain:
	case hasClient && hasBackend:
		l.Mode = "re-encryption"
	case hasClient:
		l.Mode = "termination"
	}
}

func (l listener) resolveBinding(e *Export, entry f5Binding, position string, nonTLS map[string]string, client, backend map[string]profile) (profile, bool, bool) {
	ref := entry.FullPath
	clientProfile, hasClient := client[ref]
	backendProfile, hasBackend := backend[ref]
	side := connectionSide(entry.Context)
	selected := clientProfile
	found := hasClient
	if side == model.ConnectionServerFacing {
		selected, found = backendProfile, hasBackend
	}

	switch {
	case !validRef(ref):
		addIssue(e, "invalid-profile-reference", l.Ref, "", position, side)
	case nonTLS[ref] != "" && (hasClient || hasBackend):
		addIssue(e, "conflicting-profile-kind", l.Ref, ref, position, side)
	case nonTLS[ref] != "":
		return profile{}, false, true
	case side == "":
		addIssue(e, "unknown-profile-side", l.Ref, ref, position, side)
	case !found && (hasClient || hasBackend):
		addIssue(e, "profile-side-mismatch", l.Ref, ref, position, side)
	case !found:
		addIssue(e, "missing-profile", l.Ref, ref, position, side)
	case selected.Ref == "":
		addIssue(e, "conflicting-profile", l.Ref, ref, position, side)
	default:
		return selected, true, true
	}
	return profile{}, false, false
}

func connectionSide(context string) model.ConnectionSide {
	switch context {
	case "clientside":
		return model.ConnectionClientFacing
	case "serverside":
		return model.ConnectionServerFacing
	default:
		return ""
	}
}
