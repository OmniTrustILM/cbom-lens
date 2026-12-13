package main

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// These are the standard CycloneDX fields this corpus projects into facts.
// The versioned schemas perform full structural validation before projection.
type document struct {
	SpecVersion  string       `json:"specVersion"`
	Components   []component  `json:"components"`
	Dependencies []dependency `json:"dependencies"`
	Metadata     struct {
		Component  *component `json:"component"`
		Properties []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"properties"`
	} `json:"metadata"`
}

type component struct {
	Type     string      `json:"type"`
	Ref      string      `json:"bom-ref"`
	Children []component `json:"components"`
	Hashes   []struct {
		Alg     string `json:"alg"`
		Content string `json:"content"`
	} `json:"hashes"`
	Evidence struct {
		Occurrences []documentOccurrence `json:"occurrences"`
	} `json:"evidence"`
	Crypto struct {
		Kind      string `json:"assetType"`
		OID       string `json:"oid"`
		Algorithm struct {
			ExecutionEnvironment   string `json:"executionEnvironment"`
			ImplementationPlatform string `json:"implementationPlatform"`
		} `json:"algorithmProperties"`
		Certificate struct {
			SignatureAlgorithmRef string         `json:"signatureAlgorithmRef"`
			SubjectPublicKeyRef   string         `json:"subjectPublicKeyRef"`
			Related               []relatedAsset `json:"relatedCryptographicAssets"`
		} `json:"certificateProperties"`
		Material struct {
			Type         string         `json:"type"`
			Value        string         `json:"value"`
			AlgorithmRef string         `json:"algorithmRef"`
			Related      []relatedAsset `json:"relatedCryptographicAssets"`
		} `json:"relatedCryptoMaterialProperties"`
		Protocol struct {
			Type         string         `json:"type"`
			Version      string         `json:"version"`
			CipherSuites []cipherSuite  `json:"cipherSuites"`
			Refs         []string       `json:"cryptoRefArray"`
			Related      []relatedAsset `json:"relatedCryptographicAssets"`
		} `json:"protocolProperties"`
	} `json:"cryptoProperties"`
}

type documentOccurrence struct {
	Location string `json:"location"`
	Line     *int   `json:"line"`
	Offset   *int   `json:"offset"`
}

type relatedAsset struct {
	Type string `json:"type"`
	Ref  string `json:"ref"`
}

type cipherSuite struct {
	Name       string   `json:"name"`
	Algorithms []string `json:"algorithms"`
}

type dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
	Provides  []string `json:"provides"`
}

func collectRefs(value any, path string, refs map[string]bool, result *report) {
	switch item := value.(type) {
	case map[string]any:
		if ref, ok := item["bom-ref"].(string); ok {
			if refs[ref] {
				result.addIssue("duplicate-reference", path+"/bom-ref", "BOM reference occurs more than once")
			}
			refs[ref] = true
		}
		for _, key := range slices.Sorted(maps.Keys(item)) {
			collectRefs(item[key], path+"/"+key, refs, result)
		}
	case []any:
		for i, entry := range item {
			collectRefs(entry, fmt.Sprintf("%s/%d", path, i), refs, result)
		}
	}
}

func (c component) key() assetKey {
	switch c.Crypto.Kind {
	case "certificate":
		var digest string
		for _, hash := range c.Hashes {
			if hash.Alg != "SHA-256" {
				continue
			}
			value := strings.ToLower(hash.Content)
			if digest != "" && digest != value {
				return assetKey{}
			}
			digest = value
		}
		return assetKey{kind: c.Crypto.Kind, value: digest}
	case "algorithm":
		return assetKey{kind: c.Crypto.Kind, value: c.Crypto.OID}
	case "related-crypto-material":
		if c.Crypto.Material.Type != "public-key" || c.Crypto.Material.Value == "" {
			return assetKey{}
		}
		spki, err := base64.StdEncoding.DecodeString(c.Crypto.Material.Value)
		if err != nil {
			return assetKey{}
		}
		return assetKey{
			kind: c.Crypto.Kind, version: c.Crypto.Material.Type,
			value: fmt.Sprintf("%x", sha256.Sum256(spki)),
		}
	case "protocol":
		return assetKey{
			kind: c.Crypto.Kind, value: c.Crypto.Protocol.Type, version: c.Crypto.Protocol.Version,
			target: c.listenerTarget(),
		}
	}
	return assetKey{}
}

func (c component) listenerTarget() string {
	var target string
	for _, occurrence := range c.Evidence.Occurrences {
		if !strings.HasPrefix(occurrence.Location, "tcp://") {
			continue
		}
		if target != "" && target != occurrence.Location {
			return ""
		}
		target = occurrence.Location
	}
	return target
}

type declaredLink struct {
	Type, Ref string
}

func (c component) links() []declaredLink {
	var links []declaredLink
	add := func(kind, ref string) {
		if ref != "" {
			links = append(links, declaredLink{Type: kind, Ref: ref})
		}
	}

	cert := c.Crypto.Certificate
	add("signature-algorithm", cert.SignatureAlgorithmRef)
	add("subject-public-key", cert.SubjectPublicKeyRef)
	for _, link := range cert.Related {
		switch link.Type {
		case "algorithm":
			add("signature-algorithm", link.Ref)
		case "publicKey":
			add("subject-public-key", link.Ref)
		default:
			add("certificate-related-"+link.Type, link.Ref)
		}
	}

	material := c.Crypto.Material
	add("material-algorithm", material.AlgorithmRef)
	for _, link := range material.Related {
		if link.Type == "algorithm" {
			add("material-algorithm", link.Ref)
		} else {
			add("material-related-"+link.Type, link.Ref)
		}
	}

	for _, ref := range c.Crypto.Protocol.Refs {
		add("protocol-related", ref)
	}
	for _, link := range c.Crypto.Protocol.Related {
		add("protocol-"+link.Type, link.Ref)
	}
	return links
}
