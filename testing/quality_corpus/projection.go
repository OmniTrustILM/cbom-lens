package main

import (
	"fmt"
	"strings"
)

func (p *projection) scan(doc document) {
	for i, c := range doc.Components {
		p.scanComponent(c, fmt.Sprintf("/components/%d", i))
	}
	if doc.Metadata.Component != nil {
		p.scanComponent(*doc.Metadata.Component, "/metadata/component")
	}
	for _, n := range p.components {
		p.scanComponentLinks(n)
	}
	for i, dep := range doc.Dependencies {
		source := fmt.Sprintf("/dependencies/%d", i)
		p.checkReference(dep.Ref, source+"/ref")
		n := p.nodes[dep.Ref]
		n.index = source
		for _, ref := range dep.DependsOn {
			p.addLink(n, declaredLink{Type: "depends-on", Ref: ref}, "", "")
		}
		for _, ref := range dep.Provides {
			p.addLink(n, declaredLink{Type: "provides", Ref: ref}, "", "")
		}
	}
}

func (p *projection) scanComponent(c component, index string) {
	if c.Type == "cryptographic-asset" {
		asset, found := p.selectors[c.key()]
		if !found {
			asset = index
		}
		n := node{asset: asset, index: index, component: c}
		p.components = append(p.components, n)
		if c.Ref == "" {
			p.result.addIssue("missing-reference", index, "cryptographic component has no bom-ref")
		} else if _, exists := p.nodes[c.Ref]; !exists {
			p.nodes[c.Ref] = n
		}
		p.facts.identities[asset]++
		for _, occurrence := range c.Evidence.Occurrences {
			fact := occurrenceFact{
				asset: asset, location: normalizeLocation(occurrence.Location, p.roots),
				line: position(occurrence.Line), offset: position(occurrence.Offset),
			}
			p.facts.occurrences[fact] = 1
		}
	}
	for i, child := range c.Children {
		p.scanComponent(child, fmt.Sprintf("%s/components/%d", index, i))
	}
}

func (p *projection) scanComponentLinks(n node) {
	var target string
	if n.component.Crypto.Kind == "protocol" {
		target = n.component.listenerTarget()
	}
	for _, link := range n.component.links() {
		p.addLink(n, link, target, "")
	}
	for _, suite := range n.component.Crypto.Protocol.CipherSuites {
		p.facts.relationships[relationshipFact{
			kind: "cipher-suite", from: n.asset, target: target, suite: suite.Name,
		}] = 1
		for _, ref := range suite.Algorithms {
			p.addLink(n, declaredLink{Type: "suite-algorithm", Ref: ref}, target, suite.Name)
		}
	}
}

func (p *projection) checkReference(ref, description string) bool {
	if p.refs[ref] {
		return true
	}
	p.result.addIssue("dangling-reference", description, "link target is missing from this standalone document")
	return false
}

func (p *projection) addLink(from node, link declaredLink, target, suite string) {
	if !p.checkReference(link.Ref, from.index+" "+link.Type) || from.asset == "" {
		return
	}
	to := p.nodes[link.Ref]
	if to.asset == "" {
		to.asset = "<non-cryptographic target>"
	}
	kind := link.Type
	if kind == "protocol-related" && to.component.Crypto.Kind == "certificate" {
		kind = "protocol-certificate"
	}
	fact := relationshipFact{kind: kind, from: from.asset, to: to.asset, target: target, suite: suite}
	p.facts.relationships[fact] = 1
}

func (p *projection) checkProhibition(rule prohibition, describe func(relationshipFact) string) {
	if rule.Type != "unsupported-platform" {
		fact := rule.fact()
		if p.facts.relationships[fact] != 0 {
			p.result.addIssue("prohibited-relationship", describe(fact), rule.Reason)
		}
		return
	}
	for _, n := range p.components {
		if n.asset != rule.Asset {
			continue
		}
		for _, field := range rule.Fields {
			value := n.component.Crypto.Algorithm.ExecutionEnvironment
			if field == "implementationPlatform" {
				value = n.component.Crypto.Algorithm.ImplementationPlatform
			}
			if value != "" && !strings.EqualFold(value, "unknown") {
				p.result.addIssue("unsupported-platform", rule.Asset+"."+field, rule.Reason)
			}
		}
	}
}
