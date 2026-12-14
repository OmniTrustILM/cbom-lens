// Package f5 collects approved TLS configuration through BIG-IP iControl REST.
package f5

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/observations"
	"github.com/OmniTrustILM/cbom-lens/internal/scanner/appliancetls"
)

const (
	collectionTimeout = 2 * time.Minute
	maxEntries        = 1024
	pageSize          = 100
	virtualEndpoint   = "/mgmt/tm/ltm/virtual/"
	clientProfile     = "/mgmt/tm/ltm/profile/client-ssl/"
	serverProfile     = "/mgmt/tm/ltm/profile/server-ssl/"
	certificate       = "/mgmt/tm/sys/file/ssl-cert/"
	selectIdentity    = "fullPath,name,partition,subPath"
	selectProfile     = selectIdentity + ",defaultsFrom,mode,ciphers,cipherGroup,proxySsl,proxySslPassthrough,sslForwardProxy,sslForwardProxyBypass,cert,certKeyChain"
)

// Config identifies the appliance and the permitted scope of its configuration reads.
type Config struct {
	ManagementURL        string
	CAFile               string
	Username             string
	Password             string
	Alias                model.SourceID
	Revision             model.SourceID
	VirtualServers       []string
	AdditionalPartitions []string
}

// Collect returns a validated v1 observation document without management connection details.
func Collect(ctx context.Context, cfg Config) ([]byte, error) {
	virtuals, partitions, err := approvedScope(cfg)
	if err != nil {
		return nil, err
	}
	client, err := newManagementClient(cfg)
	if err != nil {
		return nil, err
	}
	defer client.client.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(ctx, collectionTimeout)
	defer cancel()
	snapshot := appliancetls.F5Snapshot{
		Format:   appliancetls.F5Format,
		Source:   cfg.Alias,
		Revision: cfg.Revision,
	}
	snapshot.Virtuals.Items, err = client.virtualServers(ctx, virtuals)
	if err != nil {
		return nil, err
	}

	bound := make(map[string]bool)
	for _, virtual := range snapshot.Virtuals.Items {
		for _, binding := range virtual.Profiles.Items {
			if approved(partitions, binding.FullPath) {
				bound[binding.FullPath] = true
			}
		}
	}
	profileRefs := slices.Sorted(maps.Keys(bound))
	certificateRefs := make(map[string]bool)
	snapshot.ClientSSLProfiles.Items, err = client.profiles(ctx, clientProfile, profileRefs, partitions, certificateRefs)
	if err != nil {
		return nil, err
	}
	snapshot.ServerSSLProfiles.Items, err = client.profiles(ctx, serverProfile, profileRefs, partitions, certificateRefs)
	if err != nil {
		return nil, err
	}
	if len(snapshot.ClientSSLProfiles.Items)+len(snapshot.ServerSSLProfiles.Items) > maxEntries {
		return nil, errLimit
	}
	snapshot.Certificates.Items, err = client.certificates(ctx, slices.Sorted(maps.Keys(certificateRefs)))
	if err != nil {
		return nil, err
	}

	evidence, err := appliancetls.ResolveF5Snapshot(snapshot)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	collector := model.ExternalCollector{ID: "f5-bigip", Version: "1"}
	if err := observations.WriteTLSConfiguration(&out, collector, cfg.Alias, "ltm", evidence.TLSConfiguration); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func approvedScope(cfg Config) ([]string, map[string]bool, error) {
	if !cfg.Alias.Valid() || (cfg.Revision != "" && !cfg.Revision.Valid()) {
		return nil, nil, errors.New("BIG-IP alias or revision is invalid")
	}
	if len(cfg.VirtualServers) == 0 || len(cfg.VirtualServers) > maxEntries || len(cfg.AdditionalPartitions) > maxEntries {
		return nil, nil, errors.New("select at least one approved BIG-IP virtual server within the collection limits")
	}
	partitions := make(map[string]bool)
	for _, partition := range cfg.AdditionalPartitions {
		if strings.Contains(partition, "/") || !appliancetls.ValidF5Reference("/"+partition+"/x") {
			return nil, nil, errors.New("invalid BIG-IP partition")
		}
		partitions[partition] = true
	}

	virtuals := slices.Clone(cfg.VirtualServers)
	slices.Sort(virtuals)
	for _, ref := range virtuals {
		if !appliancetls.ValidF5Reference(ref) {
			return nil, nil, errors.New("invalid BIG-IP virtual server reference")
		}
		partitions[partitionOf(ref)] = true
	}
	return slices.Compact(virtuals), partitions, nil
}

func approved(partitions map[string]bool, ref string) bool {
	return appliancetls.ValidF5Reference(ref) && partitions[partitionOf(ref)]
}

func partitionOf(ref string) string {
	scope, _, _ := strings.Cut(ref[1:], "/")
	return scope
}

func naturalKey(ref string) string {
	return strings.ReplaceAll(ref, "/", "~")
}

type restIdentity struct {
	Name      string `json:"name"`
	Partition string `json:"partition"`
	SubPath   string `json:"subPath"`
}

// A short name is usable only with the explicit partition and folder from REST.
func (id restIdentity) reference(fullPath string) string {
	if appliancetls.ValidF5Reference(fullPath) {
		if id.Partition != "" && id.Partition != partitionOf(fullPath) {
			return ""
		}
		return fullPath
	}
	if fullPath == "" || strings.Contains(fullPath, "/") || id.Partition == "" ||
		strings.Contains(id.Partition, "/") || (id.Name != "" && id.Name != fullPath) {
		return fullPath
	}
	prefix := "/" + id.Partition
	if id.SubPath != "" {
		prefix += "/" + id.SubPath
	}
	if qualified := prefix + "/" + fullPath; appliancetls.ValidF5Reference(qualified) {
		return qualified
	}
	return fullPath
}

func (c *managementClient) virtualServers(ctx context.Context, references []string) ([]appliancetls.F5Virtual, error) {
	virtuals := make([]appliancetls.F5Virtual, 0, len(references))
	bindingCount := 0
	for _, ref := range references {
		var resource struct {
			restIdentity
			appliancetls.F5Virtual
		}
		path := virtualEndpoint + naturalKey(ref)
		found, err := c.get(ctx, path, url.Values{"$select": {selectIdentity + ",pool"}}, &resource)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, errors.New("approved BIG-IP virtual server was not found")
		}
		if resource.reference(resource.FullPath) != ref {
			return nil, errIdentity
		}
		bindings, err := c.bindings(ctx, path+"/profiles")
		if err != nil {
			return nil, err
		}
		bindingCount += len(bindings)
		if bindingCount > maxRequests {
			return nil, errLimit
		}
		resource.FullPath = ref
		resource.Profiles.Items = bindings
		virtuals = append(virtuals, resource.F5Virtual)
	}
	return virtuals, nil
}

func (c *managementClient) bindings(ctx context.Context, path string) ([]appliancetls.F5Binding, error) {
	bindings := make([]appliancetls.F5Binding, 0)
	for {
		var page struct {
			Items []struct {
				restIdentity
				appliancetls.F5Binding
			} `json:"items"`
			NextLink   string `json:"nextLink"`
			TotalItems *int   `json:"totalItems"`
		}
		query := url.Values{
			"$select": {selectIdentity + ",context"},
			"$top":    {strconv.Itoa(pageSize)},
			"$skip":   {strconv.Itoa(len(bindings))},
		}
		found, err := c.get(ctx, path, query, &page)
		if err != nil {
			return nil, err
		}
		count := len(bindings) + len(page.Items)
		hasMore := page.NextLink != ""
		if !found || (page.Items == nil && (page.TotalItems == nil || *page.TotalItems != 0)) ||
			(hasMore && len(page.Items) == 0) ||
			(page.TotalItems != nil && (*page.TotalItems < count || hasMore != (*page.TotalItems > count))) {
			return nil, errors.New("BIG-IP profile binding collection is incomplete")
		}
		if count > maxEntries {
			return nil, errLimit
		}
		for _, item := range page.Items {
			item.FullPath = item.reference(item.FullPath)
			bindings = append(bindings, item.F5Binding)
		}
		// A full page without pagination metadata may have a successor.
		if !hasMore && (page.TotalItems != nil || len(page.Items) != pageSize) {
			break
		}
	}
	slices.SortFunc(bindings, func(a, b appliancetls.F5Binding) int {
		if order := strings.Compare(a.FullPath, b.FullPath); order != 0 {
			return order
		}
		return strings.Compare(a.Context, b.Context)
	})
	return bindings, nil
}

func (c *managementClient) profiles(ctx context.Context, endpoint string, refs []string, partitions, certs map[string]bool) ([]appliancetls.F5Profile, error) {
	var profiles []appliancetls.F5Profile
	seen := make(map[string]bool)
	pending := slices.Clone(refs)
	for len(pending) > 0 {
		ref := pending[0]
		pending = pending[1:]
		if seen[ref] {
			continue
		}
		seen[ref] = true
		var resource struct {
			restIdentity
			appliancetls.F5Profile
		}
		found, err := c.get(ctx, endpoint+naturalKey(ref), url.Values{"$select": {selectProfile}}, &resource)
		if err != nil {
			return nil, err
		}
		if !found {
			continue
		}
		if resource.reference(resource.FullPath) != ref {
			return nil, errIdentity
		}
		if len(profiles) == maxEntries || len(resource.CertKeyChain) > 16 {
			return nil, errLimit
		}
		resource.FullPath = ref
		profiles = append(profiles, resource.F5Profile)
		if approved(partitions, resource.DefaultsFrom) {
			pending = append(pending, resource.DefaultsFrom)
		}
		if resource.CertKeyChain == nil && resource.Cert != nil && approved(partitions, *resource.Cert) {
			certs[*resource.Cert] = true
		}
		for _, link := range resource.CertKeyChain {
			if approved(partitions, link.Cert) {
				certs[link.Cert] = true
			}
		}
	}
	slices.SortFunc(profiles, func(a, b appliancetls.F5Profile) int { return strings.Compare(a.FullPath, b.FullPath) })
	return profiles, nil
}

func (c *managementClient) certificates(ctx context.Context, refs []string) ([]appliancetls.F5Object, error) {
	if len(refs) > maxEntries {
		return nil, errLimit
	}
	var certificates []appliancetls.F5Object
	for _, ref := range refs {
		var resource appliancetls.F5Object
		found, err := c.get(ctx, certificate+naturalKey(ref), url.Values{"$select": {"fullPath"}}, &resource)
		if err != nil {
			return nil, err
		}
		if found {
			if resource.FullPath != ref {
				return nil, errIdentity
			}
			certificates = append(certificates, resource)
		}
	}
	return certificates, nil
}
