package model

// TLSConfiguration is a collector's configuration evidence for one snapshot.
type TLSConfiguration struct {
	Revision     SourceID                   `json:"revision,omitempty"`
	Role         EvidenceRole               `json:"role"`
	Listeners    []TLSConfigurationListener `json:"listeners,omitempty"`
	Profiles     []TLSConfigurationProfile  `json:"profiles,omitempty"`
	Certificates []TLSConfigurationObject   `json:"certificates,omitempty"`
	Issues       []TLSConfigurationIssue    `json:"issues,omitempty"`

	DeclaredProfileFields bool `json:"declaredProfileFields,omitempty"`
}

type TLSConfigurationObject struct {
	Ref      string `json:"ref"`
	Scope    string `json:"scope"`
	Position string `json:"position"`
}

type TLSConfigurationListener struct {
	TLSConfigurationObject
	Mode     string                    `json:"mode"`
	Backend  string                    `json:"backend,omitempty"`
	Bindings []TLSConfigurationBinding `json:"bindings,omitempty"`
}

type TLSConfigurationBinding struct {
	Side     ConnectionSide `json:"side"`
	Profile  string         `json:"profile"`
	Position string         `json:"position"`
}

type TLSConfigurationProfile struct {
	TLSConfigurationObject
	Side         ConnectionSide                         `json:"side"`
	Parent       string                                 `json:"parent,omitempty"`
	Settings     map[string]TLSConfigurationSetting     `json:"settings,omitempty"`
	Certificates []TLSConfigurationCertificateReference `json:"certificates,omitempty"`
	Incomplete   bool                                   `json:"incomplete,omitempty"`
}

type TLSConfigurationSetting struct {
	Value    string `json:"value"`
	Profile  string `json:"profile,omitempty"`
	Position string `json:"position"`
}

type TLSConfigurationCertificateReference struct {
	Ref      string `json:"ref"`
	Profile  string `json:"profile,omitempty"`
	Position string `json:"position"`
}

type TLSConfigurationIssue struct {
	Code      string         `json:"code"`
	Owner     string         `json:"owner,omitempty"`
	Reference string         `json:"reference,omitempty"`
	Position  string         `json:"position"`
	Side      ConnectionSide `json:"side,omitempty"`
}
