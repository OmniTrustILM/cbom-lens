package model

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/bundledopenssl"
	"github.com/OmniTrustILM/cbom-lens/internal/log"

	"cuelang.org/go/cue"
	"cuelang.org/go/cue/cuecontext"
	cueerrors "cuelang.org/go/cue/errors"
	"cuelang.org/go/encoding/yaml"
	"github.com/creasty/defaults"
	"github.com/moby/moby/client"

	_ "embed"
)

// Enum helpers (optional).
const (
	ContainerTypeDocker   = "docker"
	ContainerTypePodman   = "podman"
	ContainerTypeLocal    = "local"
	ContainerTypeRegistry = "registry"

	AuthTypeNone        = "none"
	AuthTypeStaticToken = "static_token"

	ServiceModeManual    = "manual"
	ServiceModeTimer     = "timer"
	ServiceModeDiscovery = "discovery"

	LogStderr  = "stderr"
	LogStdout  = "stdout"
	LogDiscard = "discard"
)

// Scan is a scanning related config
type Scan struct {
	Version      int           `json:"version"` // fixed 0 for now
	Filesystem   Filesystem    `json:"filesystem"`
	Containers   Containers    `json:"containers"`
	Ports        Ports         `json:"ports"`
	IKEv2        *IKEv2        `json:"ikev2,omitempty" yaml:"ikev2,omitempty"`
	Registry     Registry      `json:"registry"`
	ApplianceTLS *ApplianceTLS `json:"appliance_tls,omitempty" yaml:"appliance_tls,omitempty"`
	TLSRecords   *TLSRecords   `json:"tls_records,omitempty" yaml:"tls_records,omitempty"`
	Service      ServiceFields `json:"service"`
	CBOM         CBOM          `json:"cbom"`

	ExternalObservations *ExternalObservations `json:"external_observations,omitempty" yaml:"external_observations,omitempty"`
}

// CanInferImageSubject limits inference to one explicitly selected input image.
func (s Scan) CanInferImageSubject() bool {
	if s.CBOM.Subject != nil || !s.Containers.Enabled || len(s.Containers.Config) != 1 ||
		s.Filesystem.Enabled || s.Ports.Enabled || s.IKEv2 != nil || s.Registry.Enabled ||
		s.TLSRecords != nil || s.ApplianceTLS != nil || s.ExternalObservations != nil {
		return false
	}
	source := s.Containers.Config[0]
	return source.Type == ContainerTypeLocal || source.Type == ContainerTypeRegistry || len(source.Images) == 1
}

// Config is a supervisor + scan related config
type Config struct {
	Version      int           `json:"version"` // fixed 0 for now
	Filesystem   Filesystem    `json:"filesystem"`
	Containers   Containers    `json:"containers"`
	Ports        Ports         `json:"ports"`
	IKEv2        *IKEv2        `json:"ikev2,omitempty" yaml:"ikev2,omitempty"`
	Registry     Registry      `json:"registry"`
	ApplianceTLS *ApplianceTLS `json:"appliance_tls,omitempty" yaml:"appliance_tls,omitempty"`
	TLSRecords   *TLSRecords   `json:"tls_records,omitempty" yaml:"tls_records,omitempty"`
	Service      Service       `json:"service"`
	CBOM         CBOM          `json:"cbom"`

	ExternalObservations *ExternalObservations `json:"external_observations,omitempty" yaml:"external_observations,omitempty"`
}

// Filesystem scanning settings.
type Filesystem struct {
	Enabled   bool               `json:"enabled"`
	Paths     []string           `json:"paths,omitempty"` // nil/empty => use CWD
	Roots     []FilesystemRoot   `json:"roots,omitempty" yaml:"roots,omitempty"`
	Detectors *DetectorSelection `json:"detectors,omitempty" yaml:"detectors,omitempty"`
	TLSConfig bool               `json:"tls_config,omitempty" yaml:"tls_config,omitempty"`
}

type FilesystemRoot struct {
	Path      string             `json:"path" yaml:"path"`
	Detectors *DetectorSelection `json:"detectors,omitempty" yaml:"detectors,omitempty"`
}

// MarshalYAML keeps the legacy paths: [] for scan jobs and omits paths when
// roots supplies the directories.
func (f Filesystem) MarshalYAML() (any, error) {
	var paths *[]string
	if f.Roots == nil || f.Paths != nil {
		paths = &f.Paths
	}
	var roots *[]FilesystemRoot
	if f.Roots != nil {
		roots = &f.Roots
	}
	return struct {
		Enabled   bool               `yaml:"enabled"`
		Paths     *[]string          `yaml:"paths,omitempty"`
		Roots     *[]FilesystemRoot  `yaml:"roots,omitempty"`
		Detectors *DetectorSelection `yaml:"detectors,omitempty"`
		TLSConfig bool               `yaml:"tls_config,omitempty"`
	}{Enabled: f.Enabled, Paths: paths, Roots: roots, Detectors: f.Detectors, TLSConfig: f.TLSConfig}, nil
}

type Containers struct {
	Enabled   bool `json:"enabled"`
	Config    ContainersConfig
	Detectors *DetectorSelection `json:"detectors,omitempty" yaml:"detectors,omitempty"`
}

type ContainersConfig []ContainerConfig

// ContainerConfig selects a daemon or a single local or registry image.
type ContainerConfig struct {
	Name             string             `json:"name,omitempty"`
	Type             string             `json:"type"`
	Host             string             `json:"host,omitempty"`   // daemon endpoint
	Images           []string           `json:"images,omitempty"` // explicit images (empty => discover)
	Detectors        *DetectorSelection `json:"detectors,omitempty" yaml:"detectors,omitempty"`
	LocalImageConfig `yaml:",inline"`
}

// TCP port scanning configuration.
type Ports struct {
	Enabled   bool     `json:"enabled"`
	Binary    string   `json:"binary,omitempty" yaml:"binary,omitempty"` // optional nmap path or name
	Ports     string   `json:"ports,omitempty"`                          // "1-65535", "22,80,8000-8100", etc.
	IPv4      bool     `json:"ipv4"`
	IPv6      bool     `json:"ipv6"`
	Targets   []string `json:"targets,omitempty" yaml:"targets,omitempty"`
	NetworkID SourceID `json:"network_id,omitempty" yaml:"network_id,omitempty"`
}

type Registry struct {
	Enabled      bool               `json:"enabled"        yaml:"enabled"`
	Paths        []RegistryPath     `json:"paths"          yaml:"paths,omitempty"`
	MaxDepth     int                `json:"max_depth"      yaml:"max_depth"` // 0 = unlimited
	MaxValueSize int                `json:"max_value_size" yaml:"max_value_size" default:"1048576"`
	WOW64        bool               `json:"wow64"          yaml:"wow64"`
	Include      RegistryFilter     `json:"include"        yaml:"include,omitempty"`
	Exclude      RegistryFilter     `json:"exclude"        yaml:"exclude,omitempty"`
	Detectors    *DetectorSelection `json:"detectors,omitempty" yaml:"detectors,omitempty"`
}

func (r Registry) IsZero() bool { return isZero(r) }

type RegistryPath struct {
	Hive string `json:"hive" yaml:"hive"` // "HKLM", "HKCU", "HKCR", "HKU", "HKCC"
	Key  string `json:"key"  yaml:"key"`
}

type RegistryFilter struct {
	Keys   []string `json:"keys"   yaml:"keys,omitempty"`
	Values []string `json:"values" yaml:"values,omitempty"`
}

type ServiceFields struct {
	Verbose bool   `json:"verbose,omitempty"`
	Log     string `json:"log,omitempty"` // "stderr"|"stdout"|"discard"|path - defaults to stderr
}

// Service configuration
type Service struct {
	ServiceFields `yaml:",inline"`

	Mode       string         `json:"mode"`                                             // must be "manual", "timer" or "discovery"
	Dir        string         `json:"dir,omitempty"`                                    // output directory
	Repository *Repository    `json:"repository,omitempty" yaml:"repository,omitempty"` // remote publication
	Schedule   *TimerSchedule `json:"schedule,omitempty"`                               // only for mode timer
	Server     *LensServer    `json:"server,omitempty"`
	Core       *Core          `json:"core,omitempty"`
}

// TimerSchedule defines the duration for a timer mode
type TimerSchedule struct {
	Cron     string `json:"cron,omitempty"`
	Duration string `json:"duration,omitempty"`
}

// Repository publication settings.
type Repository struct {
	URL URL `json:"base_url"`
}

// LensServer is configuration for the discovery mode server.
type LensServer struct {
	Addr      TCPAddr `json:"addr"` // :port or ip:port
	BaseURL   URL     `json:"base_url"`
	StateFile string  `json:"state_file"`
}

// Core is configuration for ILM Core API integration.
type Core struct {
	BaseURL URL `json:"base_url"`
}

type CBOM struct {
	Version    string      `json:"version" yaml:"version,omitempty" default:"1.7"`
	Extensions []string    `json:"extensions"`
	Subject    *BOMSubject `json:"subject,omitempty" yaml:"subject,omitempty"`
	SourceID   SourceID    `json:"source_id,omitempty" yaml:"source_id,omitempty"`
}

// BOMSubject declares the component described by the scan.
type BOMSubject struct {
	Type    string `json:"type" yaml:"type"`
	Name    string `json:"name" yaml:"name"`
	Version string `json:"version,omitempty" yaml:"version,omitempty"`
}

// Validate checks the declared subject and public source identifier.
func (c CBOM) Validate() error {
	if c.SourceID != "" && !c.SourceID.Valid() {
		return errors.New("cbom.source_id must start with an ASCII letter or digit and use at most 128 letters, digits, dots, underscores or hyphens")
	}
	return c.validateSubject()
}

func (c CBOM) validateSubject() error {
	if c.Subject == nil {
		return nil
	}
	switch c.Version {
	case "", "1.6", "1.7":
	default:
		return errors.New("cbom.version must be 1.6 or 1.7")
	}
	// The bundled CycloneDX 1.6 and 1.7 schemas share this component type enum.
	switch c.Subject.Type {
	case "application", "framework", "library", "container", "platform",
		"operating-system", "device", "device-driver", "firmware", "file",
		"machine-learning-model", "data", "cryptographic-asset":
	default:
		return errors.New("cbom.subject.type must be a supported CycloneDX component type")
	}
	if strings.TrimSpace(c.Subject.Name) == "" {
		return errors.New("cbom.subject.name must not be blank")
	}
	return nil
}

func (c Config) IsZero() bool {
	return c.Filesystem.IsZero() &&
		c.Containers.Config.IsZero() &&
		c.Ports.IsZero() &&
		c.IKEv2 == nil &&
		c.Registry.IsZero() &&
		c.TLSRecords == nil &&
		c.ApplianceTLS == nil &&
		c.ExternalObservations == nil &&
		c.Service.IsZero()
}

func (c Containers) IsZero() bool {
	return isZero(c)
}

func (c Filesystem) IsZero() bool {
	return isZero(c)
}
func (c ContainersConfig) IsZero() bool {
	return len(c) == 0
}
func (c Ports) IsZero() bool {
	return isZero(c)
}
func (c Service) IsZero() bool {
	return isZero(c)
}

func expandEnv[PT configPT](pt PT) {
	var v any = pt
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer {
		// require pointer so we can mutate
		return
	}
	rv = rv.Elem()
	postProcessRecursive(rv)
}

func postProcessRecursive(v reflect.Value) {
	if !v.IsValid() {
		return
	}
	// Public BOM identifiers and detector names stay literal.
	switch v.Type() {
	case reflect.TypeFor[BOMSubject](), reflect.TypeFor[SourceID](), reflect.TypeFor[DetectorSelection]():
		return
	}
	switch v.Kind() {
	case reflect.String:
		if v.CanSet() {
			v.SetString(os.ExpandEnv(v.String()))

		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			f := v.Field(i)
			// only exported (CanSet)
			if f.CanSet() {
				postProcessRecursive(f)
			} else {
				// still allow recursive into addressable nested structs
				if f.Kind() == reflect.Struct {
					postProcessRecursive(f)
				}
			}
		}
	case reflect.Pointer:
		if !v.IsNil() {
			postProcessRecursive(v.Elem())
		}
	case reflect.Slice:
		et := v.Type().Elem()
		switch et.Kind() {
		case reflect.String:
			if v.CanSet() {
				// copy to []string
				strs := make([]string, v.Len())
				for i := 0; i < v.Len(); i++ {
					strs[i] = v.Index(i).String()
				}
				strs = expandStrings(strs)
				// write back
				for i := 0; i < v.Len() && i < len(strs); i++ {
					v.Index(i).SetString(strs[i])
				}
				// if lengths differ, rebuild slice
				if len(strs) != v.Len() {
					newSlice := reflect.MakeSlice(v.Type(), len(strs), len(strs))
					for i := range strs {
						newSlice.Index(i).SetString(strs[i])
					}
					v.Set(newSlice)
				}
			}
		case reflect.Struct, reflect.Pointer:
			for i := 0; i < v.Len(); i++ {
				postProcessRecursive(v.Index(i))
			}
		default:
			// other slice types ignored
		}
	default:
		// other kinds ignored
	}
}

func expandStrings(slice []string) []string {
	ret := make([]string, len(slice))
	for idx, s := range slice {
		ret[idx] = os.ExpandEnv(s)
	}
	return ret
}

//go:embed config.cue
var cueSource []byte

var (
	cueCtx    *cue.Context
	cueConfig cue.Value
	cueScan   cue.Value
)

func init() {
	if len(cueSource) == 0 {
		panic("variable cueSource is empty")
	}
	cueCtx = cuecontext.New()
	compiled := cueCtx.CompileBytes(cueSource)
	if compiled.Err() != nil {
		panic(compiled.Err())
	}

	if err := compiled.Validate(); err != nil {
		panic(err)
	}

	cueConfig = compiled.LookupPath(cue.ParsePath("#Config"))
	if cueConfig.Err() != nil {
		panic(cueConfig.Err())
	}
	if err := cueConfig.Validate(); err != nil {
		panic(err)
	}

	cueScan = compiled.LookupPath(cue.ParsePath("#ScanConfig"))
	if cueScan.Err() != nil {
		panic(cueScan.Err())
	}
	if err := cueScan.Validate(); err != nil {
		panic(err)
	}
}

// LoadConfig validates YAML from r against CUE schema and decodes to Config.
// NOT SAFE for multiple goroutines
// Return CueError in a case validation phase fails
func LoadConfig(r io.Reader) (Config, error) {
	var ret Config
	if err := loadConfig1(r, &ret, cueConfig); err != nil {
		return ret, err
	}
	fixContainersConfig(ret.Containers.Config)
	fixRegistryConfig(&ret.Registry)
	return ret, nil
}

func LoadConfigFromPath(path string) (Config, error) {
	var ret Config
	if err := loadConfigFromFile1(path, &ret, cueConfig); err != nil {
		return ret, err
	}
	fixContainersConfig(ret.Containers.Config)
	fixRegistryConfig(&ret.Registry)
	return ret, nil
}

// LoadScanConfig loads a scan configuration from io.Reader
// like LoadConfig validates against CUE schema
func LoadScanConfig(r io.Reader) (Scan, error) {
	var ret Scan
	if err := loadConfig1(r, &ret, cueScan); err != nil {
		return ret, err
	}
	fixContainersConfig(ret.Containers.Config)
	fixRegistryConfig(&ret.Registry)
	return ret, nil
}

func LoadScanConfigFromPath(path string) (Scan, error) {
	var ret Scan
	if err := loadConfigFromFile1(path, &ret, cueScan); err != nil {
		return ret, err
	}
	fixContainersConfig(ret.Containers.Config)
	fixRegistryConfig(&ret.Registry)
	return ret, nil
}

type configPT interface {
	*Config | *Scan
}

func loadConfigFromFile1[PT configPT](path string, pt PT, schema cue.Value) error {
	var r io.Reader
	if path == "-" {
		r = os.Stdin
	} else {
		if !filepath.IsAbs(path) {
			var err error
			path, err = filepath.Abs(path)
			if err != nil {
				return fmt.Errorf("determining absolute path: %w", err)
			}
		}
		f, err := os.Open(path)
		if err != nil {
			return fmt.Errorf("opening config file: %w", err)
		}
		r = f
		defer func() {
			err := f.Close()
			if err != nil {
				slog.Error("can't close config file", "path", path, "error", err)
			}
		}()
	}
	err := loadConfig1(r, pt, schema)
	if err != nil {
		var cuerr CueError
		ok := errors.As(err, &cuerr)
		if ok {
			for _, d := range cuerr.Details() {
				slog.Error("validation error", d.Attr("detail"))
			}
		}
		return fmt.Errorf("parsing config: %w", err)
	}

	var filesystem *Filesystem
	var containers ContainersConfig
	var tlsRecords *TLSRecords
	var applianceTLS *ApplianceTLS
	var externalObservations *ExternalObservations
	switch cfg := any(pt).(type) {
	case *Scan:
		filesystem, containers, tlsRecords, applianceTLS = &cfg.Filesystem, cfg.Containers.Config, cfg.TLSRecords, cfg.ApplianceTLS
		externalObservations = cfg.ExternalObservations
	case *Config:
		filesystem, containers, tlsRecords, applianceTLS = &cfg.Filesystem, cfg.Containers.Config, cfg.TLSRecords, cfg.ApplianceTLS
		externalObservations = cfg.ExternalObservations
	default:
		return fmt.Errorf("unsupported config type %T", any(pt))
	}
	root := filepath.Dir(path)
	filesystem.resolvePaths(root)
	containers.resolveLocalPaths(root)
	if tlsRecords != nil && !filepath.IsAbs(tlsRecords.Path) {
		tlsRecords.Path = filepath.Join(root, tlsRecords.Path)
	}
	if applianceTLS != nil && !filepath.IsAbs(applianceTLS.Path) {
		applianceTLS.Path = filepath.Join(root, applianceTLS.Path)
	}
	if externalObservations != nil {
		externalObservations.resolvePaths(root)
	}
	return nil
}

func (f *Filesystem) resolvePaths(configRoot string) {
	if f.Paths == nil && f.Roots == nil {
		f.Paths = []string{configRoot}
	}
	for i, path := range f.Paths {
		if !filepath.IsAbs(path) {
			f.Paths[i] = filepath.Join(configRoot, path)
		}
	}
	for i, root := range f.Roots {
		if !filepath.IsAbs(root.Path) {
			f.Roots[i].Path = filepath.Join(configRoot, root.Path)
		}
	}
}

func loadConfig1[PT configPT](r io.Reader, pt PT, schema cue.Value) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	r = bytes.NewReader(b)

	yamlFile, err := yaml.Extract("config.yaml", r)
	if err != nil {
		return err
	}
	yamlValue := cueCtx.BuildFile(yamlFile)

	unified := schema.Unify(yamlValue)
	if err := unified.Validate(
		cue.All(),          // all constraints
		cue.Concrete(true), // no incomplete values
	); err != nil {
		return configValidationError(err, yamlValue, schema)
	}

	if err := unified.Decode(pt); err != nil {
		return err
	}

	expandEnv(pt)
	if err := defaults.Set(pt); err != nil {
		return err
	}
	var scan Scan
	switch cfg := any(pt).(type) {
	case *Config:
		scan = Scan{
			CBOM: cfg.CBOM, Ports: cfg.Ports, IKEv2: cfg.IKEv2,
			Filesystem: cfg.Filesystem, Containers: cfg.Containers, Registry: cfg.Registry,
			TLSRecords: cfg.TLSRecords, ApplianceTLS: cfg.ApplianceTLS, ExternalObservations: cfg.ExternalObservations,
		}
	case *Scan:
		scan = *cfg
	}
	if err := scan.CBOM.Validate(); err != nil {
		return err
	}
	if err := scan.Containers.ValidateImageInputs(); err != nil {
		return err
	}
	if err := scan.ValidateDetectorSelections(); err != nil {
		return err
	}
	if err := scan.TLSRecords.Validate(); err != nil {
		return err
	}
	if err := scan.ApplianceTLS.Validate(); err != nil {
		return err
	}
	if err := scan.ExternalObservations.Validate(); err != nil {
		return err
	}
	if _, err := scan.IKEv2.Endpoints(); err != nil {
		return err
	}
	_, err = scan.Ports.TargetPrefixes()
	return err
}

func configValidationError(err error, config, schema cue.Value) error {
	for _, issue := range cueerrors.Errors(err) {
		switch path := normalizePath(issue.Path()); {
		case path == "external_observations" || strings.HasPrefix(path, "external_observations."):
			return errors.New("external_observations.paths requires a list of local file paths")
		case path == "appliance_tls" || strings.HasPrefix(path, "appliance_tls."):
			return errors.New("appliance_tls requires a local file path in appliance_tls.path")
		case path == "tls_records" || path == "tls_records.path":
			return errors.New("tls_records requires a local file path in tls_records.path")
		case path == "tls_records.format":
			return errors.New("tls_records.format must be jsonl, zeek, or capture")
		case path == "tls_records.side":
			return errors.New("tls_records.side must be client-facing or backend")
		case strings.HasPrefix(path, "tls_records."):
			return errors.New("tls_records accepts path, format, listener, side, source, and scope as strings")
		case path == "ikev2" || path == "ikev2.targets" || strings.HasPrefix(path, "ikev2.targets."):
			return errors.New("ikev2.targets must be a nonempty list of endpoint strings")
		case path == "ikev2.network_id":
			return errors.New("ikev2.network_id must be a string")
		case path == "ports.detectors":
			return errors.New("ports.detectors is unsupported; select content detectors on filesystem, containers or registry sources")
		case strings.HasSuffix(path, ".detectors"), strings.Contains(path, ".detectors."):
			return fmt.Errorf("%s must be a list of detector names (x509, pem, leaks)", path)
		case path == "filesystem.roots":
			return errors.New("filesystem.roots must be a nonempty list of filesystem roots")
		case path == "cbom.source_id":
			return errors.New("cbom.source_id must be a string")
		case path == "ports.network_id":
			return errors.New("ports.network_id must be a string")
		case path == "cbom.subject" || strings.HasPrefix(path, "cbom.subject."):
			return errors.New("cbom.subject requires a string type and name, with an optional string version")
		}
	}
	return CueError{cuerr: err, config: config, schema: schema}
}

// CueError provides more user friendly validation errors on top of
// those generated by cuelang itself
type CueError struct {
	cuerr  error
	config cue.Value // content of --config file
	schema cue.Value // loaded cue schema
}

// Error implements error interface, returns the string content of underlying
// cue error
func (e CueError) Error() string {
	return e.cuerr.Error()
}

// Unwrap allows one to get the original error via errors.As
func (e CueError) Unwrap() error {
	return e.cuerr
}

// Details provide human-friendlier error messages
func (e CueError) Details() []CueErrorDetail {
	return humanize(e.cuerr, e.config, e.schema)
}

// DefaultConfig returns a default configuration for cbom-lens
// It tries to discover and ping docker/podman sockets, so those
// scans can be added to the list
// NOT SAFE for multiple goroutines
func DefaultConfig(ctx context.Context) Config {
	portsEnabled := true
	var nmap string
	if !bundledopenssl.Available() {
		var err error
		nmap, err = exec.LookPath("nmap")
		if err != nil {
			portsEnabled = false
			slog.WarnContext(ctx, "nmap binary not found")
		}
	}

	var cfg = Config{
		Version: 0,
		Filesystem: Filesystem{
			Enabled: true,
			Paths:   []string{},
		},
		Ports: Ports{
			Enabled: portsEnabled,
			Binary:  nmap,
			Ports:   "1-65535",
			IPv4:    true,
			IPv6:    true,
		},
		Service: Service{
			ServiceFields: ServiceFields{
				Verbose: true,
				Log:     "stderr",
			},
			Mode: ServiceModeManual,
			Dir:  ".",
		},
	}

	var containers ContainersConfig
	slog.DebugContext(ctx, "probing docker/podman sockets")
	// detect docker socket
	for _, path := range []string{"${DOCKER_HOST}", "/run/docker.sock", "/var/run/docker.sock"} {
		ctx = log.ContextAttrs(ctx, slog.String("path", path))
		cc, err := containerConfig(ctx, ContainerTypeDocker, path)
		if err != nil {
			slog.DebugContext(ctx, "probe failed", "error", err)
			continue
		}
		containers = append(containers, cc)
	}
	// detect podman sockets
	for _, path := range []string{"${PODMAN_SOCKET}", "/run/podman/podman.sock", "/var/run/podman/podman.sock"} {
		ctx = log.ContextAttrs(ctx, slog.String("path", path))
		cc, err := containerConfig(ctx, ContainerTypePodman, path)
		if err != nil {
			slog.DebugContext(ctx, "probe failed", "error", err)
			continue
		}
		containers = append(containers, cc)
	}

	if len(containers) > 0 {
		cfg.Containers.Enabled = true
		cfg.Containers.Config = containers
	}

	if err := defaults.Set(&cfg); err != nil {
		slog.ErrorContext(ctx, "can't set default values in config: continuing with empty values", "error", err)
	}

	cfg.CBOM.Extensions = append(cfg.CBOM.Extensions, "ilm")
	return cfg
}

func containerConfig(ctx context.Context, typ string, sockPath string) (ContainerConfig, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	sockPath = os.ExpandEnv(sockPath)
	realHost, err := probeDockerLikeSocket(ctx, sockPath)
	if err != nil {
		return ContainerConfig{}, err
	}
	return ContainerConfig{
		Name:   typ,
		Type:   typ,
		Host:   realHost,
		Images: []string{},
	}, nil
}

func fixDockerHost(sockPath string) string {
	// Only apply unix:// prefix on Unix-like systems
	if runtime.GOOS == "windows" {
		return sockPath
	}
	if strings.HasPrefix(sockPath, "/") && !strings.Contains(sockPath, "://") {
		return "unix://" + sockPath
	}
	return sockPath
}

func fixContainersConfig(configs ContainersConfig) {
	for idx := range configs {
		host := configs[idx].Host
		configs[idx].Host = fixDockerHost(host)
	}
}

// defaultRegistryPaths are scanned when the registry scanner is enabled but no
// explicit paths are configured. The defaults target the well-known Windows
// crypto subtrees under both the machine-wide (HKLM) and current-user (HKCU)
// hives — certificate stores and the Cryptography configuration — rather than
// the hive roots. Scanning the full hives at unlimited depth would read
// hundreds of thousands of values through every detector; these subtrees keep
// the zero-config scan focused on cryptographic material. Users who need wider
// coverage can set paths explicitly.
func defaultRegistryPaths() []RegistryPath {
	return []RegistryPath{
		{Hive: "HKLM", Key: `SOFTWARE\Microsoft\SystemCertificates`},
		{Hive: "HKLM", Key: `SOFTWARE\Microsoft\Cryptography`},
		{Hive: "HKCU", Key: `SOFTWARE\Microsoft\SystemCertificates`},
		{Hive: "HKCU", Key: `SOFTWARE\Microsoft\Cryptography`},
	}
}

// fixRegistryConfig applies defaults to a Registry config. When the scanner is
// enabled but no paths are given it falls back to the curated crypto subtrees
// from defaultRegistryPaths, mirroring how an empty filesystem path list
// defaults to a sensible scan target rather than scanning nothing.
func fixRegistryConfig(r *Registry) {
	if r.Enabled && len(r.Paths) == 0 {
		r.Paths = defaultRegistryPaths()
	}
}

func probeDockerLikeSocket(ctx context.Context, sockPath string) (string, error) {
	// Build host URL
	var host = fixDockerHost(sockPath)

	cli, err := client.New(client.WithHost(host))
	if err != nil {
		return "", fmt.Errorf("new client: %w", err)
	}
	defer func() { _ = cli.Close() }()

	if _, err = cli.Ping(ctx, client.PingOptions{}); err != nil {
		// Distinguish a host that is silent from one that refuses: the
		// client passes context errors through undecorated, and the
		// resulting *url.Error is a net.Error reporting Timeout, while a
		// refused dial is replaced by its own error type.
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return "", fmt.Errorf("ping timeout: %w", err)
		}
		return "", fmt.Errorf("ping failed: %w", err)
	}

	return host, nil
}

func isZero[T any](v T) bool {
	return reflect.ValueOf(v).IsZero()
}
