// CUE schema for CBOM-Lens configuration.

package config
// SCHEMA DEFINITION
#Config

// CBOM-Lens top-level configuration object.
#Config: {
version: 0
service: #Service
filesystem?: #Filesystem
containers?: #Containers
ports?: #Ports
registry?: #Registry
cbom?: #CBOM
}

// ScanConfig is a subset of a top level configuration which will be passed in a discovery mode by core.
#ScanConfig: {
version: 0
filesystem?: #Filesystem
containers?: #Containers
ports?: #Ports
registry?: #Registry
service?: #ServiceFields
cbom?: #CBOM
}

// CBOM defines cbom properties
#CBOM: {
  version?: ("1.6" | "1.7") | *"1.7"
  extensions?: [...string]
  source_id?: string
  subject?: {
    type: string
    name: string
    version?: string
  }
}

// Set of filesystem scanning settings; when disabled no filesystem paths are processed.
// If paths unset, current working directory is assumed.
#Filesystem: {
  enabled?: *false | bool
  paths?: [...string]
  roots?: [#FilesystemRoot, ...#FilesystemRoot]
  detectors?: #DetectorSelection
  tls_config?: *false | bool
}

#FilesystemRoot: {
  path: string
  detectors?: #DetectorSelection
}

// Go validates the stable names (x509, pem, leaks) and rejects duplicates.
#DetectorSelection: [...string]

// List of container daemon configurations to inspect (Docker/Podman).
#Containers: {
  enabled?: bool | *false
  config: [...#ContainerConfig]
  detectors?: #DetectorSelection
}

// Supported container daemon types.
#ContainerDaemon: ("" | "docker" | "podman")

// Configuration for a single container daemon integration.
// name: optional identifier (defaults to daemon type if absent).
// type: daemon implementation, defaults to docker.
// host: path or endpoint for the daemon (e.g. unix:///var/run/docker.sock). Can be specified as environment variable, like ${DOCKER_HOST}
// images: explicit image names/patterns to include (empty => discover all).
#ContainerConfig: {
  name?: string
  type?: #ContainerDaemon
  host: string
  images?: [...string]
  detectors?: #DetectorSelection
}

// TCP port scanning configuration.
// enabled: when false this entry is ignored.
// binary: optional nmap executable. Bundled builds use native scanning when left empty.
// ports: comma/range expression (e.g. "22,80,443,8000-8100") default full range.
// ipv4 / ipv6: protocol selection flags. Both default to true.
// targets: opt-in IP addresses and CIDR prefixes. Empty uses loopback.
#Ports: {
  enabled?: bool | *false
  binary?: string
  ports?: string | *"1-65535"
  ipv4?: bool | *true
  ipv6?: bool | *true
  targets?: [...string]
  network_id?: string
  if targets != _|_ if len(targets) > 0 {
    ipv4: bool | *true
    ipv6: bool | *true
  }
}

#Registry: {
	enabled?:        bool | *false
	paths?:          [...#RegistryPath]
	max_depth?:      int | *0
	max_value_size?: int | *1048576
	wow64?:          bool | *false
	include?:        #RegistryFilter
	exclude?:        #RegistryFilter
	detectors?:      #DetectorSelection
}

#RegistryPath: {
	hive: "HKLM" | "HKCU" | "HKCR" | "HKU" | "HKCC"
	key?: string | *"" // empty key walks the hive root
}

#RegistryFilter: {
	keys?:   [...string]
	values?: [...string]
}

// Schedule can be a cron 5 fields format, or macro like @yearly or a @every <duration>, which is string accepted by https://golang.org/pkg/time/#ParseDuration
// or duration in ISO 8601 format
#Schedule:
  { cron?:  #CronExpr } |
  { duration?: #ISODuration }

// CBOM-Lens service configuration.
#Service: {
  #ServiceFields...
  mode: *"manual" | "timer" | "discovery"
  schedule?: null | #Schedule
  if mode == "timer" { schedule: #Schedule }
  dir?: string
  repository?: #Repository
  server?: null | #LensServer
  core?: null | #Core
  if mode == "discovery" { 
    server: #LensServer
    core: #Core
  }
}

// OutputFields specify common output for a scanner
// verbose: extra logging output when true.
// log: destination ("stderr","stdout","discard" or file path).
// dir: local results directory.
// repository: remote repository configuration.
#ServiceFields: {
  verbose?: bool | *false
  log?: *"stderr" | "stdout" | "discard" | string
}

#Repository: {
  base_url: #URL
}

#LensServer: {
  addr: string
  base_url: #URL
  state_file: string | *"./cbom-lens-state-file"
}

#Core: {
  base_url: #URL
}

// Common fields

#CronExpr: string & =~"^(@(yearly|annually|monthly|weekly|daily|midnight|hourly)|@every.*|(?:\\S+\\s+){4}\\S+)$" & !=""
#ISODuration: string &
    =~"^P(?:\\d+W|(?:\\d+Y)?(?:\\d+M)?(?:\\d+D)?(?:T(?:\\d+H)?(?:\\d+M)?(?:\\d+S)?)?)$" & !=""
#URL: string & =~"^https?://.+"
