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
ikev2?: #IKEv2
registry?: #Registry
tls_records?: #TLSRecords
appliance_tls?: {path: string & !=""}
external_observations?: #ExternalObservations
cbom?: #CBOM
}

// ScanConfig is a subset of a top level configuration which will be passed in a discovery mode by core.
#ScanConfig: {
version: 0
filesystem?: #Filesystem
containers?: #Containers
ports?: #Ports
ikev2?: #IKEv2
registry?: #Registry
tls_records?: #TLSRecords
appliance_tls?: {path: string & !=""}
external_observations?: #ExternalObservations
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

#ExternalObservations: {
  paths: [string, ...string]
}

#IKEv2: {
  targets: [string, ...string]
  network_id?: string
}

#TLSRecords: {
  path: string & !=""
  format?: "jsonl" | "zeek" | "capture"
  listener?: string
  side?: "client-facing" | "backend"
  source?: string
  scope?: string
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

// Go validates detector names, source compatibility and duplicates.
#DetectorSelection: [...string]

// Container daemon, local image and registry image inputs.
#Containers: {
  enabled?: bool | *false
  config: [...#ContainerConfig]
  detectors?: #DetectorSelection
}

// A daemon scans selected images or enumerates them when images is empty.
// A local source selects one image from a directory or archive.
#ContainerConfig: {
  name?: string
  type: *"" | "docker" | "podman" | "local" | "registry"
  detectors?: #DetectorSelection
  if type == "local" {
    path: string
    reference?: string
    platform?: string
    host?: ""
    images?: []
  }
  if type == "registry" {
    reference: string
    platform?: string
    path?: ""
    host?: ""
    images?: []
  }
  if type != "local" && type != "registry" {
    host: string
    images?: [...string]
  }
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
