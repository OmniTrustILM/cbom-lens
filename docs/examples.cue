package config

// CUE equivalent of docs/manual-config.yaml.
// Export with: cue export docs/examples.cue -e ManualConfig --out yaml
ManualConfig: {
	version: 0
	service: {
		mode: "manual"
		dir:  "."
	}
	filesystem: {
		enabled: true
		paths:   []
	}
	containers: {
		enabled: false
		config: [{
			name: "local-docker"
			type: "docker"
			host: "${DOCKER_HOST}"
			images: ["docker.io/library/alpine:3.22.1"]
		}]
	}
	ports: {
		enabled: false
		ports:   "22,443,8443"
		ipv4:    true
		ipv6:    false
	}
	registry: {
		enabled: false
		paths: [{
			hive: "HKLM"
			key:  "SOFTWARE\\Microsoft\\SystemCertificates"
		}]
	}
	cbom: version: "1.7"
}
