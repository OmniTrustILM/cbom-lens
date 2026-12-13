//go:build !linux || (!amd64 && !arm64)

package main

func offlinePrerequisite() string {
	return "isolated process-tree attempt tracing requires Linux amd64 or arm64"
}

func offlineHelper(_ []string) (int, bool) { return 0, false }
