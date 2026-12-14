package main

import (
	"fmt"
	"runtime/debug"

	"github.com/spf13/cobra"
)

var version = "dev"
var configPath string // actual config file used (if loaded)

func doVersion(cmd *cobra.Command, args []string) error {
	if configPath != "" {
		fmt.Printf("config: %s\n", configPath)
	}
	fmt.Printf("cbom-lens: %s\n", version)

	info, ok := debug.ReadBuildInfo()
	if !ok || info == nil {
		fmt.Printf("build info not available\n")
	} else {
		fmt.Printf("go:     %s\n", info.GoVersion)
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				fmt.Printf("commit: %s\n", s.Value)
			case "vcs.time":
				fmt.Printf("date:   %s\n", s.Value)
			case "vcs.modified":
				fmt.Printf("dirty:  %s\n", s.Value)
			}
		}
	}
	fmt.Println()

	return nil
}
