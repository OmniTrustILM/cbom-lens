//go:build sensor_minimal

package model

import (
	"fmt"

	"cuelang.org/go/cue"
)

// Check discovery settings before decoding TCPAddr can resolve a hostname.
func validateProfileConfig(value cue.Value) error {
	service := value.LookupPath(cue.ParsePath("service"))
	mode, _ := service.LookupPath(cue.ParsePath("mode")).String()
	if mode != "" && mode != ServiceModeManual {
		return fmt.Errorf("minimal profile does not support service.mode other than manual")
	}
	for _, field := range []string{"server", "core"} {
		setting := service.LookupPath(cue.ParsePath(field))
		if setting.Exists() && setting.Null() != nil {
			return fmt.Errorf("minimal profile does not support service.%s", field)
		}
	}
	return nil
}
