//go:build !windows

package main

import (
	"errors"
	"fmt"
	"runtime"
)

func registryHostProblem() string {
	return fmt.Sprintf("native Windows is required (runner host %s/%s)", runtime.GOOS, runtime.GOARCH)
}

func plantRegistryValue(string, []byte) (func() error, error) {
	return nil, errors.ErrUnsupported
}

func readRegistryValue(string) ([]byte, error) {
	return nil, errors.ErrUnsupported
}
