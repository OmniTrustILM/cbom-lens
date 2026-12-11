// Package bundledopenssl provides the OpenSSL helper embedded in release builds.
package bundledopenssl

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// Available reports whether this build contains an OpenSSL helper.
func Available() bool {
	return len(executable) > 0
}

// Extract makes a private copy of the bundled helper and its license.
// Call cleanup after the last process using the helper has exited.
func Extract() (path string, cleanup func(), err error) {
	if !Available() {
		return "", nil, errors.New("this build does not contain OpenSSL")
	}
	return extract(executable, license)
}

func extract(binary, license []byte) (string, func(), error) {
	dir, err := createHelperDirectory()
	if err != nil {
		return "", nil, fmt.Errorf("create OpenSSL helper directory: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	name := "openssl"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	for _, file := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{name, binary, 0o700},
		{"LICENSE-OpenSSL.txt", license, 0o600},
	} {
		if err := os.WriteFile(filepath.Join(dir, file.name), file.data, file.mode); err != nil {
			cleanup()
			return "", nil, fmt.Errorf("extract OpenSSL file %s: %w", file.name, err)
		}
	}
	return filepath.Join(dir, name), cleanup, nil
}
