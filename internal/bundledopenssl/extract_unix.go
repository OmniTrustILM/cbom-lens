//go:build !windows

package bundledopenssl

import "os"

func createHelperDirectory() (string, error) {
	return os.MkdirTemp("", "cbom-lens-openssl-")
}
