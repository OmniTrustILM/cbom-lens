//go:build !unix

package tlsconfig

import "os"

const openFileFlags = os.O_RDONLY
