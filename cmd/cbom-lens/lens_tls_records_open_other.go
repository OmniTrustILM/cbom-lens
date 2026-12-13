//go:build !unix

package main

import "os"

const tlsRecordsOpenFlags = os.O_RDONLY
