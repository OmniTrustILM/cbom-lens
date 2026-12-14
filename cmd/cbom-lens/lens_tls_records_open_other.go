//go:build !unix

package main

import "os"

const regularScanOpenFlags = os.O_RDONLY
