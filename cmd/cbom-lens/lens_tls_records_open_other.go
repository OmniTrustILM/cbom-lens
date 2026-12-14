//go:build !unix && !sensor_minimal

package main

import "os"

const regularScanOpenFlags = os.O_RDONLY
