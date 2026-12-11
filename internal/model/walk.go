package model

import (
	"io"
	"io/fs"
)

// MaxScanFileSize is the largest file the scan pipeline reads.
const MaxScanFileSize = 10 * 1024 * 1024

// Entry abstracts the filesystem entry - it does not matter if a file is from
// filesystem or OCI image. It allows to get the location, Open the file and perform a stat
type Entry interface {
	Location() string
	Open() (io.ReadCloser, error)
	Stat() (fs.FileInfo, error)
}

// Releaser is implemented by an Entry whose source holds resources, such as
// the unpacked layers of a container image, until every entry from it has
// been scanned. The scanner calls Release once it is done with the entry.
type Releaser interface {
	Release()
}
