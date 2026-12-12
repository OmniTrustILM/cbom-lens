package model

import (
	"io"
	"io/fs"
	"net/url"
	"path/filepath"
	"strings"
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

// ObservedEntry supplies the publication location and source scope for evidence
// read from an entry. Location continues to serve scanner filters and logging.
type ObservedEntry interface {
	Entry
	Observation() Observation
}

// FilesystemObservation gives a root-relative file a scoped publication location.
func FilesystemObservation(scope, path string) Observation {
	path = filepath.Join(scope, path)
	location := url.URL{Path: filepath.ToSlash(path)}
	if filepath.IsAbs(path) {
		location.Scheme = "filesystem"
		location.Path = "/" + strings.TrimPrefix(location.Path, "/")
	}
	return Observation{
		Location: location.String(),
		Context:  ObservationContext{Origin: ObservationOrigin{Kind: OriginFile, Scope: filepath.ToSlash(scope)}},
	}
}

// Releaser is implemented by an Entry whose source holds resources, such as
// the unpacked layers of a container image, until every entry from it has
// been scanned. The scanner calls Release once it is done with the entry.
type Releaser interface {
	Release()
}
