package model

import "regexp"

// SourceID is a public identifier for a local scan namespace.
type SourceID string

var sourceIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// Valid reports whether the identifier can label a local scan namespace.
func (s SourceID) Valid() bool {
	return sourceIDPattern.MatchString(string(s))
}
