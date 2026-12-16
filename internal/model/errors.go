package model

import (
	"errors"
)

var (
	ErrTooBig  = errors.New("file too big")
	ErrNoMatch = errors.New("no match")

	// ErrIncompleteInspection allows usable detections alongside an unknown total.
	ErrIncompleteInspection = errors.New("incomplete inspection")
)
