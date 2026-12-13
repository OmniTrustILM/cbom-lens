package model

import (
	"errors"
	"net/netip"
	"strings"
)

type TLSRecordsFormat string

const (
	TLSRecordsJSONL   TLSRecordsFormat = "jsonl"
	TLSRecordsZeek    TLSRecordsFormat = "zeek"
	TLSRecordsCapture TLSRecordsFormat = "capture"
)

// TLSRecords selects a local file of TLS connection evidence.
type TLSRecords struct {
	Path     string           `json:"path" yaml:"path"`
	Format   TLSRecordsFormat `json:"format,omitempty" yaml:"format,omitempty"`
	Listener string           `json:"listener,omitempty" yaml:"listener,omitempty"`
	Side     string           `json:"side,omitempty" yaml:"side,omitempty"`
	Source   SourceID         `json:"source,omitempty" yaml:"source,omitempty"`
	Scope    SourceID         `json:"scope,omitempty" yaml:"scope,omitempty"`
}

func (r *TLSRecords) Validate() error {
	if r == nil {
		return nil
	}
	if path := r.Path; strings.TrimSpace(path) == "" || path == "-" || strings.Contains(path, "://") ||
		strings.HasPrefix(path, `\\`) || strings.HasPrefix(path, "//") || strings.ContainsRune(path, 0) {
		return errors.New("tls_records.path must be a local file path")
	}
	settings := r.HasNativeSettings()
	switch r.Format {
	case TLSRecordsJSONL:
		if settings {
			return errors.New("tls_records listener, side, source and scope apply to Zeek or capture input")
		}
		return nil
	case "":
		if !settings {
			return nil
		}
	case TLSRecordsZeek, TLSRecordsCapture:
	default:
		return errors.New("tls_records.format must be jsonl, zeek, or capture")
	}
	_, _, err := r.NativeAttribution()
	return err
}

func (r TLSRecords) HasNativeSettings() bool {
	return r.Listener != "" || r.Side != "" || r.Source != "" || r.Scope != ""
}

func (r TLSRecords) NativeAttribution() (netip.AddrPort, ConnectionSide, error) {
	host, tcp := strings.CutPrefix(r.Listener, "tcp://")
	listener, err := netip.ParseAddrPort(host)
	if !tcp || err != nil || listener.Port() == 0 || listener.Addr().Zone() != "" {
		return netip.AddrPort{}, "", errors.New("TLS records input requires tls_records.listener as tcp://<IP>:<port>")
	}
	var side ConnectionSide
	switch r.Side {
	case "client-facing":
		side = ConnectionClientFacing
	case "backend":
		side = ConnectionServerFacing
	default:
		return netip.AddrPort{}, "", errors.New("TLS records input requires tls_records.side as client-facing or backend")
	}
	if r.Source != "" && !r.Source.Valid() || r.Scope != "" && !r.Scope.Valid() {
		return netip.AddrPort{}, "", errors.New("tls_records.source and tls_records.scope must be publication-safe aliases")
	}
	return netip.AddrPortFrom(listener.Addr().Unmap(), listener.Port()), side, nil
}
