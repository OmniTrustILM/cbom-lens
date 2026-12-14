// Package ikeprobe observes proposal selection in IKEv2 IKE_SA_INIT replies.
package ikeprobe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"
)

// Status describes the outcome of one IKE_SA_INIT exchange.
type Status string

const (
	Selected     Status = "selected"
	Rejected     Status = "rejected"
	Inconclusive Status = "inconclusive"
)

// Transform uses the IANA transform type and ID. KeyLength is in bits and is
// zero when the selection has no Key Length attribute.
type Transform struct {
	Type      uint8
	ID        uint16
	KeyLength uint16
}

// Result contains a proposal number and transforms only for a valid selection.
type Result struct {
	Status         Status
	ProposalNumber uint8
	Transforms     []Transform
}

// Probe sends one IKE_SA_INIT request to an explicitly configured UDP host:port.
// It returns inconclusive for transport failures, malformed replies, and
// challenges that would require another exchange.
func Probe(ctx context.Context, endpoint string) (Result, error) {
	inconclusive := Result{Status: Inconclusive}
	host, portText, err := net.SplitHostPort(endpoint)
	if err != nil || host == "" {
		return inconclusive, errors.New("IKEv2 endpoint must specify a host and UDP port")
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return inconclusive, errors.New("invalid IKEv2 UDP port")
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
	}
	deadline, _ := ctx.Deadline()

	conn, err := (&net.Dialer{}).DialContext(ctx, "udp", endpoint)
	if err != nil {
		return inconclusive, fmt.Errorf("dial IKEv2 UDP endpoint: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(deadline); err != nil {
		return inconclusive, fmt.Errorf("set IKEv2 exchange deadline: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	request := initialRequest()
	packet := request
	if port == 4500 {
		packet = append([]byte{0, 0, 0, 0}, request...)
	}
	if _, err := conn.Write(packet); err != nil {
		return inconclusive, fmt.Errorf("send IKE_SA_INIT request: %w", err)
	}

	// A full-size UDP buffer keeps a truncated datagram from passing validation.
	response := make([]byte, 65535)
	size, err := conn.Read(response)
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return inconclusive, fmt.Errorf("read IKE_SA_INIT response: %w", err)
	}
	response = response[:size]
	if port == 4500 {
		if len(response) < 4 || binary.BigEndian.Uint32(response) != 0 {
			return inconclusive, errors.New("missing IKEv2 non-ESP marker")
		}
		response = response[4:]
	}
	return parseResponse(request, response)
}
