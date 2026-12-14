package ikeprobe

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"reflect"
	"testing"
	"time"
)

var cbcSelection = []byte{
	0, 0, 0, 44, 2, 1, 0, 4,
	3, 0, 0, 12, 1, 0, 0, 12, 0x80, 14, 0, 128,
	3, 0, 0, 8, 2, 0, 0, 5,
	3, 0, 0, 8, 3, 0, 0, 12,
	0, 0, 0, 8, 4, 0, 0, 14,
}

func TestProbeLoopback(t *testing.T) {
	tests := []struct {
		name   string
		reply  func([]byte) []byte
		status Status
	}{
		{
			name:   "known selection",
			reply:  func(request []byte) []byte { return selection(request, cbcSelection) },
			status: Selected,
		},
		{
			name:   "unsupported proposal",
			reply:  func(request []byte) []byte { return errorReply(request, 14) },
			status: Rejected,
		},
		{
			name:   "silent endpoint",
			status: Inconclusive,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn := listenLoopback(t)
			type received struct {
				packet []byte
				err    error
			}
			receivedRequest := make(chan received, 1)
			go func() {
				var buffer [1024]byte
				n, peer, err := conn.ReadFromUDP(buffer[:])
				if err == nil && tt.reply != nil {
					_, err = conn.WriteToUDP(tt.reply(buffer[:n]), peer)
				}
				receivedRequest <- received{packet: buffer[:n], err: err}
			}()

			timeout := 2 * time.Second
			if tt.reply == nil {
				timeout = 200 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(t.Context(), timeout)
			defer cancel()
			result, err := Probe(ctx, conn.LocalAddr().String())
			request := <-receivedRequest
			if request.err != nil {
				t.Fatal(request.err)
			}
			assertRequest(t, request.packet)
			if result.Status != tt.status {
				t.Fatalf("status = %q, want %q (error: %v)", result.Status, tt.status, err)
			}
			if tt.status == Inconclusive {
				var timeoutErr net.Error
				if !errors.As(err, &timeoutErr) || !timeoutErr.Timeout() {
					t.Fatalf("expected a timeout, got %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if tt.status == Selected {
				want := []Transform{
					{Type: 1, ID: 12, KeyLength: 128},
					{Type: 2, ID: 5},
					{Type: 3, ID: 12},
					{Type: 4, ID: 14},
				}
				if result.ProposalNumber != 2 || !reflect.DeepEqual(result.Transforms, want) {
					t.Fatalf("unexpected selected proposal: %+v", result)
				}
			} else if result.ProposalNumber != 0 || len(result.Transforms) != 0 {
				t.Fatalf("unexpected proposal evidence: %+v", result)
			}
		})
	}
}

func TestProbeCancellation(t *testing.T) {
	conn := listenLoopback(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	finished := make(chan error, 1)
	go func() {
		_, err := Probe(ctx, conn.LocalAddr().String())
		finished <- err
	}()
	var buffer [1024]byte
	if _, _, err := conn.ReadFromUDP(buffer[:]); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := <-finished; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
}

func TestProbeRequiresExplicitHostAndPort(t *testing.T) {
	for _, endpoint := range []string{"127.0.0.1", ":500", "127.0.0.1:0", "[::1]:ike"} {
		t.Run(endpoint, func(t *testing.T) {
			result, err := Probe(t.Context(), endpoint)
			if err == nil || result.Status != Inconclusive {
				t.Fatalf("invalid endpoint returned %+v (%v)", result, err)
			}
		})
	}
}

func TestParseAEADSelection(t *testing.T) {
	proposal := []byte{
		0, 0, 0, 36, 1, 1, 0, 3,
		3, 0, 0, 8, 4, 0, 0, 14,
		3, 0, 0, 8, 2, 0, 0, 5,
		0, 0, 0, 12, 1, 0, 0, 20, 0x80, 14, 1, 0,
	}
	request := initialRequest()
	result, err := parseResponse(request, selection(request, proposal))
	want := []Transform{{Type: 1, ID: 20, KeyLength: 256}, {Type: 2, ID: 5}, {Type: 4, ID: 14}}
	if err != nil || result.Status != Selected || result.ProposalNumber != 1 ||
		!reflect.DeepEqual(result.Transforms, want) {
		t.Fatalf("unexpected AEAD selection: %+v (%v)", result, err)
	}
}

func TestParseUnderstoodCriticalPayloads(t *testing.T) {
	request := initialRequest()
	for _, tt := range []struct {
		name     string
		response []byte
		want     Status
	}{
		{"selection", selection(request, cbcSelection), Selected},
		{"rejection", errorReply(request, 14), Rejected},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.response[headerSize+1] = 0x80
			result, err := parseResponse(request, tt.response)
			if err != nil || result.Status != tt.want {
				t.Fatalf("critical bit on understood payload returned %+v (%v)", result, err)
			}
		})
	}
}

func TestParseUnknownCriticalPayload(t *testing.T) {
	request := initialRequest()
	response := selection(request, cbcSelection)
	withUnknown := appendPayload(append([]byte(nil), response[:headerSize]...), response[16], nil)
	withUnknown[16] = 250 // Private-use payload type.
	withUnknown = append(withUnknown, response[headerSize:]...)
	binary.BigEndian.PutUint32(withUnknown[24:28], uint32(len(withUnknown)))

	result, err := parseResponse(request, withUnknown)
	if err != nil || result.Status != Selected {
		t.Fatalf("unknown noncritical payload returned %+v (%v)", result, err)
	}
	withUnknown[headerSize+1] = 0x80
	result, err = parseResponse(request, withUnknown)
	if err == nil || result.Status != Inconclusive || len(result.Transforms) != 0 {
		t.Fatalf("unknown critical payload returned %+v (%v)", result, err)
	}
}

func TestParseMalformedSelection(t *testing.T) {
	tests := []struct {
		name   string
		change func(response []byte)
	}{
		{"unrelated SPI", func(response []byte) { response[0] ^= 0xff }},
		{"missing responder SPI", func(response []byte) { response[8] = 0 }},
		{"wrong flags", func(response []byte) { response[19] = 8 }},
		{"bad message length", func(response []byte) { response[27] = 0 }},
		{"bad payload length", func(response []byte) { response[31] = 1 }},
		{"duplicate SA", func(response []byte) { response[28] = 33 }},
		{"bad proposal number", func(response []byte) { response[36] = 3 }},
		{"wrong protocol", func(response []byte) { response[37] = 3 }},
		{"wrong transform count", func(response []byte) { response[39] = 3 }},
		{"bad transform chain", func(response []byte) { response[40] = 0 }},
		{"bad transform length", func(response []byte) { response[43] = 9 }},
		{"unoffered cipher", func(response []byte) { response[47] = 20 }},
		{"bad transform attribute", func(response []byte) { response[49] = 15 }},
		{"unoffered key length", func(response []byte) { response[51] = 192 }},
		{"wrong KE group", func(response []byte) { response[81] = 19 }},
		{"invalid KE public value", func(response []byte) { response[339] = 1 }},
	}
	request := initialRequest()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			response := selection(request, cbcSelection)
			tt.change(response)
			result, err := parseResponse(request, response)
			if err == nil || result.Status != Inconclusive || len(result.Transforms) != 0 {
				t.Fatalf("malformed response returned %+v (%v)", result, err)
			}
		})
	}
}

func TestParseOtherNotify(t *testing.T) {
	request := initialRequest()
	for _, code := range []uint16{0, 17, 16390} {
		result, err := parseResponse(request, errorReply(request, code))
		if err == nil || result.Status != Inconclusive {
			t.Fatalf("notify %d returned %+v (%v)", code, result, err)
		}
	}
}

func listenLoopback(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func assertRequest(t *testing.T, request []byte) {
	t.Helper()
	if len(request) != 436 || binary.BigEndian.Uint64(request[:8]) == 0 ||
		binary.BigEndian.Uint64(request[8:16]) != 0 || request[16] != 33 ||
		request[17] != 0x20 || request[18] != 34 || request[19] != 8 ||
		binary.BigEndian.Uint32(request[24:28]) != uint32(len(request)) {
		t.Fatalf("bad IKE_SA_INIT request header (received %d bytes)", len(request))
	}
	if request[28] != 34 || request[32] != 2 || request[36] != 1 ||
		request[80] != 0 || request[84] != 2 || request[136] != 40 ||
		binary.BigEndian.Uint16(request[140:142]) != 14 || request[400] != 0 {
		t.Fatal("bad IKE_SA_INIT request payload chain")
	}
}

func selection(request, proposal []byte) []byte {
	reply := make([]byte, 28)
	copy(reply[:8], request[:8])
	reply[8], reply[16], reply[17], reply[18], reply[19] = 1, 33, 0x20, 34, 0x20
	reply = appendPayload(reply, 34, proposal)
	ke := make([]byte, 260)
	ke[1], ke[259] = 14, 2
	reply = appendPayload(reply, 40, ke)
	reply = appendPayload(reply, 0, []byte("responder-nonce!"))
	binary.BigEndian.PutUint32(reply[24:28], uint32(len(reply)))
	return reply
}

func errorReply(request []byte, code uint16) []byte {
	reply := make([]byte, 28)
	copy(reply[:8], request[:8])
	reply[16], reply[17], reply[18], reply[19] = 41, 0x20, 34, 0x20
	reply = appendPayload(reply, 0, []byte{0, 0, byte(code >> 8), byte(code)})
	binary.BigEndian.PutUint32(reply[24:28], uint32(len(reply)))
	return reply
}
