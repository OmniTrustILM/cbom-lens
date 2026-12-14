// Package passivetls consumes the local, receive-only handoff from an authorized passive sensor.
package passivetls

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/v2"
	"io"
	"sync/atomic"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/observationwindow"
	"github.com/OmniTrustILM/cbom-lens/internal/tlsrecords"
)

const maxFrameBytes = 4096

type frame struct {
	event  *observationwindow.Event
	status *feedStatus
}

type feedStatus struct {
	Kind         string    `json:"kind"`
	WindowStart  time.Time `json:"windowStart"`
	Observations *uint64   `json:"observations"`
	Discarded    *uint64   `json:"discarded"`
	Gaps         []feedGap `json:"gaps"`
	Interrupted  bool      `json:"interrupted"`
	Restarted    bool      `json:"restarted"`
	Overloaded   bool      `json:"overloaded"`
}

type feedGap struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

type inputLoss struct {
	malformed atomic.Uint64
	overflow  atomic.Uint64
}

func readFeed(ctx context.Context, input io.Reader, scope tlsrecords.ImportScope, out chan<- frame, loss *inputLoss) {
	defer close(out)
	reader := bufio.NewReaderSize(input, maxFrameBytes+1)
	skipping := false
	for ctx.Err() == nil {
		line, err := reader.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			if !skipping {
				loss.malformed.Add(1)
			}
			skipping = true
			continue
		}
		if err != nil {
			if !skipping && (len(line) != 0 || err != io.EOF) {
				loss.malformed.Add(1)
			}
			return
		}
		if !skipping {
			enqueueFrame(line, scope, out, loss)
		}
		skipping = false
	}
}

func enqueueFrame(line []byte, scope tlsrecords.ImportScope, out chan<- frame, loss *inputLoss) {
	if len(bytes.TrimSpace(line)) == 0 {
		return
	}
	record, ok := decodeFrame(line, scope)
	if !ok {
		loss.malformed.Add(1)
		return
	}
	select {
	case out <- record:
	default:
		loss.overflow.Add(1)
	}
}

func decodeFrame(line []byte, scope tlsrecords.ImportScope) (frame, bool) {
	var discriminator struct {
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(line, &discriminator); err != nil {
		return frame{}, false
	}
	strict := json.RejectUnknownMembers(true)
	switch discriminator.Kind {
	case "handshake":
		var input struct {
			Kind                        string `json:"kind"`
			tlsrecords.PassiveHandshake `json:",inline"`
		}
		if err := json.Unmarshal(line, &input, strict); err != nil {
			return frame{}, false
		}
		detection, ok := tlsrecords.PassiveObservation(scope, input.PassiveHandshake)
		if !ok {
			return frame{}, false
		}
		return frame{event: &observationwindow.Event{
			ID: string(input.ID), ObservedAt: input.ObservedAt, Detection: detection,
		}}, true
	case "coverage":
		var status feedStatus
		if err := json.Unmarshal(line, &status, strict); err != nil {
			return frame{}, false
		}
		return frame{status: &status}, true
	default:
		return frame{}, false
	}
}
