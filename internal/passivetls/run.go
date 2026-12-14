package passivetls

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/observationwindow"
	"github.com/OmniTrustILM/cbom-lens/internal/tlsrecords"
)

const queueSize = 128

// Config bounds the feed and sets the publishable identity.
type Config struct {
	Window observationwindow.Config
	CBOM   model.CBOM
	Scope  tlsrecords.ImportScope
}

// Run consumes one sensor connection. It takes ownership of input and
// attempts to publish the final partial window when the connection ends.
func Run(ctx context.Context, input io.ReadCloser, cfg Config, publish func([]byte) error, warn func(string)) error {
	tick := time.NewTicker(max(time.Nanosecond, min(cfg.Window.Duration/4, time.Second)))
	defer tick.Stop()
	return run(ctx, input, cfg, tick.C, publish, warn)
}

func run(ctx context.Context, input io.ReadCloser, cfg Config, ticks <-chan time.Time, publish func([]byte) error, warn func(string)) error {
	defer func() { _ = input.Close() }()
	if cfg.Window.Clock == nil {
		cfg.Window.Clock = time.Now
	}
	cfg.Window.Attribution = observationwindow.Attribution{
		Source: cfg.Scope.Source, Scope: cfg.Scope.Scope, Listener: cfg.Scope.Listener, Side: cfg.Scope.Side,
	}
	set, err := observationwindow.New(cfg.Window)
	if err != nil {
		return err
	}
	feedCtx, stopFeed := context.WithCancel(ctx)
	defer stopFeed()
	var loss inputLoss
	frames := make(chan frame, queueSize)
	go readFeed(feedCtx, input, cfg.Scope, frames, &loss)

	ready := make(chan struct{}, 1)
	published := make(chan error, 1)
	go func() {
		published <- export(context.WithoutCancel(ctx), set, cfg.CBOM, ready, publish, warn)
	}()
	health := newFeedHealth(cfg.Window, set, &loss)
	health.refresh(false)
	readErr := consume(ctx, set, health, frames, ticks, ready)
	health.refresh(true)
	set.Close()
	close(ready)
	return errors.Join(readErr, <-published)
}

func consume(ctx context.Context, set *observationwindow.WindowSet, health *feedHealth, frames <-chan frame, ticks <-chan time.Time, ready chan<- struct{}) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case record, open := <-frames:
			if !open {
				if ctx.Err() != nil {
					return nil
				}
				return errors.New("passive TLS feed interrupted")
			}
			health.refresh(false)
			if record.event != nil {
				health.add(*record.event)
			} else {
				health.apply(record.status)
			}
		case <-ticks:
			health.refresh(false)
			set.Advance()
			select {
			case ready <- struct{}{}:
			default:
			}
		}
	}
}

func export(ctx context.Context, set *observationwindow.WindowSet, config model.CBOM, ready <-chan struct{}, publish func([]byte) error, warn func(string)) error {
	for range ready {
		if err := exportPending(ctx, set, config, publish, warn); err != nil {
			warn("passive TLS export failed; the oldest snapshot is pending")
		}
	}
	if err := exportPending(ctx, set, config, publish, warn); err != nil {
		return errors.New("passive TLS export failed with pending snapshots")
	}
	if set.Dropped().Windows != 0 || set.Discarded().Windows != 0 {
		return errors.New("passive TLS windows were lost")
	}
	return nil
}

func exportPending(ctx context.Context, set *observationwindow.WindowSet, config model.CBOM, publish func([]byte) error, warn func(string)) error {
	for {
		done, err := set.ExportNext(ctx, config, publish)
		if err != nil && set.DiscardFailed() {
			warn("passive TLS snapshot could not be rendered and was discarded")
			continue
		}
		if err != nil || !done {
			return err
		}
	}
}
