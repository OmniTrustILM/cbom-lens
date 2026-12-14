package observationwindow

import (
	"fmt"
	"testing"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

func BenchmarkWindowSnapshot(b *testing.B) {
	const deliveries = 1024
	const groups = 32
	events := make([]Event, deliveries)
	for index := range events {
		events[index] = certificateEvent(fmt.Sprintf("event-%d", index), fmt.Sprintf("certificate-%d", index%groups), testEpoch)
	}

	for _, version := range []string{"1.6", "1.7"} {
		b.Run(version, func(b *testing.B) {
			var documentBytes int
			b.ReportAllocs()
			for b.Loop() {
				now := testEpoch
				set, err := New(testConfig(&now))
				if err != nil {
					b.Fatal(err)
				}
				for _, event := range events {
					if err := set.Add(event); err != nil {
						b.Fatal(err)
					}
				}
				now = now.Add(70 * time.Second)
				set.Advance()
				published, err := set.ExportNext(b.Context(), model.CBOM{Version: version}, func(raw []byte) error {
					documentBytes = len(raw)
					return nil
				})
				if err != nil || !published {
					b.Fatalf("publishing document (published %t): %v", published, err)
				}
			}
			b.ReportMetric(float64(documentBytes), "B/doc")
			b.ReportMetric(deliveries, "events/op")
			b.ReportMetric(groups, "groups/fixture")
		})
	}
}
