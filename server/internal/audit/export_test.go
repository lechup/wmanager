package audit

import (
	"context"
	"io"
	"time"

	"github.com/lechup/wmanager/server/internal/store"
)

// ExportPaged is Export in pages of n entries.
func ExportPaged(ctx context.Context, s *store.Store, who store.Who, chain string, asCSV bool, w io.Writer, n int) error {
	return export(ctx, s, who, chain, asCSV, w, n)
}

// Walked is how many entries the checks of Show linked, so far.
func Walked() int64 { return walked.Load() }

// MoveClock moves the time of Show's checks on by d, until the test's cleanup puts it back.
func MoveClock(d time.Duration) (back func()) {
	was := clock
	clock = func() time.Time { return was().Add(d) }
	return func() { clock = was }
}
