package audit

import "time"

// Walked is how many entries the checks of Show linked, so far.
func Walked() int64 { return walked.Load() }

// MoveClock moves the time of Show's checks on by d, until the test's cleanup puts it back.
func MoveClock(d time.Duration) (back func()) {
	was := clock
	clock = func() time.Time { return was().Add(d) }
	return func() { clock = was }
}
