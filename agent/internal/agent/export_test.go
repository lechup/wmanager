package agent

import (
	"context"
	"encoding/json/v2"
)

// ReadFirmwareOnce reads the maker's catalog once, after the reading before, as the daily reading does: what it keeps,
// as JSON (for firmware_live_windows_test.go, which reads the real one).
func (a *Agent) ReadFirmwareOnce(ctx context.Context) (state string, failed string) {
	before := firmwareState{}
	if s := a.firmwareNow(); s != nil {
		before = *s
	}
	s := a.readFirmware(ctx, before)
	b, _ := json.Marshal(s)
	return string(b), s.Failed
}
