package agent

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/lechup/wmanager/agent/internal/client"
)

// The payload's logs (stage 4b-4, docs/architecture.md "Logs and monitoring"): each run leaves its lines as a Loki
// batch in logs\outbox, as today; the agent gives them to the server, which passes them to the company's tenant in
// Loki, so the computer holds no Loki token. A batch the server takes is removed; one it will never take (400,
// 413) is put aside in outbox\rejected, as the payload did with Loki's; on anything else the rest waits for the
// next round.

const (
	// maxLogBatch is the largest batch given: the server takes no larger.
	maxLogBatch = 4 << 20
	// shipEvery is how often at most the outbox is given (between the polls), shipMost how many batches at a time,
	// and shipFor how long, so the polls aren't kept waiting.
	shipEvery = time.Minute
	shipMost  = 20
	shipFor   = time.Minute
)

func (a *Agent) shipLogs(ctx context.Context) {
	if a.Outbox == "" || time.Since(a.shipAt) < shipEvery {
		return
	}
	a.shipAt = time.Now()
	until := a.shipAt.Add(shipFor)
	entries, err := os.ReadDir(a.Outbox)
	if err != nil {
		return
	}
	slices.SortFunc(entries, func(x, y os.DirEntry) int { return strings.Compare(x.Name(), y.Name()) })
	sent := 0
	for _, e := range entries {
		if sent >= shipMost || ctx.Err() != nil || time.Now().After(until) {
			return
		}
		if !strings.HasSuffix(e.Name(), ".json") { // the payload writes .tmp, then renames it
			continue
		}
		p := filepath.Join(a.Outbox, e.Name())
		info, err := os.Lstat(p) // a file of its own: not a link the agent would read through
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if info.Size() > maxLogBatch {
			a.rejectBatch(p, "larger than the server takes")
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		err = a.Client.SendLogs(ctx, b)
		switch st := client.Status(err); {
		case err == nil:
			os.Remove(p)
			sent++
		case st == http.StatusBadRequest || st == http.StatusRequestEntityTooLarge:
			a.rejectBatch(p, err.Error())
		default:
			return // the server, or its Loki, can't take it now: the batches wait
		}
	}
}

func (a *Agent) rejectBatch(p, why string) {
	dir := filepath.Join(filepath.Dir(p), "rejected")
	if err := os.MkdirAll(dir, 0o700); err == nil {
		os.Rename(p, filepath.Join(dir, filepath.Base(p)))
	}
	a.Log.Warn("a batch of the payload's lines the server won't take; put aside", "file", filepath.Base(p), "why", why)
}
