package agentapi

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lechup/wmanager/server/internal/computers"
)

// The computers' logs (stage 4b-4, docs/architecture.md "Logs and monitoring", decided 2026-11-30): the payload
// writes each run's lines as a Loki batch, as today; the agent gives it to the server, which passes it to the
// company's tenant in Loki (X-Scope-OrgID: the company's id), so the computers hold no Loki token. The lines are
// the computer's words, as today; which computer they are of is the server's: the host and computer labels are set
// here, from the computer the request is signed by, whatever the batch says.

// MaxLogBatch is the largest batch a computer gives at once: a run's lines (a day's system report included) are far
// smaller.
const MaxLogBatch = 4 << 20

// MaxLogSends is how many batches the server passes on at once, for all its computers.
const MaxLogSends = 16

// logBatch is a batch in Loki's push format, as the payload writes it.
type logBatch struct {
	Streams []logStream `json:"streams"`
}

type logStream struct {
	Stream map[string]string `json:"stream"`
	Values [][2]string       `json:"values"`
}

// The labels a batch may give, as the payload writes them (lib\Common.ps1 Send-WmLokiLog); any other is dropped.
// host and computer are set by the server.
var logLabels = map[string]bool{"service_name": true, "job": true, "level": true, "task": true}

// checkBatch reads a batch and makes it the server's to pass on: the labels the payload gives (each short, one
// line), with the computer's name and id from the server; each line text, each time a number.
func checkBatch(raw []byte, c computers.Computer) ([]byte, error) {
	var b logBatch
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("not a batch of lines: %w", err)
	}
	if len(b.Streams) == 0 || len(b.Streams) > 1000 {
		return nil, fmt.Errorf("a batch of 1 to 1000 streams")
	}
	for i, s := range b.Streams {
		labels := map[string]string{}
		for k, v := range s.Stream {
			if !logLabels[k] {
				continue
			}
			if v == "" || len(v) > 200 || !utf8.ValidString(v) || strings.ContainsAny(v, "\r\n") {
				return nil, fmt.Errorf("the label %s isn't a short line", k)
			}
			labels[k] = v
		}
		labels["host"], labels["computer"] = strings.ToLower(c.Name), c.ID
		if labels["service_name"] == "" {
			labels["service_name"] = "wmanager"
		}
		for _, v := range s.Values {
			if v[0] == "" || len(v[0]) > 20 || strings.Trim(v[0], "0123456789") != "" {
				return nil, fmt.Errorf("a line's time isn't nanoseconds")
			}
			if !utf8.ValidString(v[1]) {
				return nil, fmt.Errorf("a line isn't text")
			}
		}
		b.Streams[i].Stream = labels
	}
	return json.Marshal(b)
}

// logs takes a batch of the computer's lines and passes it to its company's tenant in Loki. 503 when the server
// passes logs nowhere (no Loki): the computer keeps them for later, as when the server can't be reached.
func (a *API) logs(w http.ResponseWriter, r *http.Request, c computers.Computer) {
	url := ""
	if a.LokiURL != nil {
		url = a.LokiURL()
	}
	if url == "" {
		fail(w, http.StatusServiceUnavailable, "the server passes no logs on (WMANAGER_LOKI_URL): kept for later")
		return
	}
	a.mu.Lock()
	if a.logSends >= MaxLogSends {
		a.mu.Unlock()
		fail(w, http.StatusTooManyRequests, "the server is passing many computers' logs on: ask again")
		return
	}
	a.logSends++
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.logSends--
		a.mu.Unlock()
	}()
	raw, err := io.ReadAll(r.Body) // read whole by signed, at most MaxLogBatch (Handler)
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	body, err := checkBatch(raw, c)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := pushLoki(r.Context(), url, c.Company, body); err != nil {
		a.Log.Warn("agent api: passing a computer's logs to Loki", "computer", c.ID, "err", err)
		fail(w, http.StatusServiceUnavailable, "Loki can't be reached: kept for later")
		return
	}
	out(w, http.StatusOK, struct{}{})
}

// pushLoki gives a batch to Loki, in the company's tenant.
func pushLoki(ctx context.Context, url, tenant string, body []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(url, "/")+"/loki/api/v1/push", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Scope-OrgID", tenant)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("Loki answered %s", resp.Status)
	}
	return nil
}
