package agentapi

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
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

// MaxLogSends is how many batches the server takes at once, for all its computers: each read whole before its
// signature is checked.
const MaxLogSends = 8

// MaxLogLines is the most lines a batch gives, and MaxLogLine the longest line (Loki's own default): reading a batch
// costs the server a little more than its lines.
const (
	MaxLogLines = 50_000
	MaxLogLine  = 256 << 10
)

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
	// Counted before it is read: many short values ({}, null, "") would cost far more than the batch's size. A
	// line is 4 tokens ([, its time, its text, ]), a stream at most 27 more, the batch 5.
	if n, err := countTokens(raw); err != nil {
		return nil, fmt.Errorf("not a batch of lines: %w", err)
	} else if n > 4*MaxLogLines+30_000 {
		return nil, fmt.Errorf("more than %d lines", MaxLogLines)
	}
	var b logBatch
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("not a batch of lines: %w", err)
	}
	if len(b.Streams) == 0 || len(b.Streams) > 1000 {
		return nil, fmt.Errorf("a batch of 1 to 1000 streams")
	}
	lines := 0
	for i, s := range b.Streams {
		if len(s.Stream) > 10 {
			return nil, fmt.Errorf("a stream of more than 10 labels")
		}
		if lines += len(s.Values); lines > MaxLogLines {
			return nil, fmt.Errorf("more than %d lines", MaxLogLines)
		}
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
			if ns, err := strconv.ParseInt(v[0], 10, 64); err != nil || ns <= 0 || strings.Trim(v[0], "0123456789") != "" {
				return nil, fmt.Errorf("a line's time isn't nanoseconds")
			}
			if len(v[1]) > MaxLogLine || !utf8.ValidString(v[1]) {
				return nil, fmt.Errorf("a line isn't text of at most %d bytes", MaxLogLine)
			}
		}
		b.Streams[i].Stream = labels
	}
	return json.Marshal(b)
}

// countTokens counts the tokens of a JSON text (each name, value, and start and end of an object or array), reading
// it only once and keeping none.
func countTokens(raw []byte) (int, error) {
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	n := 0
	for {
		if _, err := dec.ReadToken(); errors.Is(err, io.EOF) {
			return n, nil
		} else if err != nil {
			return 0, err
		}
		n++
	}
}

// logSlot takes one of the server's MaxLogSends places for a batch, before its body is read and its signature
// checked.
func (a *API) logSlot(h http.HandlerFunc) http.HandlerFunc {
	return a.slot(&a.logSends, MaxLogSends, "the server is taking many computers' logs: ask again later", h)
}

// slot takes one of most places counted in n (under mu) for the request, before its body is read: 429 when none is
// free.
func (a *API) slot(n *int, most int, busy string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		if *n >= most {
			a.mu.Unlock()
			fail(w, http.StatusTooManyRequests, busy)
			return
		}
		*n++
		a.mu.Unlock()
		defer func() { a.mu.Lock(); *n--; a.mu.Unlock() }()
		h(w, r)
	}
}

// errLokiRefused is Loki's refusal of a batch, which it will never take (400, 413): too old, too large.
var errLokiRefused = errors.New("refused by Loki")

// logs takes a batch of the computer's lines and passes it to its company's tenant in Loki: 400 for a batch it or
// Loki will never take (the computer puts it aside); 429 and 503 for one to give again later (no Loki on the server,
// Loki not there, or busy), so the computer keeps it, as when the server can't be reached.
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
	if a.logsOf[c.ID] { // one batch of a computer at a time
		a.mu.Unlock()
		fail(w, http.StatusTooManyRequests, "the server is taking another batch of this computer: ask again later")
		return
	}
	if a.logsOf == nil {
		a.logsOf = map[string]bool{}
	}
	a.logsOf[c.ID] = true
	a.mu.Unlock()
	defer func() { a.mu.Lock(); delete(a.logsOf, c.ID); a.mu.Unlock() }()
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
	switch err := pushLoki(r.Context(), url, c.Company, body); {
	case errors.Is(err, errLokiRefused):
		a.Log.Warn("agent api: Loki refused a computer's batch", "computer", c.ID, "err", err)
		fail(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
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
	why, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	resp.Body.Close()
	switch {
	case resp.StatusCode/100 == 2:
		return nil
	case resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusRequestEntityTooLarge:
		return fmt.Errorf("%w (%s): %s", errLokiRefused, resp.Status, strings.ToValidUTF8(strings.TrimSpace(string(why)), "?"))
	}
	return fmt.Errorf("Loki answered %s", resp.Status)
}
