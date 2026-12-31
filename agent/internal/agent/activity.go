package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/lechup/wmanager/agent/internal/activity"
	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/internal/agentproto"
)

// The statistics' days to the server (v1.5, part 44c-2; docs/agent.md, "The days to the server"): the days the
// service's gathering keeps (ActivityDir, agent/internal/activity's Store), each given once its date is over (the
// day before from ActivityFrom after midnight), the oldest first, and given again whole whenever it changed since the
// server answered it (a late source's: SRUM's network is read from 04:00); a day stays on the computer its 14 days,
// given or not (activity.KeepDays; decided 2026-12-31). One the server refuses (400, 413) isn't given again unless
// it changes; one it can't take now (429, an older server's 404, no answer) is given again at the next round. A date
// before the computer's enrollment isn't given (a folder enrolled again: another company's).

// ActivityFile is what the agent keeps of the days given: the last rev, and each day's hash as the server answered it.
const ActivityFile = "activity-sent.json"

// ActivityEvery is how often the days are looked at; ActivityFrom how long after midnight the day before is given;
// ActivityBatch the most days given in a round, and ActivityFor the longest a round gives (the rest at the next: the
// polls aren't kept waiting, as the logs' shipFor).
var (
	ActivityEvery = 10 * time.Minute
	ActivityFrom  = 2 * time.Hour
	ActivityBatch = 50
	ActivityFor   = time.Minute
)

// activityKept is ActivityFile: Rev the last rev given (each one later than it, whatever the clock did), Answered the
// latest the server answered, Sent each date's days answered, by employee ("" the computer's own), the hash of the
// day as given.
type activityKept struct {
	Rev      int64                        `json:"rev"`
	Answered int64                        `json:"answered,omitempty"`
	Sent     map[string]map[string]string `json:"sent"`
}

// activityAhead is how far ahead of the clock a rev may be before it starts from the clock again (a clock that was
// ahead, set right since), and activityBack the most it starts ahead of the clock (the server takes 24 hours).
const (
	activityAhead = time.Hour
	activityBack  = 12 * time.Hour
)

// shipActivity gives the server the days due that it hasn't the day of as kept here, at most once ActivityEvery.
func (a *Agent) shipActivity(ctx context.Context) {
	now := a.now()
	if a.ActivityDir == "" || !a.activityAt.IsZero() && now.Sub(a.activityAt) < ActivityEvery && !now.Before(a.activityAt) {
		return
	}
	a.activityAt = now
	st := activity.Store{Dir: a.ActivityDir}
	dates, err := st.Dates()
	if err != nil {
		a.Log.Warn("the statistics' days can't be listed", "err", err)
		return
	}
	var kept activityKept
	if err := read(a.Dir, ActivityFile, &kept); err != nil && !errors.Is(err, os.ErrNotExist) {
		a.Log.Warn("the statistics' days given can't be read: given again", "err", err)
		kept = activityKept{}
	}
	if kept.Sent == nil {
		kept.Sent = map[string]map[string]string{}
	}
	for date := range kept.Sent { // the dates no longer kept
		if !slices.Contains(dates, date) {
			delete(kept.Sent, date)
		}
	}
	defer func() {
		if err := write(a.Dir, ActivityFile, &kept); err != nil {
			a.Log.Warn("couldn't keep the statistics' days given", "err", err)
		}
	}()
	l := now.Local()
	midnight := time.Date(l.Year(), l.Month(), l.Day(), 0, 0, 0, 0, time.Local)
	today, yesterday := midnight.Format(time.DateOnly), midnight.AddDate(0, 0, -1).Format(time.DateOnly)
	enrolled := a.Identity.EnrolledAt.Local().Format(time.DateOnly)
	// A rev ahead of the clock (a clock that was ahead, set right since): from the clock again, or after the latest the
	// server answered, when its clock was ahead too (they keep the same time: a signed call is taken within 5 minutes of
	// its), up to 12 hours ahead (a day given with a rev ahead by more is kept false after: one changed later, a late
	// source's, not given)
	if kept.Rev > now.Add(activityAhead).UnixMilli() {
		kept.Rev = max(now.UnixMilli(), min(kept.Answered, now.Add(activityBack).UnixMilli()))
	}
	given, until := 0, time.Now().Add(ActivityFor)
	for _, date := range dates {
		if date >= today || date < enrolled || date == yesterday && now.Sub(midnight) < ActivityFrom {
			continue
		}
		days, err := st.Load(date)
		if err != nil {
			a.Log.Warn("a date of the statistics can't be read", "date", date, "err", err)
			continue
		}
		slices.SortFunc(days, func(x, y activity.Day) int { return strings.Compare(x.Employee, y.Employee) })
		for _, d := range days {
			w := d.Wire()
			b, err := json.Marshal(w)
			if err != nil {
				continue
			}
			sum := sha256.Sum256(b)
			hash := hex.EncodeToString(sum[:])
			if kept.Sent[date][d.Employee] == hash {
				continue
			}
			if given >= ActivityBatch || time.Now().After(until) {
				return
			}
			given++
			kept.Rev = max(kept.Rev+1, now.UnixMilli())
			// The rev kept before it is given: one given again after a stop between is later still
			if err := write(a.Dir, ActivityFile, &kept); err != nil {
				a.Log.Warn("couldn't keep the statistics' days given", "err", err)
				return
			}
			_, err = a.Client.SendActivity(ctx, agentproto.ActivitySend{Rev: kept.Rev, Day: w})
			switch status := client.Status(err); {
			case err == nil:
				kept.Answered = max(kept.Answered, kept.Rev)
			case status == http.StatusBadRequest || status == http.StatusRequestEntityTooLarge:
				a.Log.Warn("the server didn't take a day of the statistics: not given again unless it changes", "date", date,
					"err", err)
			default:
				if ctx.Err() == nil {
					a.Log.Debug("couldn't give a day of the statistics; again later", "date", date, "err", err)
				}
				return
			}
			if kept.Sent[date] == nil {
				kept.Sent[date] = map[string]string{}
			}
			kept.Sent[date][d.Employee] = hash
		}
	}
}
