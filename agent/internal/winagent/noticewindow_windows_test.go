package winagent

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The notice's window takes only a notice it can show: none, or one that isn't JSON or has no text, ends it at once.
func TestNoticeWindowInput(t *testing.T) {
	for _, in := range []string{"", "{", `{"caption":"Statistics"}`, strings.Repeat(" ", MaxNoticeInput+1)} {
		var out bytes.Buffer
		if code := NoticeWindow(strings.NewReader(in), &out); code != 1 || out.Len() != 0 {
			t.Errorf("%.20q: %d %q", in, code, out.String())
		}
	}
}

// trialNotice is the statistics' notice of WMANAGER_NOTICE_LANGS languages (2), each text of WMANAGER_NOTICE_CHARS
// characters (300; the state's most is 4,000): one text under each title, as the agent gives it.
func trialNotice() (caption, text string) {
	langs, err := strconv.Atoi(os.Getenv("WMANAGER_NOTICE_LANGS"))
	if err != nil || langs < 1 {
		langs = 2
	}
	chars, err := strconv.Atoi(os.Getenv("WMANAGER_NOTICE_CHARS"))
	if err != nil || chars < 1 {
		chars = 300
	}
	titles := []string{"Statystyki", "Statistics", "Statistiken", "Statistiques", "Estadísticas", "Statistiche",
		"Statistieken", "Statistiky", "Štatistiky", "Statisztikák"}
	var caps, texts []string
	for i := range min(langs, len(titles)) {
		words := fmt.Sprintf("[%d] Zażółć gęślą jaźń: we gather the active time, the programs and the browsers' page "+
			"titles from the start date.\n", i+1)
		body := strings.Repeat(words, chars/len([]rune(words))+1)
		body = string([]rune(body)[:chars])
		caps = append(caps, titles[i])
		texts = append(texts, titles[i]+"\r\n"+strings.ReplaceAll(body, "\n", "\r\n"))
	}
	if len(caps) == 1 {
		return caps[0], strings.TrimPrefix(texts[0], caps[0]+"\r\n")
	}
	return strings.Join(caps, " / "), strings.Join(texts, "\r\n\r\n")
}

// TestNoticeWindowTrial is part 44e-3b's trial on a test machine (only with WMANAGER_NOTICE_WINDOW_TRIAL=1, as
// SYSTEM, an employee's account signed in): the statistics' notice shown in the employees' sessions as the service
// shows it where the sign-in can't, for WMANAGER_ACTIVITY_MINUTES (5), its window the program in
// WMANAGER_ACTIVITY_HELPER; each OK logged, the first counted (WMANAGER_NOTICE_REFUSE=1: none, each shown again).
func TestNoticeWindowTrial(t *testing.T) {
	if os.Getenv("WMANAGER_NOTICE_WINDOW_TRIAL") != "1" {
		t.Skip("the trial of the notice's window: WMANAGER_NOTICE_WINDOW_TRIAL=1, as SYSTEM, an employee signed in")
	}
	minutes, err := strconv.Atoi(os.Getenv("WMANAGER_ACTIVITY_MINUTES"))
	if err != nil {
		minutes = 5
	}
	refuse := os.Getenv("WMANAGER_NOTICE_REFUSE") == "1"
	caption, text := trialNotice()
	var mu sync.Mutex
	show, oks := true, 0
	a := &Activity{Dir: `C:\ProgramData\wm-trial-act\activity`, Helper: os.Getenv("WMANAGER_ACTIVITY_HELPER"),
		Log:       slog.New(slog.NewTextHandler(os.Stdout, nil)),
		Gathering: func(time.Time) bool { return false },
		Notice: func() (string, string, string, bool) {
			mu.Lock()
			defer mu.Unlock()
			return "2027-01-01", caption, text, show
		},
		NoticeOK: func(day string) bool {
			mu.Lock()
			defer mu.Unlock()
			oks++
			t.Logf("%s: an OK of %s (%d)", time.Now().Format(time.TimeOnly), day, oks)
			if refuse {
				return false
			}
			show = false
			return true
		}}
	t.Logf("the notice: %q, %d characters", caption, len([]rune(text)))
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(minutes)*time.Minute)
	defer cancel()
	if err := a.Run(ctx); err != nil {
		t.Fatal(err)
	}
	t.Logf("OKs: %d, shown still: %v", oks, show)
}

// TestLegalNoticeTrial is part 44e-3b's trial of the sign-in's legal notice on a test machine (only with
// WMANAGER_LEGAL_TRIAL, as an administrator): "set" writes trialNotice as the agent does, "clear" takes it off,
// "show" reads what is there (and the older place's, Winlogon's, and its automatic sign-in).
func TestLegalNoticeTrial(t *testing.T) {
	what := os.Getenv("WMANAGER_LEGAL_TRIAL")
	if what == "" {
		t.Skip("the trial of the legal notice: WMANAGER_LEGAL_TRIAL=set|clear|show, as an administrator")
	}
	l := LegalNotice{}
	switch what {
	case "set":
		caption, text := trialNotice()
		if err := l.Write(caption, text); err != nil {
			t.Fatal(err)
		}
	case "clear":
		if err := l.Write("", ""); err != nil {
			t.Fatal(err)
		}
	}
	caption, text, err := l.Read()
	t.Logf("the legal notice: %q, %d characters of text (%v)", caption, len([]rune(text)), err)
	held, err := l.Held()
	t.Logf("held: %v (%v)", held, err)
}
