package winagent

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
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

// The notice's windows as the gathering keeps them (a program of Windows' standing for the window): one ended by its
// OK told and counted, out of the windows before its handle is closed, a look asked for at once; one of a text no
// longer to show told with the notice it showed, not counted; one the service ends (endNotices) not counted either,
// its session's end noted.
func TestNoticeWindowsKept(t *testing.T) {
	var mu sync.Mutex
	var oks [][3]string
	text := "Text."
	a := &Activity{Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Notice: func() (string, string, string, bool) {
			mu.Lock()
			defer mu.Unlock()
			return "2027-01-01", "Statistics", text, true
		},
		NoticeOK: func(day, caption, tx string) bool {
			mu.Lock()
			defer mu.Unlock()
			oks = append(oks, [3]string{day, caption, tx})
			return tx == text
		}}
	a.notices, a.noticeEnded, a.kick = map[noticeKey]noticeShown{}, map[noticeKey]time.Time{}, make(chan struct{}, 1)
	run := func(k noticeKey, shows string, args ...string) *exec.Cmd {
		t.Helper()
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		ir, iw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Stdout, cmd.Stdin = pw, ir
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		pw.Close()
		ir.Close()
		h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE|
			windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(cmd.Process.Pid))
		if err != nil {
			t.Fatal(err)
		}
		n := noticeShown{h, pr, iw, "2027-01-01", "Statistics", shows}
		a.mu.Lock()
		a.notices[k] = n
		a.mu.Unlock()
		a.wg.Add(1)
		go a.readNotice(k, n)
		return cmd
	}
	kept := func(k noticeKey) (shown, ended bool) {
		a.mu.Lock()
		defer a.mu.Unlock()
		_, shown = a.notices[k]
		_, ended = a.noticeEnded[k]
		return shown, ended
	}
	// Its OK: counted, a look at once
	k := noticeKey{1, 100}
	c := run(k, "Text.", "cmd.exe", "/c", "echo ok")
	a.wg.Wait()
	c.Wait()
	if shown, ended := kept(k); len(oks) != 1 || oks[0] != [3]string{"2027-01-01", "Statistics", "Text."} || shown ||
		!ended {
		t.Fatalf("the OK: %v %v %v", oks, shown, ended)
	}
	select {
	case <-a.kick:
	case <-time.After(5 * time.Second):
		t.Fatal("no look after the OK")
	}
	// An OK of the text before: told with it, not counted, the new one shown at once (no wait noted)
	k = noticeKey{2, 200}
	c = run(k, "An older text.", "cmd.exe", "/c", "echo ok")
	a.wg.Wait()
	c.Wait()
	if shown, ended := kept(k); len(oks) != 2 || oks[1][2] != "An older text." || shown || ended {
		t.Fatalf("the text before: %v %v %v", oks, shown, ended)
	}
	// Ended by the service: none told
	k = noticeKey{3, 300}
	c = run(k, "Text.", "cmd.exe", "/c", "pause")
	a.endNotices(func(noticeShown) bool { return true })
	a.wg.Wait()
	c.Wait()
	if shown, ended := kept(k); len(oks) != 2 || shown || !ended {
		t.Fatalf("ended by the service: %v %v %v", oks, shown, ended)
	}
	// A window whose input its account holds without reading it: the notice's write, blocked (more than a pipe's
	// buffer), cancelled as the window ends (ended by the service, or by itself once it read a key: pause's)
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	ir, iw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer ir.Close() // held here, as the account's other process would, never read
	c = exec.Command("cmd.exe", "/c", "pause")
	c.Stdout, c.Stdin = pw, ir
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	pw.Close()
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION,
		false, uint32(c.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	k = noticeKey{4, 400}
	n := noticeShown{h, pr, iw, "2027-01-01", "Statistics", "Text."}
	a.mu.Lock()
	a.notices[k] = n
	a.mu.Unlock()
	a.wg.Add(2)
	go func() {
		defer a.wg.Done()
		iw.Write(make([]byte, 80<<10))
		iw.Close()
	}()
	go a.readNotice(k, n)
	time.Sleep(time.Second) // the write blocked by then
	a.endNotices(func(noticeShown) bool { return true })
	done := make(chan struct{})
	go func() { a.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the notice's write blocked still after the window's end")
	}
	c.Wait()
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
		NoticeOK: func(day, _, _ string) bool {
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
