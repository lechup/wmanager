// Package console is how wmanager-agent talks to the person at the computer when it enrolls it: messages in the
// computer's language (wmanager's ten, English the default), questions answered with a line. What comes from the
// server or a statement is shown with show.Visible, so nothing can be hidden or drawn over (docs/agent.md).
package console

import (
	"bufio"
	"embed"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
)

//go:embed lang/*.json
var langFiles embed.FS

// Languages are wmanager's ten (docs/languages.md), English the default.
var Languages = []string{"en", "de", "fr", "es", "it", "pl", "nl", "pt", "ro", "cs"}

var catalogs = func() map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, l := range Languages {
		b, err := langFiles.ReadFile("lang/" + l + ".json")
		if err != nil {
			continue
		}
		m := map[string]string{}
		if err := json.Unmarshal(b, &m); err != nil {
			panic(fmt.Sprintf("console: lang/%s.json: %v", l, err))
		}
		out[l] = m
	}
	if out["en"] == nil {
		panic("console: no lang/en.json")
	}
	return out
}()

// Language is the language to use: the flag's, WMANAGER_LANG, then the system's (Windows' display language, or the
// locale's elsewhere), else English.
func Language(flag string) string {
	for _, v := range []string{flag, os.Getenv("WMANAGER_LANG"), systemLanguage()} {
		base, _, _ := strings.Cut(strings.ToLower(v), "_")
		base, _, _ = strings.Cut(base, ".")
		base, _, _ = strings.Cut(base, "-")
		if slices.Contains(Languages, base) && catalogs[base] != nil {
			return base
		}
	}
	return "en"
}

// ErrNoAnswer is the input ended before an answer.
var ErrNoAnswer = errors.New("no answer: the input ended")

// Console is a person at the computer.
type Console struct {
	In   *bufio.Reader
	Out  io.Writer
	Lang string
}

// New is a console on the process's standard input and output.
func New(lang string) *Console {
	return &Console{In: bufio.NewReader(os.Stdin), Out: os.Stdout, Lang: Language(lang)}
}

// T is a message in the console's language, falling back to English and then to the key.
func (c *Console) T(key string, args ...any) string {
	msg, ok := catalogs[c.Lang][key]
	if !ok {
		msg, ok = catalogs["en"][key]
	}
	if !ok {
		msg = key
	}
	if len(args) > 0 {
		return fmt.Sprintf(msg, args...)
	}
	return msg
}

// Say writes a message on a line of its own.
func (c *Console) Say(key string, args ...any) { fmt.Fprintln(c.Out, c.T(key, args...)) }

// Line writes a line as it is (already shown with show.Visible where it comes from elsewhere).
func (c *Console) Line(s string) { fmt.Fprintln(c.Out, s) }

// Ask writes a question and reads the answer, a line without its spaces around it.
func (c *Console) Ask(key string, args ...any) (string, error) {
	fmt.Fprint(c.Out, c.T(key, args...)+" ")
	line, err := c.In.ReadString('\n')
	if err != nil && (err != io.EOF || line == "") {
		if err == io.EOF {
			fmt.Fprintln(c.Out)
			return "", ErrNoAnswer
		}
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// Plain is an answer without the accents a word may be typed without (sí, sì): "si".
func Plain(s string) string {
	return strings.NewReplacer("í", "i", "ì", "i", "Í", "I", "Ì", "I").Replace(strings.TrimSpace(s))
}

// Confirm asks a yes-or-no question: only the language's word for yes (or "y"/"yes") is yes.
func (c *Console) Confirm(key string, args ...any) (bool, error) {
	a, err := c.Ask(key, args...)
	if err != nil {
		return false, err
	}
	a = strings.ToLower(Plain(a))
	return a == strings.ToLower(Plain(c.T("word.yes"))) || a == strings.ToLower(c.T("word.y")) || a == "y" || a == "yes", nil
}
