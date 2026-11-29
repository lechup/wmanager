package scriptlines

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"os"
	"reflect"
	"testing"
)

// The cases today's payload is tested against too (tests/ScriptLines.Tests.ps1).
type fixture struct {
	Name      string         `json:"name"`
	Text      string         `json:"text"`
	B64       []byte         `json:"b64"` // the bytes instead, when they aren't UTF-8
	Every     string         `json:"every"`
	Want      jsontext.Value `json:"want"`
	PanelOnly bool           `json:"panel_only"`
	Error     *struct {
		Kind  string `json:"kind"`
		Value string `json:"value"`
	} `json:"error"`
}

func load(t *testing.T) map[string][]fixture {
	t.Helper()
	raw, err := os.ReadFile("../../tests/fixtures/script-lines.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		About   string    `json:"about"`
		Secrets []fixture `json:"secrets"`
		RunAs   []fixture `json:"run_as"`
		At      []fixture `json:"at"`
		Events  []fixture `json:"events"`
	}
	if err := json.Unmarshal(raw, &f, json.RejectUnknownMembers(true)); err != nil {
		t.Fatal(err)
	}
	return map[string][]fixture{"secrets": f.Secrets, "run_as": f.RunAs, "at": f.At, "events": f.Events}
}

func TestCases(t *testing.T) {
	all := load(t)
	for kind, cases := range all {
		if len(cases) < 5 {
			t.Fatalf("%s: only %d cases", kind, len(cases))
		}
		for _, c := range cases {
			t.Run(kind+"/"+c.Name, func(t *testing.T) {
				if c.B64 != nil {
					c.Text = string(c.B64)
				}
				var got any
				var err error
				switch kind {
				case "secrets":
					got, err = Secrets(c.Text)
				case "run_as":
					got, err = RunAs(c.Text)
				case "at":
					var at *At
					at, err = JobAt(c.Text, c.Every)
					got = at
				case "events":
					got, err = EventSpecs(c.Text)
				}
				if c.Error != nil {
					var e *Error
					if !errors.As(err, &e) || e.Kind != c.Error.Kind || c.Error.Value != "" && e.Value != c.Error.Value {
						t.Fatalf("want %s %q, got %v", c.Error.Kind, c.Error.Value, err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				// compared as JSON: the fixtures' form
				g, _ := json.Marshal(got)
				var a, b any
				json.Unmarshal(g, &a)
				json.Unmarshal(c.Want, &b)
				if !reflect.DeepEqual(a, b) {
					t.Fatalf("got  %s\nwant %s", g, c.Want)
				}
			})
		}
	}
}

func TestMessages(t *testing.T) {
	if (&Error{Kind: "at_bad", Value: "24:00"}).Error() != `at bad: "24:00"` {
		t.Fatal((&Error{Kind: "at_bad", Value: "24:00"}).Error())
	}
}
