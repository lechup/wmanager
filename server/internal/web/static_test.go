package web

import (
	"io/fs"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// TestStaticFilesServed fetches every /static/ file a template names: a file left off the served list (go.js, the SSO
// pages' script) answered 404 while the pages still named it.
func TestStaticFilesServed(t *testing.T) {
	e := setup(t)
	named := map[string]bool{}
	ref := regexp.MustCompile(`(?:src|href)=["']/static/([^"'?]+)`)
	pages, err := fs.Glob(files, "templates/*.html")
	if err != nil || len(pages) == 0 {
		t.Fatalf("templates: %v", err)
	}
	for _, p := range pages {
		b, err := fs.ReadFile(files, p)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range ref.FindAllStringSubmatch(string(b), -1) {
			named[m[1]] = true
		}
	}
	for _, want := range []string{"style.css", "passkey.js", "go.js"} {
		if !named[want] {
			t.Errorf("no template names /static/%s", want)
		}
	}
	c := e.srv.Client()
	for f := range named {
		resp, err := c.Get(e.srv.URL + "/static/" + f)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		ct := resp.Header.Get("Content-Type")
		if resp.StatusCode != 200 || !(strings.HasSuffix(f, ".js") && strings.Contains(ct, "javascript") ||
			strings.HasSuffix(f, ".css") && strings.Contains(ct, "css")) {
			t.Errorf("/static/%s: %d, %q", f, resp.StatusCode, ct)
		}
	}
}

// TestPanelScriptsParse has node check each of the panel's scripts: passkey.js didn't parse for a month (a name
// declared twice), every passkey button dead, while the Go tests only fetched the file. Skipped without node, except
// on CI, whose runners have it.
func TestPanelScriptsParse(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("no node on CI")
		}
		t.Skip("no node")
	}
	scripts, err := fs.Glob(files, "static/*.js")
	if err != nil || len(scripts) == 0 {
		t.Fatalf("scripts: %v", err)
	}
	dir := t.TempDir()
	for _, s := range scripts {
		b, err := fs.ReadFile(files, s)
		if err != nil {
			t.Fatal(err)
		}
		p := dir + "/" + strings.TrimPrefix(s, "static/")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(node, "--check", p).CombinedOutput(); err != nil {
			t.Errorf("%s doesn't parse: %v\n%s", s, err, out)
		}
	}
}
