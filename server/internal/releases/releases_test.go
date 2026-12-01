package releases_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/server/internal/releases"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

// release is a release signed with a key, as tools/sign-release.sh makes one: its files by name.
func release(t *testing.T, key *ecdsa.PrivateKey, tag string, sizes map[string]int) map[string][]byte {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "wmanager release"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	cert, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{"release-certificate.cer": cert, "wmanager-sign.exe": []byte("sign")}
	for _, name := range releases.Files(tag) {
		b := make([]byte, sizes[name])
		for i := range b {
			b[i] = byte(i*31 + len(name))
		}
		files[name] = b
	}
	var sums strings.Builder
	for _, name := range []string{"release-certificate.cer", "wmanager-sign.exe", "wmanager-" + tag + ".zip", "wmanager-agent.exe"} {
		h := sha256.Sum256(files[name])
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(h[:]), name)
	}
	files["SHA256SUMS"] = []byte(sums.String())
	d := sha256.Sum256(files["SHA256SUMS"])
	files["SHA256SUMS.sig"], _ = ecdsa.SignASN1(rand.Reader, key, d[:])
	return files
}

// A GitHub-like list of releases over https.
func source(t *testing.T, rels map[string]map[string][]byte, order []string) (releases.HTTPSource, *int) {
	t.Helper()
	gets := new(int)
	var ts *httptest.Server
	ts = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*gets++
		if r.URL.Path == "/releases" {
			var list []map[string]any
			for _, tag := range order {
				var assets []map[string]string
				for name := range rels[tag] {
					assets = append(assets, map[string]string{"name": name, "browser_download_url": ts.URL + "/d/" + tag + "/" + name})
				}
				list = append(list, map[string]any{"tag_name": tag, "draft": tag == "v9.9.9", "prerelease": strings.Contains(tag, "-"),
					"published_at": time.Now().UTC().Format(time.RFC3339), "assets": assets})
			}
			json.MarshalWrite(w, list)
			return
		}
		parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/d/"), "/", 2)
		if b, ok := rels[parts[0]][parts[1]]; ok {
			w.Write(b)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(ts.Close)
	return releases.HTTPSource{URL: ts.URL + "/releases", Client: ts.Client()}, gets
}

// Releases fetched and kept: each checked (its SHA256SUMS signed with its certificate, its files as SHA256SUMS names
// them), the computers' files in parts given back whole; one that doesn't check, a draft, one fetched before, left.
func TestFetch(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	good := release(t, key, "v1.2.0", map[string]int{"wmanager-v1.2.0.zip": 1000, "wmanager-agent.exe": 2*releases.PartSize + 77})
	older := release(t, key, "v1.1.0", map[string]int{"wmanager-v1.1.0.zip": 10, "wmanager-agent.exe": 10})
	pre := release(t, key, "v1.3.0-rc1", map[string]int{"wmanager-v1.3.0-rc1.zip": 10, "wmanager-agent.exe": 10})
	bad := release(t, key, "v1.0.0", map[string]int{"wmanager-v1.0.0.zip": 10, "wmanager-agent.exe": 10})
	bad["wmanager-agent.exe"] = []byte("not the agent SHA256SUMS names")
	forged := release(t, key, "v0.9.0", map[string]int{"wmanager-v0.9.0.zip": 10, "wmanager-agent.exe": 10})
	d := sha256.Sum256(forged["SHA256SUMS"])
	forged["SHA256SUMS.sig"], _ = ecdsa.SignASN1(rand.Reader, other, d[:]) // another key's
	draft := release(t, key, "v9.9.9", map[string]int{"wmanager-v9.9.9.zip": 10, "wmanager-agent.exe": 10})
	src, _ := source(t, map[string]map[string][]byte{"v1.2.0": good, "v1.1.0": older, "v1.3.0-rc1": pre, "v1.0.0": bad,
		"v0.9.0": forged, "v9.9.9": draft}, []string{"v9.9.9", "v1.3.0-rc1", "v1.2.0", "v1.1.0", "v1.0.0", "v0.9.0"})
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	got, err := releases.Fetch(ctx, s, src, time.Now(), log)
	if err != nil || strings.Join(got, ",") != "v1.3.0-rc1,v1.2.0,v1.1.0" {
		t.Fatalf("fetched: %v %v", got, err)
	}
	if again, err := releases.Fetch(ctx, s, src, time.Now(), log); err != nil || len(again) != 0 {
		t.Fatalf("fetched again: %v %v", again, err)
	}
	certHash := func(files map[string][]byte) string {
		h := sha256.Sum256(files["release-certificate.cer"])
		return hex.EncodeToString(h[:])
	}
	files, err := releases.FilesFor(ctx, s, "v1.2.0", certHash(good))
	h := sha256.Sum256(good["wmanager-agent.exe"])
	if err != nil || len(files) != 2 || files["wmanager-agent.exe"] != hex.EncodeToString(h[:]) {
		t.Fatalf("its files: %v %v", files, err)
	}
	if _, err := releases.FilesFor(ctx, s, "v1.2.0", strings.Repeat("0", 64)); !errors.Is(err, releases.ErrNoRelease) {
		t.Fatalf("another certificate's: %v", err)
	}
	if _, err := releases.FilesFor(ctx, s, "v1.0.0", certHash(bad)); !errors.Is(err, releases.ErrNoRelease) {
		t.Fatal("a release whose file isn't its SHA256SUMS' kept")
	}
	// The newest that isn't a pre-release, newer than a version
	if i, ok, err := releases.Newest(ctx, s, certHash(good), "v1.1.0"); err != nil || !ok || i.Tag != "v1.2.0" {
		t.Fatalf("the newest: %+v %v %v", i, ok, err)
	}
	if _, ok, _ := releases.Newest(ctx, s, certHash(good), "v1.2.0"); ok {
		t.Fatal("a newer one than the newest")
	}
	// Its files given back whole, the small ones too
	for _, name := range []string{"wmanager-agent.exe", "wmanager-v1.2.0.zip", "SHA256SUMS", "SHA256SUMS.sig", "release-certificate.cer"} {
		var b bytes.Buffer
		var size int64
		if err := releases.WriteFile(ctx, s, "v1.2.0", name, func(n int64) { size = n }, &b); err != nil ||
			!bytes.Equal(b.Bytes(), good[name]) || size != int64(len(good[name])) {
			t.Fatalf("%s given back: %d bytes of %d, %v", name, b.Len(), len(good[name]), err)
		}
	}
	if err := releases.WriteFile(ctx, s, "v1.0.0", "wmanager-agent.exe", func(int64) {}, io.Discard); !errors.Is(err, releases.ErrNoRelease) {
		t.Fatalf("a file of a release not kept: %v", err)
	}
}

// A folder of releases, as tools/sign-release.sh writes one and a server without the internet is given: listed newest
// first, fetched and checked as GitHub's; no file read from outside it, nor through a link.
func TestDirSource(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	dir := t.TempDir()
	write := func(tag string, files map[string][]byte) {
		os.MkdirAll(filepath.Join(dir, tag), 0o755)
		for name, b := range files {
			os.WriteFile(filepath.Join(dir, tag, name), b, 0o644)
		}
	}
	write("v1.1.0", release(t, key, "v1.1.0", map[string]int{"wmanager-v1.1.0.zip": 10, "wmanager-agent.exe": 10}))
	write("v1.10.0-rc1", release(t, key, "v1.10.0-rc1", map[string]int{"wmanager-v1.10.0-rc1.zip": 10, "wmanager-agent.exe": 10}))
	write("v1.2.0", release(t, key, "v1.2.0", map[string]int{"wmanager-v1.2.0.zip": 10, "wmanager-agent.exe": 10}))
	os.MkdirAll(filepath.Join(dir, "not-a-tag"), 0o755)
	os.WriteFile(filepath.Join(dir, "secret.txt"), []byte("not a release's"), 0o644)
	src := releases.DirSource{Dir: dir}
	listed, err := src.List(ctx)
	var tags []string
	for _, l := range listed {
		tags = append(tags, fmt.Sprintf("%s:%v", l.Tag, l.Prerelease))
	}
	if err != nil || strings.Join(tags, ",") != "v1.10.0-rc1:true,v1.2.0:false,v1.1.0:false" {
		t.Fatalf("listed: %v %v", tags, err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if got, err := releases.Fetch(ctx, s, src, time.Now(), log); err != nil || strings.Join(got, ",") != "v1.10.0-rc1,v1.2.0,v1.1.0" {
		t.Fatalf("fetched: %v %v", got, err)
	}
	for _, url := range []string{"file://" + filepath.Join(dir, "v1.2.0", "..", "secret.txt"), "file:///etc/passwd",
		"https://example.com/x", "file://" + dir + "/../x"} {
		if _, err := src.Get(ctx, url, 1<<20); err == nil {
			t.Fatalf("%s read", url)
		}
	}
	link := filepath.Join(dir, "v1.2.0", "link")
	os.Symlink(filepath.Join(dir, "secret.txt"), link)
	if _, err := src.Get(ctx, "file://"+link, 1<<20); err == nil {
		t.Fatal("a link read")
	}
	if _, err := src.Get(ctx, "file://"+filepath.Join(dir, "v1.2.0", "wmanager-agent.exe"), 5); err == nil {
		t.Fatal("a file larger than its limit read")
	}
	if b, err := src.Get(ctx, "file://"+filepath.Join(dir, "v1.2.0", "wmanager-agent.exe"), 10); err != nil || len(b) != 10 {
		t.Fatalf("a file of the release: %d %v", len(b), err)
	}
	if _, ok := releases.SourceOf("file://" + dir).(releases.DirSource); !ok {
		t.Fatal("file:// isn't a folder")
	}
	if _, ok := releases.SourceOf(releases.GitHub).(releases.HTTPSource); !ok {
		t.Fatal("https:// isn't a list")
	}
}

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"v1.2.0", "v1.10.0", -1}, {"v2.0.0", "v1.99.99", 1}, {"v1.2.0", "v1.2.0", 0}, {"v1.2.0-rc1", "v1.2.0", -1}, {"v1.2.0-rc2", "v1.2.0-rc1", 1}} {
		if got := releases.Compare(c.a, c.b); got != c.want {
			t.Errorf("%s vs %s: %d", c.a, c.b, got)
		}
	}
}
