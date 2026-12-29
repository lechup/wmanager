# /static/go.js is never served: the SSO sign-in's pages do not go on by themselves

- Severity: important
- Confidence: confirmed
- Where: server/internal/web/web.go:171 (the static routes), server/internal/web/templates/ssogo.html:2, server/internal/web/static/go.js

## What is wrong
`ssogo.html` loads the script that follows the page's link at once:

```html
{{define "scripts"}}<script src="/static/go.js" defer></script>{{end}}
```

but `Handler()` registers only two static files:

```go
for _, f := range []string{"style.css", "passkey.js"} {
    mux.HandleFunc("GET /static/"+f, ...)
```

`go.js` is embedded (`//go:embed templates/*.html static/*`) but has no route, and `GET /{$}` matches only `/`, so
`GET /static/go.js` answers 404. `sso_test.go:314` only checks that the page's HTML names the script.

## How it fails
A person types their e-mail on `/signin` (or opens a connection's link). The answer is the page "Sign in" with one
link and nothing happens; they must click it to reach the provider. After the provider sends them back to
`/signin/sso/callback` (or the SAML ACS), the same page is shown again with a link to `/` (or `/signin/code`) and
again nothing happens. Each SSO sign-in needs two extra clicks on a page that looks like a stuck sign-in; the browser's
console shows a 404 for the script (and, with `X-Content-Type-Options: nosniff`, a refused script). The same page is
used by "Link my account to SSO" on `/account`.

## How to fix
Serve every embedded static file rather than a hand-kept list, so a new file cannot be forgotten:

```go
static, _ := fs.Sub(files, "static")
entries, _ := fs.ReadDir(static, ".")
for _, e := range entries {
    name := e.Name()
    mux.HandleFunc("GET /static/"+name, func(w http.ResponseWriter, r *http.Request) {
        w.Header().Set("Cache-Control", "public, max-age=3600")
        http.ServeFileFS(w, r, files, "static/"+name)
    })
}
```

(or simply add `"go.js"` to the list).

## How to test
In `web_test.go`, next to the existing fetch of `/static/passkey.js`: for every `src="/static/..."` and
`href="/static/..."` found in `templates/*.html`, `GET` it and assert status 200 and a JavaScript/CSS content type.
In `sso_test.go`, after asserting the page names `/static/go.js`, fetch it and assert 200.
