# setSNMP reads r.PostForm without parsing the form: it works only because the CSRF check parsed it

- Severity: minor
- Confidence: confirmed
- Where: server/internal/web/networks.go:710-716 (setSNMP); server/internal/web/web.go:569-576 (csrfOK)

## What is wrong
`setSNMP` is the only handler that reads `r.PostForm` directly without calling `r.ParseForm()` (or
`r.PostFormValue`) first:

```go
id, device := strings.ToLower(r.PathValue("network")), strings.ToLower(r.PathValue("device"))
secret := r.PostForm.Get("snmp")
```

`r.PostForm` is nil until the form is parsed. Today it is filled as a side effect of `csrfOK`, which calls
`r.PostFormValue("csrf")` - but only when the token does not come in the `X-CSRF-Token` header:

```go
got := r.Header.Get("X-CSRF-Token")
if got == "" && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
    got = r.PostFormValue("csrf")
}
```

## How it fails
A request that carries the CSRF token in the header (which `csrfOK` accepts for any form, not only the passkeys'
JSON) reaches `setSNMP` with `r.PostForm == nil`, so `secret` is `""`, and `nets.SetSNMP(..., "")` means "none: the
device is no longer read" - the device's SNMP secret is taken away and its last read forgotten, instead of the chosen
one being set, with a normal redirect as the answer. The same happens to every browser request the day `csrfOK` stops
parsing the form (for example if the token moves to a header for all forms, or the check moves into a middleware
that reads only the header).

## How to fix
Read the value as the other handlers do: `secret := r.PostFormValue("snmp")`, or call `r.ParseForm()` first and
answer 400 on its error.

## How to test
In `snmp_test.go`: `POST /c/{company}/network/{network}/watched/{device}/snmp` with body `snmp=<a listed secret>` and
the token in `X-CSRF-Token` (no `csrf` field); assert the device's SNMP secret is the one sent. It is `""` today.
