# A receiver's or alert webhook's full address, whose path is a secret, is written to the server's log when a send fails

- Severity: minor
- Confidence: confirmed (by reading; Go's `*url.Error` text is `Post "<full URL>": <cause>`)
- Where: server/internal/receivers/receivers.go:383 and the test send's error (:420, :432 `&PostError{err}`), server/internal/receivers/otlp.go:363-394, server/internal/alerts/send.go:357 (`"an alert couldn't be sent"`), and `alerts.Loop`'s warning of the joined errors

## What is wrong

A failed POST's error is logged as it comes from `http.Client.Do`:

```go
s.Log.Warn("events couldn't be sent to a receiver", "company", t.company, "receiver", t.id, "err", err)
```

`err` wraps a `*url.Error`, whose `Error()` includes the whole request URL (Go removes only a password in the user part). For a Slack/Teams/Discord webhook, or an OTLP or webhook receiver with a token in its path or query, the path is the credential. The same packages keep that address out of the audit log on purpose (receivers.go:88 `details`: "not the address (whose path many receivers take as a secret)") and the panel shows only `alerts.ErrorKey(err)`.

## How it fails

A company's Slack webhook times out once or its DNS fails for a minute. The server's log (journald, and from there the kit's Loki or whatever the owner collects logs with) gets `Post "https://hooks.slack.com/services/T…/B…/<secret>": context deadline exceeded`. Whoever reads the server's logs, of any company of that server, can post into the company's channel or to its event receiver as wmanager. The log is the owner's, so this is one company's secret shown to the server's operators and their log pipeline, not to other companies' users.

## How to fix

Strip the address where the error is made, so neither the log nor a caller can leak it: in `receivers.post`, the OTLP and TLS senders and `alerts.post`, turn a `*url.Error` into its cause:

```go
func noAddress(err error) error {
    var ue *url.Error
    if errors.As(err, &ue) {
        return fmt.Errorf("%s %s: %w", ue.Op, hostOf(ue.URL), ue.Err) // host only
    }
    return err
}
```

and wrap with it before `&PostError{...}` / before the error is returned from `alerts.post`. `ErrorKey` works on the cause (`errors.As`/`Is`), so the panel's messages don't change. Log the receiver's id and host as today.

## How to test

In receivers' and alerts' tests: a receiver whose address is `https://example.test/hook/MARKER-SECRET`, a client whose transport returns an error; capture slog into a buffer and the error `SendTest`/`Send` returns: neither contains `MARKER-SECRET`, both contain the host, and `alerts.ErrorKey` gives the same key as before.
