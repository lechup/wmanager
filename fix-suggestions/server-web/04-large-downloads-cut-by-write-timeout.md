# Installer and diagnostics downloads are cut off after 90 seconds (server-wide WriteTimeout)

- Severity: minor
- Confidence: confirmed (code); the size/speed at which it bites is arithmetic, not measured
- Where: server/cmd/wmanager-server/main.go:285-286; server/internal/web/web.go:1246-1267 (installer); server/internal/web/actionruns.go:162-215 (actionFile); server/internal/statements/files.go:196 (WriteActionFile)

## What is wrong
The HTTP server has `ReadTimeout: 30s` and `WriteTimeout: 90s` for every request. Handlers that move a lot of data
must push the deadline on, and two of the panel's three do not:

- `exportZip` does (`rc.SetWriteDeadline(time.Now().Add(exportWrite))` before each file) - the pattern exists.
- `installer` writes the tagged agent exe (up to `MaxAgent` = 128 MB) with one `w.Write(tagged)`.
- `actionFile` streams a diagnostics bundle (up to `agentproto.MaxActionFile`) through
  `statements.WriteActionFile`, which writes to the response from inside a database transaction.

Neither sets a write deadline, so the whole response must be written within 90 s of the request's headers.

The same holds for uploads: `/records/import`, `/employees/import` and `/state/version/release` accept up to 16 MB
(`limitBody`) but must arrive within the 30 s `ReadTimeout`.

## How it fails
An administrator on a slow link (hotel Wi-Fi, LTE with a weak signal, a VPN) downloads a 50 MB diagnostics bundle at
3 Mbit/s: after 90 s the server closes the connection and the browser reports a failed or truncated download; a retry
fails the same way, so the bundle (kept only 14 days) cannot be fetched from that place at all. The installer fails
the same way below roughly `size / 90 s`. While it lasts, `actionFile` also holds a database connection and
transaction open for the full 90 s per download. Because the response was already begun, nothing is logged but the
request line with status 200.

## How to fix
Move the deadline on as data flows, as `exportZip` and `agentapi` (`SendIdle`) already do:

- In `actionFile`, wrap `w` in a writer that calls `rc.SetWriteDeadline(time.Now().Add(idle))` before each `Write`
  (an idle limit of about a minute per 4 MB part), and read the parts outside one long transaction if
  `WriteActionFile` can be changed to fetch part by part.
- In `installer`, write `tagged` in chunks (e.g. 1 MB) through the same wrapper.
- For the three multipart uploads, call `rc.SetReadDeadline` in `limitBody` for those paths (as
  `signapi` does with `UploadIdle`).

A small shared helper `deadlineWriter{w, rc, idle}` in `web` covers both downloads.

## How to test
A web test with `httptest.NewUnstartedServer`, `WriteTimeout` set to a short value (e.g. 300 ms) and a client that
reads the body slowly (sleep between reads, total longer than the timeout): assert that the full installer and the
full action file arrive with the right length and SHA-256. The test fails today and passes once the deadline moves on
with each chunk.
