# The 10-minute client timeout made for the makers' catalogs also ends the download of a BIOS file of up to 512 MB

- Severity: minor
- Confidence: confirmed
- Where: agent/internal/agent/firmware.go:42-43,352 (`firmwareTimeout`, `firmwareClient`: `Timeout: firmwareTimeout`); used for the file at agent/internal/agent/biosupdate.go:108,140 (`fetchBIOSUpdate` -> `fetchFile`); agent/internal/firmware/update.go:18 (`MaxFile = 512 << 20`)

## What is wrong
`http.Client.Timeout` covers the whole exchange, the reading of the body too. `firmwareTimeout` is documented as "the longest a catalog's download takes", but `fetchBIOSUpdate` hands the same client to `fetchFile`, which takes files up to 512 MB. The command itself is given 30 minutes (`biosUpdateWait`).

## How it fails
An HP SoftPaq or a Dell BIOS of 80-150 MB on a link under 1-2 Mbit/s (a branch office, a home, a throttled line) can't come within 10 minutes: `fetchFile` fails with "Client.Timeout exceeded while reading body", the folder is removed, the outcome says "not fetched (tried again in the next window)". Nothing is resumed, so every window fails the same way until the mark is dropped after 30 days: the BIOS update never installs on slow sites, the very ones nobody visits.

## How to fix
Give the file its own bound: in `fetchFile` use a client without `Timeout` (keep the transport's `ResponseHeaderTimeout`) and end it as `client.File` does: a stall timer put off at each part (`progress`), and an overall limit from the size said (`10*time.Minute + ContentLength/MinPace`), within the command's context. Keep the 10 minutes for catalogs and descriptors. Raise `biosUpdateWait` accordingly or let the size's limit be capped by the context.

## How to test
agent/internal/agent/biosupdate_test.go, with `FirmwareTransport` serving a body paced slower than a (shortened, made a variable) catalog timeout: `fetchFile` still completes and its hash checks, while a catalog served at that pace fails; a body that stops for longer than the stall time fails.
