# A signed job's script is read into memory with the 4 GiB limit of a state's files

- Severity: minor
- Confidence: confirmed
- Where: agent/internal/agent/jobs.go:660-672 (`runJob`); agent/internal/client/client.go:711,723-759 (`MaxFile`, `File`)

## What is wrong
```go
var script bytes.Buffer
...
err := a.retry(ctx, job, func() error {
    script.Reset()
    _, err := a.Client.File(ctx, job.Script, &script)
    return err
})
```

`Client.File` takes any body up to `MaxFile = 4 << 30` whose `Content-Length` says so, writes all of it to `w`, and compares the hash only at the end. For a state's file `w` is a file on disk; for a job's script it is a `bytes.Buffer`. Two jobs fetch at once (`fetches` has 2 places), and a buffer that grows by doubling holds up to twice its content for a moment.

## How it fails
A hacked server (or anything that answers in its place behind the TLS endpoint), handed a validly signed job for the computer by an administrator, answers `files/<hash>` with 4 GiB of anything. The agent (a SYSTEM service on a user's PC) takes gigabytes of memory before `ErrFileHash` refuses it; the job is written down as run already, so it "failed" and won't run again. With every job signed, on every computer it targets, at once. The server can't run anything so, but it can make the computers swap or kill the agent, which "stop sending" alone doesn't.

## How to fix
A script has a far smaller size than a package: give `runJob` its own limit (as large as `wmanager-sign` lets a job's script be; if it has none, 16 MiB is ample) and refuse before reading:

```go
const MaxScript = 16 << 20
// in client: FileUpTo(ctx, hash, max, w) checks resp.ContentLength > max before the copy; File = FileUpTo(..., MaxFile, ...)
_, err := a.Client.FileUpTo(ctx, job.Script, MaxScript, &script)
```

A refusal for size isn't `passing(err)`, so it fails once, as a wrong hash does.

## How to test
agent/internal/agent/jobs_test.go: the test server answers the job's script with `Content-Length: MaxScript+1`; assert the run ends "failed" with the size named and that fewer than a few KB of the body were read (count in the handler). client_test.go: `FileUpTo` refuses on `Content-Length` before reading the body.
