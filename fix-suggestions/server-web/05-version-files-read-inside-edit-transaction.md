# The version editor reads the releases on a second connection inside the edit's transaction, and treats a failed read as "no files"

- Severity: minor
- Confidence: confirmed (code path); the pool running dry is plausible, not reproduced
- Where: server/internal/web/version.go:183-191 (fillVersions), its callers at :162, :176, :204, :224; server/internal/statements/next.go:182-201 (EditNext); server/internal/statements/edits.go:575 (FillVersionFiles); server/internal/releases/releases.go:361 (FilesFor)

## What is wrong
`setRelease`, `setVersion` and `setGroupVersion` call `s.fillVersions(r, d)` from the `edit` closure they give to
`editNext`. `statements.EditNext` runs that closure inside its transaction (`s.Tx(...)`, with the draft's row locked),
and `fillVersions` opens another one on the pool:

```go
func (s *Server) fillVersions(r *http.Request, d *verify.StateDraft) {
    statements.FillVersionFiles(d, func(name, release string) map[string]string {
        files, err := releases.FilesFor(r.Context(), s.Store, name, release) // s.Tx on a second connection
        if err != nil {
            return nil
        }
        return files
    })
}
```

Two defects:

1. A request holds one pooled connection and waits for a second (once per version: the company's and each group's).
   The pool is pgxpool's default (`pgxpool.New(ctx, url)`: max(4, CPUs) connections). `setComputer` in editors.go
   shows the rule the package otherwise follows ("read before the edit, which holds its own transaction").
2. The error is dropped: `nil` means "the server has no such release", and `FillVersionFiles` then sets
   `Files = {}` for that version. It rewrites the files of every version of the draft (the company's and all groups'),
   not only the one being edited.

## How it fails
1. With the pool busy (agents' requests, the background loops, a slow diagnostics download holding a transaction),
   as many concurrent version edits as there are connections each hold one and wait for another: none can go on. The
   requests hang (the handler's context has no deadline) and every other request of the server waits for a connection
   with them, until the browsers give up.
2. If `FilesFor` fails for one call (a cancelled or timed-out acquire, a connection reset) while the outer
   transaction still commits, the draft is saved with a version that has no files. The page shows the version as
   unknown, and if the state is signed like that, the computers of that version take no payload/agent update "until a
   state names them" - with nothing logged and no error shown to the administrator who only changed another group's
   version.

## How to fix
- Read before the edit: in each of the four callers, first read the draft (`s.nextOf`) to learn the version names and
  the release hash involved, load `releases.FilesFor` for them outside the transaction into a map, and let the closure
  only look the map up. For a name the closure meets that was not preloaded (the draft changed meanwhile, which
  `seen` already refuses), return an error rather than "no files".
- Or give `releases` a `FilesForTx(ctx, tx, tag, certHash)` and have `EditNext` pass its `tx` to the closure.
- Either way make `fillVersions` return an error and let the handlers answer `s.internal` on a failed read; only
  "no such release" (an empty result, no error) may mean "no files".

## How to test
- Unit test with a store whose pool has `MaxConns = 1`: `POST /c/{company}/state/version/name` must answer (today it
  hangs until the test's deadline).
- Unit test with `releases.FilesFor` made to fail (a cancelled context for the inner call, or a seam function on
  `Server`): the handler answers 500 and the stored draft's `Version.Files` and every group's `Files` are unchanged.
