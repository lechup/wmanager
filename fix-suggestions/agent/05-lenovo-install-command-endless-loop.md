# A Lenovo descriptor's install command with letters that shrink in upper case makes `bios-update fetch` loop for ever, growing a string

- Severity: minor
- Confidence: confirmed
- Where: agent/internal/firmware/update.go:133-141 (`Install`), the same root cause at update.go:81 (`UnpackArgs`); reached from agent/internal/agent/biosupdate.go:154 (`fetchBIOSUpdate`), run by the SYSTEM command `wmanager-agent bios-update fetch`

## What is wrong
The check and the search work on `strings.ToUpper(args)`, but the cut is made in the original `args`, by the upper-cased string's offsets:

```go
marked := strings.ToUpper(strings.TrimSpace(args))
marked = strings.ReplaceAll(strings.ReplaceAll(marked, packagePath+`\`, "\x00"), packagePath, "\x00")
if !installArgs.MatchString(strings.ReplaceAll(marked, "\x00", "")) || strings.Contains(marked, "..") {
...
args = strings.TrimSpace(args)
for i := strings.Index(strings.ToUpper(args), packagePath); i >= 0; i = strings.Index(strings.ToUpper(args), packagePath) {
    args = args[:i] + dir + args[i+len(packagePath):]
}
```

`ToUpper` turns `ı` (U+0131, 2 bytes) into `I` and `ſ` (U+017F, 2 bytes) into `S` (1 byte each). So (a) such letters pass `installArgs`, which is meant to let through only `A-Za-z0-9 /=".,_-–`, and (b) the index found in the upper-cased string is too small for `args`. With enough such letters and other text before `%PACKAGEPATH%` (13 of them and 13 more bytes, as below), the 13 bytes cut out lie wholly before the real `%PACKAGEPATH%`: it is never removed, `dir` is put in at each round, and the loop never ends.

`UnpackArgs` compares `strings.ToUpper(strings.ReplaceAll(w, "\"", ""))` with `extractSwitches` but joins the original words into the command line: `/EXTRACT=YEſ` counts as `/EXTRACT=YES` and reaches the package as a switch it doesn't know.

Lenovo's list and descriptors are protected by HTTPS only (the file's own comment, update.go:55-58), so this text is the least trusted the BIOS update reads.

## How it fails
A descriptor with `<Install><Cmdline>winuptp.exe ııııııııııııı -s -abcdefghijklmn %PACKAGEPATH%</Cmdline></Install>` (Lenovo's host or the TLS path hostile, or a mistake in a descriptor): every marked Lenovo of that machine type runs `bios-update fetch` as SYSTEM in a loop that allocates an ever longer string (memory until the process is killed), holding the BIOS update's lock, so the service's part waits too. Reproduced with the function's code: still looping after 1000 rounds.

With `/EXTRACT="YEſ"` the package runs without its extract-only switch until `unpackWait` ends it (what a Lenovo package then does wasn't tried).

## How to fix
- `Install`: refuse, before anything else, an `args` with a character outside ASCII other than the en dash the makers' lines have (U+2013), so that upper case never changes a length and the check sees what the command line gets:

```go
for _, r := range args {
    if r >= 0x80 && r != '\u2013' {
        return "", "", fmt.Errorf("firmware: the install %q gives its program more than switches", install)
    }
}
```

  With that, the offsets of `strings.ToUpper(args)` are `args`'s own and the loop ends. Safer still, do the replacement without offsets at all: build the result by walking `strings.Index(strings.ToUpper(rest), packagePath)` over the part not yet copied (`rest = rest[i+len(packagePath):]`), which can't loop whatever the text is.
- `UnpackArgs`: refuse a word that isn't ASCII, and write the switch as `extractSwitches` has it (with `/DIR=`+dir), not the descriptor's own word.

## How to test
agent/internal/firmware/update_test.go:
- `Install("winuptp.exe "+strings.Repeat("ı", 13)+" -s -abcdefghijklmn %PACKAGEPATH%", dir)` returns an error (run with a 2-second deadline so the test fails instead of hanging).
- `Install("x.exe -ſ", dir)` returns an error.
- `UnpackArgs(Lenovo, Update{Extract: "f.exe /VERYSILENT /DIR=%PACKAGEPATH% /EXTRACT=\"YEſ\""}, "f.exe", dir)` returns `ErrUnpack`.
- `%PackagePath%\x.bin` in mixed case is still replaced by `dir\x.bin`.
