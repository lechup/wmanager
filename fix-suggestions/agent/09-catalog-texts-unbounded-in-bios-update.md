# A maker's catalog's texts go unclipped into the BIOS update's record, the log and the installer's command line

- Severity: minor
- Confidence: confirmed
- Where: agent/internal/agent/biosupdate.go:177-178 (`fetchBIOSUpdate`: `out.Name`, `out.Version`, `out.Install`); agent/internal/winagent/biosupdate_windows.go:79-85 (`-Data` + base64 of the record's JSON); agent/internal/agent/biosflash.go (the outcome "fetched "+version); compare agent/internal/agent/firmware.go:405-408 (`clipText(..., agentproto.MaxFirmwareText)` for the inventory)

## What is wrong
The inventory's path clips what a catalog says; the fetch's path copies it as it is:

```go
out.Newer, out.Name, out.Version, out.Released, out.Importance = true, u.Name, u.Version, u.Released, u.Importance
out.File, out.Dir, out.Install, out.Program = file, run, u.Install, program
```

A Lenovo descriptor may be 1 MB (`MaxDescriptor`), so its title, version or command line can be hundreds of kB. They are written to `bios-update.json`, to a log line, to the state told the server, and are passed to `powershell.exe -File Install-BiosUpdate.ps1 -Data <base64 of the JSON>` on its command line, which Windows limits to 32,767 characters.

## How it fails
A descriptor with a 100 kB `<Desc>` (or a long `Cmdline` of allowed characters): the fetch succeeds, the person gets the restart's notice for a BIOS update, and at its end the installer can't start (the command line is too long: `ErrBIOSInstallNotRun`); the mark is dropped with "not installed". The record and the log hold the huge text; the server refuses the state told (or keeps it, as it checks).

## How to fix
- In `fetchBIOSUpdate`: `out.Name = clipText(u.Name, agentproto.MaxFirmwareText)`, the same for `Version`.
- In `firmware.Install` and `UnpackArgs` (or where the descriptor is parsed, `lenovoPackage`, and HP's catalog): refuse an install or extract command longer than about 1 kB.
- Better still, give `Install-BiosUpdate.ps1` its data in a file in the agent's folder (SYSTEM's only) or on its standard input, not on the command line.

## How to test
- `fetchBIOSUpdate` with a fake Lenovo descriptor whose title is 100 kB: `len(out.Name) <= agentproto.MaxFirmwareText`.
- `firmware.Install(strings.Repeat("a", 5000)+".exe /s", dir)` and an argument list of 5 kB return an error.
