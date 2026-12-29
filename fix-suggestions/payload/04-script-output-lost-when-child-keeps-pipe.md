# A script that leaves a program running loses all of its output (and costs 20 seconds)

- Severity: minor
- Confidence: confirmed by reading (the 10-second wait and the empty result); not run
- Where: lib/Managed.ps1:253-268 (`Invoke-WmScriptProcess`), lib/UserSession.ps1:298-299 (`Wmanager.UserSession.Run`, the same pattern)

## What is wrong

```powershell
$out = $p.StandardOutput.ReadToEndAsync()
$err = $p.StandardError.ReadToEndAsync()
...
$stdout = ''; $stderr = ''
try { if ($out.Wait(10000)) { $stdout = $out.Result } } catch { }
try { if ($err.Wait(10000)) { $stderr = $err.Result } } catch { }
```

`ReadToEndAsync` ends only when every holder of the pipe's writing end has closed it. A program the script started
and left running (an installer that starts the installed program or its tray icon, an updater, a helper) inherits
the script's stdout and stderr and holds them after the script has exited. Then both waits time out and `$stdout` and
`$stderr` stay `''`: not "what was written so far", nothing at all. The same happens after the time limit when
`taskkill /T` misses a process whose parent already exited.

The file's own comment expects programs to be left running ("a program left running from it would block that").

## How it fails

A group script prints what it did, then starts a vendor's installer that leaves its agent running. The script exits
0 after 30 seconds. `Invoke-WmScriptProcess` returns after 20 more seconds with `Output = ''` and `Errors = ''`: the
log has the exit code and no line of output; a job whose output is its result (the JSON lines of
`library/jobs/daily/*.ps1`, the lines `Invoke-WmGroupRun`'s callers log, the BitLocker and BIOS items' explanations)
reports nothing. With a non-zero exit code the error text that explains it is lost too.

## How to fix

Collect the output as it arrives instead of only at the end, so a pipe that never closes costs nothing already read:

```powershell
$outText = New-Object System.Text.StringBuilder
$errText = New-Object System.Text.StringBuilder
$pump = {
    param($reader, $sb)
    $buf = New-Object char[] 4096
    while (($n = $reader.Read($buf, 0, $buf.Length)) -gt 0) { [void]$sb.Append($buf, 0, $n) }
}
# two background reads (e.g. [Threading.Tasks.Task]::Run on a small C# helper, or runspaces), then after the
# process's end: wait a short time (2 s) for both, and take $outText.ToString() whatever they say
```

The simplest form in this code base is to move the reading into the existing C# helper style (as `UserSession.ps1`
has one): a `Task` per stream that appends to a `StringBuilder` under a lock, and after the process's end
`Task.WaitAll(tasks, 2000)` followed by reading the builders. Apply the same to `Wmanager.UserSession.Run`.

## How to test

Pester (tests/Managed.Tests.ps1, Windows only): a script that writes `before`, starts
`powershell -NoProfile -Command "Start-Sleep 60"` without waiting (with `Start-Process -NoNewWindow`, so the handles
are inherited), writes `after` and exits 3. Assert `ExitCode` is 3, `Output` contains `before` and `after`, and the
call returns in well under 20 seconds. End the sleeping process in the test's cleanup.
