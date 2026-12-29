# Scripts run in a person's session start in the folder the person's own TEMP variable names

- Severity: important
- Confidence: confirmed for the code path (read); the network sign-in it causes was not reproduced here, it is what docs/agent.md gives as the reason the agent's own code avoids this
- Where: lib/UserSession.ps1:244 and :272-273 (`Wmanager.UserSession.Run`), called with an empty directory from lib/UserSession.ps1:344 (`Invoke-WmUserScript`); used by lib/Managed.ps1:446 (group scripts and jobs run as the user) and lib/Managed.ps1:805 (sign-in scripts)

## What is wrong

```csharp
Dictionary<string, string> env = ReadEnvironment(envBlock);          // the user's own environment
...
if (string.IsNullOrEmpty(directory) && env.ContainsKey("TEMP")) directory = env["TEMP"];
...
CreateProcessAsUser(token, null, new StringBuilder(commandLine), IntPtr.Zero, IntPtr.Zero, true,
        CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW, newBlock, string.IsNullOrEmpty(directory) ? null : directory, ref si, out pi)
```

`Invoke-WmUserScript` always passes `''`, so the working folder is whatever `TEMP` is in the user's environment
block. That value comes from `HKCU\Environment`, which the person sets freely. The process that calls
`CreateProcessAsUser` is SYSTEM, without impersonation, and Windows opens the working folder on behalf of the caller.

The agent's own run-as-user code (agent/internal/winagent/userjobs_windows.go) deliberately does not do this, and
docs/agent.md says why: "its working folder one of its own they may write to (not their %TEMP%, which they set: a
path to another host would make the computer's account sign in there)". The payload's older copy of the same
mechanism was not changed with it.

## How it fails

- A person sets their `TEMP` to `\\some-host\share` (`setx TEMP ...`). At their next sign-in (sign-in scripts) or the
  next run-as-user job, the SYSTEM task opens that path: the computer authenticates to a host the person chose (on a
  domain-joined computer, with the computer account: material for an NTLM relay).
- A person sets `TEMP` to a folder that doesn't exist: `CreateProcessAsUser` fails with "The directory name is
  invalid", so none of the company's sign-in scripts or run-as-user scripts ever run for them (each is logged as an
  error, nothing else happens).

## How to fix

Do as the agent does: never take the folder from the user's environment. Make a folder of wmanager's own per session
(under `state\user-run\work\<session or SID>`), with an explicit ACL (SYSTEM and administrators full control, that
user modify), and pass it as the working folder; fail the run if it can't be made.

```powershell
$work = Join-Path $script:WmUserRunDir ("work\" + $sid)
New-Item -ItemType Directory -Force -Path $work | Out-Null
Set-WmExplicitAcl -Path $work -Modify @($sid)      # a parameter to add if Set-WmExplicitAcl has none for "modify"
$r = [Wmanager.UserSession]::Run($SessionId, $command, $extra, $work, $TimeoutMinutes * 60000, $oem)
```

and in `Run` drop the `env["TEMP"]` fallback (an empty directory becomes an error, not a guess).

## How to test

- Pester (tests/Managed.Tests.ps1 / a UserSession test): with `[Wmanager.UserSession]::Run` behind a small wrapper
  function that tests can mock, assert the directory argument is under `$script:WmStateDir` and never equals the
  user's `TEMP`.
- The VM test (stage 8): as the test user `setx TEMP C:\does-not-exist`, sign in again, and check the sign-in script
  (network-drive) still ran.
