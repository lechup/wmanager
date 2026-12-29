# A Chocolatey source's password holding a double quote is passed to choco mangled (Windows PowerShell 5.1)

- Severity: minor
- Confidence: confirmed by reading (Windows PowerShell 5.1's known handling of `"` in a native command's arguments); not run
- Where: lib/Choco.ps1:227-229 (`Set-WmChocoSources`), through lib/Choco.ps1:37 (`Invoke-WmChoco`: `& $script:WmChocoExe @Arguments`)

## What is wrong

```powershell
$a = @('source', 'add', '-n', $s.Name, '-s', $s.Url, '--priority', [string][int]$s.Priority)
if ($s.User) { $a += @('-u', $s.User, '-p', $s.Password) }
$code = Invoke-WmChoco $a
```

The payload always runs under Windows PowerShell 5.1, which builds a native program's command line by putting an
argument in quotes only when it holds a space, and never escapes a `"` inside it. A password such as `ab"cd` reaches
choco as `abcd`; `p@ss "x" y` is split into several arguments, the rest read by choco as more options. (A backslash
before the closing quote is lost the same way.) The password is a secret of the state, which may hold any character.

## How it fails

An administrator sets a source's password secret to one with a `"` (a generated password often has one).
`choco source add` succeeds (exit 0, logged as `choco.source_set`) with a different password; every later install
from that source fails with 401, with nothing pointing at the password. With a space as well, words of the password
are read as choco's options.

## How to fix

Escape for the C runtime's rules before the call when running under 5.1 (PowerShell 7.3+ does it itself), in
`Invoke-WmChoco` so every argument is covered:

```powershell
function ConvertTo-WmNativeArgument {
    param([AllowEmptyString()][string]$Value)
    if ($PSVersionTable.PSVersion.Major -ge 7) { return $Value }
    # backslashes before a quote doubled, the quote escaped; trailing backslashes doubled when it will be quoted
    $v = [regex]::Replace($Value, '(\\*)"', '$1$1\"')
    if ($v -match '\s') { $v = [regex]::Replace($v, '(\\+)$', '$1$1') }
    return $v
}
$output = & $script:WmChocoExe @($Arguments | ForEach-Object { ConvertTo-WmNativeArgument $_ }) 2>&1
```

(or refuse such a password with a clear error line naming the source, if escaping is thought too fragile).

## How to test

Pester, Windows PowerShell 5.1 job of the CI (tests/PackageLists.Tests.ps1): point `$script:WmChocoExe` at a tiny
program that prints each argument on its own line (`cmd /c` won't do: use a compiled echo helper or
`powershell.exe -File echo.ps1`), call `Invoke-WmChoco @('source','add','-p','a"b c\')` and assert the last
argument received is exactly `a"b c\`.
