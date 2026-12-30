# Tests for the choco-reqs.txt parser. To run (Pester 5):
#   Install-Module Pester -MinimumVersion 5.0 -Scope CurrentUser
#   Invoke-Pester .\tests

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . (Join-Path $root 'lib\Common.ps1')
    . (Join-Path $root 'lib\Choco.ps1')
    Initialize-WmLanguage -Lang 'en'   # the errors are checked in English
}

Describe 'ConvertFrom-WmRequirements' {
    It 'reads a name without a version as latest' {
        $r = ConvertFrom-WmRequirements -Text 'googlechrome'
        $r.Count | Should -Be 1
        $r[0].Name | Should -Be 'googlechrome'
        $r[0].Version | Should -BeNullOrEmpty
        $r[0].Pinned | Should -BeFalse
        $r[0].NoUpdate | Should -BeFalse
    }

    It 'treats @latest as no version' {
        $r = ConvertFrom-WmRequirements -Text 'libreoffice-fresh@latest'
        $r[0].Version | Should -BeNullOrEmpty
        $r[0].Pinned | Should -BeFalse
    }

    It 'pins the version given after @' {
        $r = ConvertFrom-WmRequirements -Text '7zip@24.8.0'
        $r[0].Name | Should -Be '7zip'
        $r[0].Version | Should -Be '24.8.0'
        $r[0].Pinned | Should -BeTrue
    }

    It 'recognizes !noupdate' {
        $r = ConvertFrom-WmRequirements -Text 'firefox !noupdate'
        $r[0].NoUpdate | Should -BeTrue
    }

    It 'skips comments and empty lines' {
        $text = "# header`r`n`r`nvlc   # player`n  `n7zip"
        $r = ConvertFrom-WmRequirements -Text $text
        $r.Count | Should -Be 2
        $r[0].Name | Should -Be 'vlc'
        $r[1].Name | Should -Be '7zip'
    }

    It 'passes parameters after | without the outer quotes' {
        $r = ConvertFrom-WmRequirements -Text 'vlc | --params "/NoDesktopShortcut /Language:pl"'
        $r[0].ExtraArgs | Should -Be @('--params', '/NoDesktopShortcut /Language:pl')
    }

    It 'returns an empty list for an empty file' {
        $r = ConvertFrom-WmRequirements -Text "# only a comment`n"
        $r.Count | Should -Be 0
    }

    It 'rejects an unknown option' {
        { ConvertFrom-WmRequirements -Text 'vlc !cos' } | Should -Throw -ExpectedMessage "Line 1: unknown option '!cos'*"
    }

    It 'rejects a duplicate package' {
        { ConvertFrom-WmRequirements -Text "vlc`nVLC@3.0.21" } | Should -Throw -ExpectedMessage "Line 2: package 'VLC' appears a second time (first in line 1)"
    }

    It 'rejects an invalid version' {
        { ConvertFrom-WmRequirements -Text 'vlc@abc' } | Should -Throw -ExpectedMessage "Line 1: invalid version 'abc' for 'vlc'"
    }

    It 'reads the publisher of !signer, in quotes or without' {
        $r = ConvertFrom-WmRequirements -Text "firefox !signer=`"Mozilla Corporation`" !noupdate | --params `"/X`"`nzoom !signer=Zoom   # comment`nvlc`nvlc-skins !signer='VideoLAN Org'"
        $r[0].Signer | Should -Be 'Mozilla Corporation'
        $r[0].NoUpdate | Should -BeTrue
        $r[0].ExtraArgs | Should -Be @('--params', '/X')
        $r[1].Signer | Should -Be 'Zoom'
        $r[2].Signer | Should -BeNullOrEmpty
        $r[3].Signer | Should -Be 'VideoLAN Org'
    }

    It 'rejects !signer without a name, twice, or with a quote not closed: <_>' -ForEach @(
        'vlc !signer=', 'vlc !signer=""', 'vlc !signer=a !signer=b', 'vlc !signer="Video LAN', "vlc !signer='Video", 'vlc !signerx'
    ) {
        { ConvertFrom-WmRequirements -Text $_ } | Should -Throw -ExpectedMessage 'Line 1: !signer needs the publisher*'
    }

    It 'tells the same package apart by its publisher when lists are joined' {
        $a = ConvertFrom-WmRequirements -Text 'firefox !signer=A'
        $b = ConvertFrom-WmRequirements -Text 'firefox !signer=B'
        Get-WmRequirementSpec $a[0] | Should -Not -Be (Get-WmRequirementSpec $b[0])
    }

    It 'reads the example list, examples/choco-reqs.txt, without errors' {
        $text = Get-Content -LiteralPath (Join-Path (Split-Path $PSScriptRoot -Parent) 'examples\choco-reqs.txt') -Raw -Encoding UTF8
        $r = ConvertFrom-WmRequirements -Text $text
        $r.Count | Should -BeGreaterThan 0
        ($r | Where-Object Name -eq 'googlechrome').NoUpdate | Should -BeTrue
    }
}

Describe 'Format-WmChocoArgs' {
    It 'masks the value after -p and --password' {
        Format-WmChocoArgs @('source', 'add', '-n', 'company', '-u', 'bob', '-p', 'S3cret') | Should -Be 'source add -n company -u bob -p ***'
        Format-WmChocoArgs @('source', 'add', '--password', 'S3cret') | Should -Be 'source add --password ***'
    }

    It 'masks the value in the --flag=value form' {
        Format-WmChocoArgs @('apikey', '--api-key=abc123') | Should -Be 'apikey --api-key=***'
    }

    It 'leaves other arguments unchanged' {
        Format-WmChocoArgs @('upgrade', 'vlc', '--version', '3.0.21', '-y') | Should -Be 'upgrade vlc --version 3.0.21 -y'
    }
}

Describe 'ConvertTo-WmCommandLineArgument' {
    It 'quotes a value with a space or a double quote, escapes each quote and the backslashes before it and at its end' {
        ConvertTo-WmCommandLineArgument 'ab"cd' | Should -BeExactly '"ab\"cd"'
        ConvertTo-WmCommandLineArgument 'p\"q' | Should -BeExactly '"p\\\"q"'
        ConvertTo-WmCommandLineArgument 'a"b c\' | Should -BeExactly '"a\"b c\\"'
        ConvertTo-WmCommandLineArgument 'a b"c' | Should -BeExactly '"a b\"c"'
        ConvertTo-WmCommandLineArgument '\\files\choco share\' | Should -BeExactly '"\\files\choco share\\"'
        ConvertTo-WmCommandLineArgument '' | Should -BeExactly '""'
        ConvertTo-WmCommandLineArgument 'dom\user' | Should -BeExactly 'dom\user'   # a backslash before no quote stays
        ConvertTo-WmCommandLineArgument 'plain' | Should -BeExactly 'plain'
    }
}

Describe 'Set-WmChocoSources' {
    BeforeAll {
        # A program in choco's place that writes each argument it got (as a .NET program reads its command line, as
        # choco does) to args.txt next to it, a call's arguments ending with --
        $dir = Join-Path $TestDrive 'echo'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $exe = Join-Path $dir 'echo-args.exe'
        # (its name put in with -creplace: -replace ignores case, and would rename the keyword class too)
        $class = 'EchoArgs' + [guid]::NewGuid().ToString('N')
        Add-Type -OutputType ConsoleApplication -OutputAssembly $exe -TypeDefinition (@'
using System;
using System.IO;
using System.Text;
public static class CLASS
{
    public static int Main(string[] args)
    {
        StringBuilder text = new StringBuilder();
        foreach (string a in args) text.Append('<').Append(a).Append(">\n");
        text.Append("--\n");
        File.AppendAllText(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "args.txt"), text.ToString(), new UTF8Encoding(false));
        return 0;
    }
}
'@ -creplace 'CLASS', $class)
        $script:savedChocoExe = $script:WmChocoExe
        $script:WmChocoExe = $exe
        $script:argsFile = Join-Path $dir 'args.txt'
        Mock Write-WmLog { }
    }
    AfterAll { $script:WmChocoExe = $script:savedChocoExe }

    BeforeEach { Remove-Item -LiteralPath $script:argsFile -ErrorAction SilentlyContinue }

    It 'gives choco a source''s login and password as they are, double quotes, spaces and backslashes too' {
        $cfg = @{ ChocolateySources = @(@{ Name = 'company'; Url = 'https://nuget.example.test/v2'; Priority = 1
                                           User = 'dom\user'; Password = 'a"b c\' }) }
        Set-WmChocoSources -Config $cfg
        $calls = @(([IO.File]::ReadAllText($script:argsFile) -split "--`n") | Where-Object { $_ })
        $calls.Count | Should -Be 2   # source add, source enable
        $add = @($calls[0].TrimEnd("`n") -split "`n")
        $add[0..1] | Should -Be @('<source>', '<add>')
        $add[$add.IndexOf('<-u>') + 1] | Should -BeExactly '<dom\user>'
        $add[$add.IndexOf('<-p>') + 1] | Should -BeExactly '<a"b c\>'
        $add[-1] | Should -BeExactly '<a"b c\>'   # nothing of it read as more arguments
    }

    It 'adds, enables and disables a source under its whole name, a space and a double quote in it too' {
        $cfg = @{ ChocolateySources = @(
            @{ Name = 'my "src" one'; Url = 'https://nuget.example.test/v2'; Priority = 3 }
            @{ Name = 'old "src" two\'; Url = 'https://old.example.test/v2'; Enabled = $false }) }
        Set-WmChocoSources -Config $cfg
        $calls = @(([IO.File]::ReadAllText($script:argsFile) -split "--`n") | Where-Object { $_ } |
            ForEach-Object { $_.TrimEnd("`n") -replace "`n", ' ' })
        $calls | Should -Be @('<source> <add> <-n> <my "src" one> <-s> <https://nuget.example.test/v2> <--priority> <3>',
                              '<source> <enable> <-n> <my "src" one>', '<source> <disable> <-n> <old "src" two\>')
    }

    It 'gives choco a share''s path with a space and a backslash at its end, a login with a space before a quote, as they are' {
        $cfg = @{ ChocolateySources = @(@{ Name = 'share'; Url = '\\files\choco share\'; Priority = 2
                                           User = 'two words'; Password = 'x y"z\"\' }) }
        Set-WmChocoSources -Config $cfg
        $add = @(@(([IO.File]::ReadAllText($script:argsFile) -split "--`n") | Where-Object { $_ })[0].TrimEnd("`n") -split "`n")
        $add | Should -Be @('<source>', '<add>', '<-n>', '<share>', '<-s>', '<\\files\choco share\>', '<--priority>', '<2>',
                            '<-u>', '<two words>', '<-p>', '<x y"z\"\>')
    }
}

Describe 'Get-WmChecksumMismatch' {
    It 'finds the download choco refused, and the https address it came from' {
        # As choco 2.x wrote it on a Windows 11 test machine
        $out = @(
            'Downloading googlechrome 64 bit'
            "  from 'https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi'"
            'Download of googlechromestandaloneenterprise64.msi (-1 B) completed.'
            "Error - hashes do not match. Actual value was 'AA958C31C82A744EBA52E1354BF2D97AE3B413D5ECD14125BDF7DB1B1F44C99B'."
            "ERROR: Checksum for 'C:\Users\tester\AppData\Local\Temp\chocolatey\GoogleChrome\159.0.8154.13\googlechromestandaloneenterprise64.msi' did not meet '3a6e02f372f35dd9f97b4109440c5622e02db4c42406a7fd99d08145a5276ba0' for checksum type 'sha256'. Consider passing the actual checksums through with --checksum --checksum64 once you validate the checksums are appropriate. A less secure option is to pass --ignore-checksums if necessary."
            'The install of GoogleChrome was NOT successful.'
        )
        $m = Get-WmChecksumMismatch -Output $out
        $m.File | Should -Be 'C:\Users\tester\AppData\Local\Temp\chocolatey\GoogleChrome\159.0.8154.13\googlechromestandaloneenterprise64.msi'
        $m.Url | Should -Be 'https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi'
    }

    It 'keeps no address that is not https, and no file without a full path' {
        $m = Get-WmChecksumMismatch -Output @("  from 'http://example.com/x.msi'", "Checksum for 'C:\t\x.msi' did not meet 'ab' for checksum type 'sha256'.")
        $m.File | Should -Be 'C:\t\x.msi'
        $m.Url | Should -BeNullOrEmpty
        Get-WmChecksumMismatch -Output @("Checksum for 'x.msi' did not meet 'ab' for checksum type 'sha256'.") | Should -BeNullOrEmpty
    }

    It 'finds nothing when choco failed for another reason' {
        Get-WmChecksumMismatch -Output @('The package was not found with the source(s) listed.') | Should -BeNullOrEmpty
        Get-WmChecksumMismatch -Output @() | Should -BeNullOrEmpty
    }
}

Describe 'Invoke-WmChocoPackage' {
    BeforeEach {
        $script:log = New-Object System.Collections.Generic.List[string]
        Mock Write-WmLog { if ($Key) { [void]$script:log.Add((Get-WmText -Key $Key -Arguments $Arguments -English)) } }
        # The download choco refused, where it keeps it
        $script:download = Join-Path $TestDrive ([guid]::NewGuid().ToString('N') + '\chrome64.msi')
        New-Item -ItemType Directory -Force -Path (Split-Path $script:download) | Out-Null
        Set-Content -LiteralPath $script:download -Value 'the new version' -Encoding ASCII
        $script:hash = (Get-FileHash -LiteralPath $script:download -Algorithm SHA256).Hash.ToLowerInvariant()
        $script:refused = @("  from 'https://dl.example.com/chrome64.msi'", "ERROR: Checksum for '$($script:download)' did not meet 'abc' for checksum type 'sha256'.")
        # choco: refuses the download at first, installs it when given its checksum
        $script:runs = New-Object System.Collections.Generic.List[string]
        $script:firstCode = 1
        Mock Invoke-WmChoco {
            [void]$script:runs.Add($Arguments -join ' ')
            if ($Arguments -match '^--checksum=') { $script:WmChocoOutput = @('installed'); return 0 }
            $script:WmChocoOutput = $script:refused
            return $script:firstCode
        }
        Mock Get-WmFileSigner { [pscustomobject]@{ Valid = $true; Name = 'Google LLC'; Why = 'Valid' } }
        Mock Save-WmWebFile { }
        $script:chrome = [pscustomobject]@{ Name = 'googlechrome'; Signer = $null }
        $script:install = @('install', 'googlechrome', '-y', '--no-progress')
    }

    It 'installs a Chrome download whose checksum is behind once Google''s signature vouches for it' {
        Invoke-WmChocoPackage $script:chrome $script:install | Should -Be 0
        $script:runs.Count | Should -Be 2
        $script:runs[1] | Should -Be "install googlechrome -y --no-progress --checksum=$($script:hash) --checksum64=$($script:hash) --checksumtype=sha256 --checksumtype64=sha256"
        Should -Invoke Get-WmFileSigner -Times 1 -ParameterFilter { $Path -eq $script:download }
        Should -Invoke Save-WmWebFile -Times 0   # choco's own copy
        $script:log -join "`n" | Should -Match 'chrome64.msi is signed by Google LLC: installing it with its own checksum'
    }

    It 'doesn''t install a download signed by someone else, or not validly' {
        Mock Get-WmFileSigner { [pscustomobject]@{ Valid = $true; Name = 'Someone Else'; Why = 'Valid' } }
        Invoke-WmChocoPackage $script:chrome $script:install | Should -Be 1
        Mock Get-WmFileSigner { [pscustomobject]@{ Valid = $false; Name = $null; Why = 'NotSigned' } }
        Invoke-WmChocoPackage $script:chrome $script:install | Should -Be 1
        $script:runs.Count | Should -Be 2   # once each, no second run
        $script:log -join "`n" | Should -Match 'chrome64.msi is not validly signed by Google LLC \(Valid, Someone Else\): not installed'
        $script:log -join "`n" | Should -Match 'chrome64.msi is not validly signed by Google LLC \(NotSigned\): not installed'
    }

    It 'checks the publisher given with !signer' {
        Mock Get-WmFileSigner { [pscustomobject]@{ Valid = $true; Name = 'Mozilla Corporation'; Why = 'Valid' } }
        Invoke-WmChocoPackage ([pscustomobject]@{ Name = 'firefox'; Signer = 'Mozilla Corporation' }) @('install', 'firefox') | Should -Be 0
        $script:runs.Count | Should -Be 2
    }

    It 'says what to do for a package without a publisher, and doesn''t run choco again' {
        Invoke-WmChocoPackage ([pscustomobject]@{ Name = 'vlc'; Signer = $null }) @('install', 'vlc') | Should -Be 1
        $script:runs.Count | Should -Be 1
        Should -Invoke Get-WmFileSigner -Times 0
        $script:log -join "`n" | Should -Match 'vlc: the download doesn''t match .*With !signer="publisher"'
    }

    It 'leaves alone a success and a failure for another reason' {
        $script:firstCode = 0
        Invoke-WmChocoPackage $script:chrome $script:install | Should -Be 0
        $script:firstCode = 1; $script:refused = @('The package was not found with the source(s) listed.')
        Invoke-WmChocoPackage $script:chrome $script:install | Should -Be 1
        Should -Invoke Get-WmFileSigner -Times 0
        $script:log.Count | Should -Be 0
    }

    It 'downloads the file again from its https address when choco''s copy is gone, and checks that one' {
        Remove-Item -LiteralPath $script:download
        Mock Save-WmWebFile { Set-Content -LiteralPath $Path -Value 'the new version' -Encoding ASCII }
        Invoke-WmChocoPackage $script:chrome $script:install | Should -Be 0
        Should -Invoke Save-WmWebFile -Times 1 -ParameterFilter { $Url -eq 'https://dl.example.com/chrome64.msi' -and $Path -eq $script:download }
        $script:runs[1] | Should -Match "--checksum=$($script:hash) "
    }

    It 'gives up when the copy is gone and there is no https address, or the download fails' {
        Remove-Item -LiteralPath $script:download
        $script:refused = @("ERROR: Checksum for '$($script:download)' did not meet 'abc' for checksum type 'sha256'.")
        Invoke-WmChocoPackage $script:chrome $script:install | Should -Be 1
        $script:refused = @("  from 'https://dl.example.com/chrome64.msi'") + $script:refused
        Mock Save-WmWebFile { throw 'The remote name could not be resolved' }
        Invoke-WmChocoPackage $script:chrome $script:install | Should -Be 1
        Should -Invoke Get-WmFileSigner -Times 0
        $script:log -join "`n" | Should -Match 'the download to check is gone'
        $script:log -join "`n" | Should -Match 'couldn''t be fetched from https://dl.example.com/chrome64.msi: The remote name'
    }

    It 'logs the address without a login or a query, which may hold a token' {
        Remove-Item -LiteralPath $script:download
        $script:refused = @("  from 'https://user:S3cret@dl.example.com/x/chrome64.msi?sig=T0ken'") + $script:refused[1]
        Mock Save-WmWebFile { throw 'The remote server returned an error: (403) Forbidden.' }
        Invoke-WmChocoPackage $script:chrome $script:install | Should -Be 1
        $script:log -join "`n" | Should -Match 'fetched from https://dl.example.com/x/chrome64.msi: The remote server'
        $script:log -join "`n" | Should -Not -Match 'S3cret|T0ken'
    }

    It 'keeps a pinned version to its own file: the address serves another version now' {
        Invoke-WmChocoPackage ([pscustomobject]@{ Name = 'googlechrome'; Pinned = $true; Version = '159.0.8154.13' }) $script:install | Should -Be 1
        $script:runs.Count | Should -Be 1
        Should -Invoke Get-WmFileSigner -Times 0
        $script:log -join "`n" | Should -Match 'pinned version 159.0.8154.13: the address now serves another version'
    }

    It 'keeps to a checksum given after | in the list' {
        Invoke-WmChocoPackage $script:chrome ($script:install + @('--checksum64', 'ABC')) | Should -Be 1
        Invoke-WmChocoPackage $script:chrome ($script:install + @('--download-checksum=ABC')) | Should -Be 1
        $script:runs.Count | Should -Be 2
        Should -Invoke Get-WmFileSigner -Times 0
        $script:log -join "`n" | Should -Match 'checksum given after \| in the list: not installed'
    }

    It 'keeps the file from being changed between the signature and the checksum' {
        Mock Get-WmFileSigner {
            $script:writable = $true
            try { [IO.File]::OpenWrite($Path).Dispose() } catch { $script:writable = $false }
            [pscustomobject]@{ Valid = $true; Name = 'Google LLC'; Why = 'Valid' }
        }
        Invoke-WmChocoPackage $script:chrome $script:install | Should -Be 0
        $script:writable | Should -BeFalse
        { [IO.File]::OpenWrite($script:download).Dispose() } | Should -Not -Throw   # and lets go of it afterwards
    }

    It 'goes on to the next package when the check itself fails' {
        Mock Get-WmFileSigner { throw 'The file is in use' }
        Invoke-WmChocoPackage $script:chrome $script:install | Should -Be 1
        $script:runs.Count | Should -Be 1
        $script:log -join "`n" | Should -Match 'the signature of chrome64.msi couldn''t be checked: The file is in use'
    }
}

# Real choco, with a package of its own whose download has a checksum that doesn't match: a file signed here with a
# throwaway code-signing certificate ("wmanager CI"), trusted in the root store for the test
Describe 'A download whose checksum does not match, with real choco' -Tag 'Integration' -Skip:(-not $env:WM_CI_INTEGRATION) {
    BeforeAll {
        Mock Write-WmLog { if ($Key) { [void]$script:log.Add((Get-WmText -Key $Key -Arguments $Arguments -English)) } }
        $script:log = New-Object System.Collections.Generic.List[string]
        $signing = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=wmanager CI' -CertStoreLocation 'Cert:\LocalMachine\My' -NotAfter (Get-Date).AddDays(2)
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (,$signing.RawData)
        $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine')
        $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
        $script:addedCert = -not ($store.Certificates | Where-Object Thumbprint -eq $cert.Thumbprint)
        if ($script:addedCert) { $store.Add($cert) }
        $store.Close()
        $script:cert = $cert

        $work = 'C:\wm-ci\choco-signed'
        if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
        New-Item -ItemType Directory -Force -Path "$work\pkg\tools", "$work\repo" | Out-Null
        Set-Content -LiteralPath "$work\signed.psd1" -Value '@{ Signed = $true }' -Encoding UTF8
        $null = Set-AuthenticodeSignature -FilePath "$work\signed.psd1" -Certificate $signing -HashAlgorithm SHA256
        $script:installed = "$work\installed.psd1"
        # The download over http, as choco keeps and reuses only those (a file:// one is always copied again)
        $port = 8765
        $script:server = Start-Job -ArgumentList "$work\signed.psd1", $port -ScriptBlock {
            param($File, $Port)
            $listener = New-Object System.Net.HttpListener
            $listener.Prefixes.Add("http://127.0.0.1:$Port/")
            $listener.Start()
            $bytes = [IO.File]::ReadAllBytes($File)
            while ($true) {
                $c = $listener.GetContext()
                $c.Response.ContentType = 'application/octet-stream'
                $c.Response.ContentLength64 = $bytes.Length
                if ($c.Request.HttpMethod -ne 'HEAD') { $c.Response.OutputStream.Write($bytes, 0, $bytes.Length) }
                $c.Response.Close()
            }
        }
        for ($i = 0; $i -lt 30; $i++) {
            try { $null = Invoke-WebRequest -Uri "http://127.0.0.1:$port/signed.psd1" -UseBasicParsing -TimeoutSec 5; break } catch { Start-Sleep -Seconds 1 }
        }
        # The package's checksum is of another file, as when the publisher replaced the download with a new version
        @"
`$ErrorActionPreference = 'Stop'
`$file = Join-Path `$env:TEMP 'chocolatey\wmci-signed\1.0.0\signed.psd1'
Get-ChocolateyWebFile -PackageName 'wmci-signed' -FileFullPath `$file -Url 'http://127.0.0.1:$port/signed.psd1' -Checksum '$('0' * 64)' -ChecksumType 'sha256'
Copy-Item -LiteralPath `$file -Destination '$($script:installed)' -Force
"@ | Set-Content -LiteralPath "$work\pkg\tools\chocolateyInstall.ps1" -Encoding UTF8
        @'
<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2015/06/nuspec.xsd">
  <metadata><id>wmci-signed</id><version>1.0.0</version><authors>wmanager CI</authors>
    <description>wmanager CI: a download whose checksum does not match the package</description></metadata>
  <files><file src="tools\**" target="tools" /></files>
</package>
'@ | Set-Content -LiteralPath "$work\pkg\wmci-signed.nuspec" -Encoding UTF8
        & $script:WmChocoExe pack "$work\pkg\wmci-signed.nuspec" --out "$work\repo" | Out-Null
        $script:installArgs = @('install', 'wmci-signed', '-y', '--no-progress', "--source=$work\repo")
    }
    AfterAll {
        & $script:WmChocoExe uninstall wmci-signed -y --skip-autouninstaller | Out-Null
        if ($script:server) { Stop-Job $script:server; Remove-Job $script:server -Force }
        Remove-Item -LiteralPath "Cert:\LocalMachine\My\$($script:cert.Thumbprint)" -ErrorAction SilentlyContinue
        if ($script:addedCert) {
            $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine')
            $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
            $store.Remove($script:cert)
            $store.Close()
        }
    }

    It 'doesn''t install it when it is signed by someone else than the publisher given' {
        $code = Invoke-WmChocoPackage ([pscustomobject]@{ Name = 'wmci-signed'; Signer = 'Someone Else' }) $script:installArgs
        $code | Should -Not -Be 0
        Test-Path -LiteralPath $script:installed | Should -BeFalse
        $script:log -join "`n" | Should -Match 'signed.psd1 is not validly signed by Someone Else \(Valid, wmanager CI\)'
    }

    It 'reads the signature of a signed MSI while it holds the file open' {
        # Windows checks the signature of an MSI (Chrome's) with a module of its own, not the one of PowerShell files;
        # the runner keeps the MSIs of its programs here
        $msi = $null
        foreach ($f in @(Get-ChildItem -LiteralPath "$env:SystemRoot\Installer" -Filter '*.msi' -File -ErrorAction SilentlyContinue | Sort-Object Length | Select-Object -First 40)) {
            $by = Get-WmFileSigner -Path $f.FullName
            if ($by.Valid -and $by.Name) { $msi = $f.FullName; $name = $by.Name; break }
        }
        if (-not $msi) { Set-ItResult -Skipped -Because 'no signed MSI on this computer'; return }
        Write-Host "  MSI: $msi, signed by $name"
        $checked = Get-WmSignedFileHash -Path $msi -Signer $name
        $checked.Hash | Should -Be (Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash.ToLowerInvariant()
        (Get-WmSignedFileHash -Path $msi -Signer 'Someone Else').Hash | Should -BeNullOrEmpty
    }

    It 'installs it once the signature of the publisher given vouches for it' {
        $script:log.Clear()
        $code = Invoke-WmChocoPackage ([pscustomobject]@{ Name = 'wmci-signed'; Signer = 'wmanager CI' }) $script:installArgs
        $script:WmChocoOutput | ForEach-Object { Write-Host "  choco: $_" }
        $code | Should -Be 0
        $script:log -join "`n" | Should -Match 'signed.psd1 is signed by wmanager CI: installing it with its own checksum'
        # the copy choco kept, not a new download
        @($script:WmChocoOutput -match 'File appears to be downloaded already').Count | Should -Be 1
        @($script:WmChocoOutput -match '^Downloading wmci-signed').Count | Should -Be 0
        (Get-FileHash -LiteralPath $script:installed).Hash | Should -Be (Get-FileHash -LiteralPath 'C:\wm-ci\choco-signed\signed.psd1').Hash
    }
}

Describe 'Install-WmChocolatey' {
    BeforeEach {
        $script:WmStateDir = Join-Path $TestDrive 'state'
        $script:WmChocoExe = Join-Path $TestDrive ('choco-' + [guid]::NewGuid().ToString('N') + '\choco.exe')
        $script:ran = Join-Path $TestDrive ([guid]::NewGuid().ToString('N') + '.txt')
        $script:saved = @{ Temp = $env:TEMP; Tmp = $env:TMP; Path = $env:Path }
        $script:dirs = New-Object System.Collections.Generic.List[string]
        # Its folder where New-WmPrivateDir makes it, without the ACL that keeps out the person running the tests
        Mock New-WmPrivateDir {
            $d = Join-Path (Join-Path $script:WmStateDir 'private-new') ('{0}-{1}' -f $Prefix, [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $d | Out-Null
            [void]$script:dirs.Add($d)
            $d
        }
        # The installer fetched: it says where it runs and with which TEMP, and "installs" Chocolatey
        $script:installer = (@(
            "@(`"from=`$PSScriptRoot`", `"temp=`$env:TEMP`", `"tmp=`$env:TMP`") | Set-Content -LiteralPath '$($script:ran)'"
            "New-Item -ItemType File -Force -Path '$($script:WmChocoExe)' | Out-Null") -join "`r`n") + "`r`n"
        Mock Invoke-WebRequest { [IO.File]::WriteAllText($OutFile, $script:installer, [Text.Encoding]::ASCII) }
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $script:installerSha = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($script:installer))) -replace '-', '') }
        finally { $sha.Dispose() }
        # Chocolatey's own is signed by Chocolatey Software, Inc (its certificate's CN; Get-AuthenticodeSignature stands in)
        Mock Get-WmFileSigner { [pscustomobject]@{ Valid = $true; Name = 'Chocolatey Software, Inc'; Why = 'Valid' } }
        Mock Get-WmChocoVersion { [version]'2.4' }
        Mock Invoke-WmChoco { 0 }
        Mock Set-WmChocoSources { }
        Mock Write-WmLog { }
        # A company's mirror, with the SHA-256 of its installer
        $script:cfg = @{ ChocolateyInstallUrl = 'https://choco.example.test/install.ps1'; ChocolateyInstallSha256 = $script:installerSha.ToLowerInvariant() }
    }
    AfterEach { $env:TEMP = $script:saved.Temp; $env:TMP = $script:saved.Tmp; $env:Path = $script:saved.Path }

    It 'fetches the installer into a new folder of the state''s private one, not TEMP, and runs it there with its TEMP' {
        Install-WmChocolatey -Config $script:cfg
        Should -Invoke New-WmPrivateDir -Times 1 -Exactly -ParameterFilter { $Prefix -eq 'choco-install' }
        $dir = $script:dirs[0]
        Split-Path $dir -Parent | Should -Be (Join-Path $script:WmStateDir 'private-new')
        Should -Invoke Invoke-WebRequest -Times 1 -Exactly -ParameterFilter {
            "$Uri" -eq 'https://choco.example.test/install.ps1' -and $OutFile -eq (Join-Path $dir 'install.ps1') }
        # The installer's own temporary files (Chocolatey's package unpacked, its script) in that folder too
        Get-Content -LiteralPath $script:ran | Should -Be @("from=$dir", "temp=$dir", "tmp=$dir")
        Test-Path -LiteralPath $dir | Should -BeFalse   # removed after the run
        $env:TEMP | Should -Be $script:saved.Temp
        $env:TMP | Should -Be $script:saved.Tmp
        # Another time: another folder, no name known before
        Remove-Item -LiteralPath $script:WmChocoExe
        Install-WmChocolatey -Config $script:cfg
        $script:dirs.Count | Should -Be 2
        $script:dirs[1] | Should -Not -Be $dir
    }

    It 'removes its folder, puts TEMP back and runs nothing when the download fails' {
        Mock Invoke-WebRequest { throw 'The remote name could not be resolved' }
        { Install-WmChocolatey -Config $script:cfg } | Should -Throw '*could not be resolved*'
        Test-Path -LiteralPath $script:dirs[0] | Should -BeFalse
        Test-Path -LiteralPath $script:ran | Should -BeFalse
        $env:TEMP | Should -Be $script:saved.Temp
        $env:TMP | Should -Be $script:saved.Tmp
    }

    It 'leaves an installed Chocolatey alone' {
        New-Item -ItemType File -Force -Path $script:WmChocoExe | Out-Null
        Install-WmChocolatey -Config $script:cfg
        Should -Invoke Invoke-WebRequest -Times 0
        Should -Invoke New-WmPrivateDir -Times 0
    }

    It 'runs Chocolatey''s own installer validly signed by Chocolatey Software, Inc' {
        # The CN of Chocolatey's certificate exactly, without a period after Inc (the signature on its install.ps1,
        # 2026-12-30): with the period, Chocolatey's own installer was refused on a real Windows
        $script:WmChocoInstallSigner | Should -BeExactly 'Chocolatey Software, Inc'
        Install-WmChocolatey -Config @{}
        Should -Invoke Invoke-WebRequest -Times 1 -Exactly -ParameterFilter { "$Uri" -eq 'https://community.chocolatey.org/install.ps1' }
        Should -Invoke Get-WmFileSigner -Times 1 -Exactly
        Test-Path -LiteralPath $script:ran | Should -BeTrue
    }

    It 'runs nothing from Chocolatey''s own address signed by someone else, unsigned or not validly' {
        Mock Get-WmFileSigner { $script:by }
        foreach ($by in @(
                [pscustomobject]@{ Valid = $true; Name = 'Someone Else Ltd'; Why = 'Valid' },
                [pscustomobject]@{ Valid = $false; Name = $null; Why = 'NotSigned' },
                [pscustomobject]@{ Valid = $false; Name = 'Chocolatey Software, Inc'; Why = 'HashMismatch' })) {
            $script:by = $by
            { Install-WmChocolatey -Config @{ ChocolateyInstallUrl = 'https://community.chocolatey.org/install.ps1' } } |
                Should -Throw "*not validly signed by Chocolatey Software, Inc (*$($by.Why)*" -Because $by.Why
            Test-Path -LiteralPath $script:ran | Should -BeFalse -Because $by.Why
            Test-Path -LiteralPath $script:dirs[$script:dirs.Count - 1] | Should -BeFalse -Because $by.Why
        }
        $env:TEMP | Should -Be $script:saved.Temp
    }

    It 'runs a mirror''s installer whose SHA-256 is the settings'', in either case, without asking for a signature' {
        $script:cfg.ChocolateyInstallSha256 = $script:installerSha.ToUpperInvariant()
        Install-WmChocolatey -Config $script:cfg
        Test-Path -LiteralPath $script:ran | Should -BeTrue
        Should -Invoke Get-WmFileSigner -Times 0
    }

    It 'runs nothing from a mirror whose installer has another SHA-256' {
        $script:cfg.ChocolateyInstallSha256 = 'ab' * 32
        { Install-WmChocolatey -Config $script:cfg } | Should -Throw "*doesn't match the SHA-256*$($script:installerSha.ToLowerInvariant())*"
        Test-Path -LiteralPath $script:ran | Should -BeFalse
        Test-Path -LiteralPath $script:dirs[0] | Should -BeFalse
    }

    It 'fetches nothing from a mirror without a SHA-256 in the settings' {
        foreach ($cfg in @(@{ ChocolateyInstallUrl = 'https://choco.example.test/install.ps1' },
                           @{ ChocolateyInstallUrl = 'https://choco.example.test/install.ps1'; ChocolateyInstallSha256 = '  ' })) {
            { Install-WmChocolatey -Config $cfg } | Should -Throw '*chocolatey_install_sha256*'
        }
        Should -Invoke Invoke-WebRequest -Times 0
        Should -Invoke New-WmPrivateDir -Times 0
    }
}

Describe 'ConvertTo-WmJsonString' {
    It 'escapes quotes, backslashes and newlines' {
        ConvertTo-WmJsonString ('a"b\c' + "`n") | Should -Be '"a\"b\\c\n"'
    }
}
