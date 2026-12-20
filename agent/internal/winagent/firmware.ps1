# What the makers' BIOS catalogs are matched with, a maker's cabinet checked and unpacked (v1.4, part 33a), and a
# BIOS update's file checked (part 33d-1; docs/v1.4.md "Drivers and BIOS"), built into wmanager-agent, run by Windows
# PowerShell as SYSTEM.

# The computer as the catalogs tell it apart: its maker, model, system id (the SMBIOS's SKU: a Dell's), platform (the
# baseboard's product: an HP's), BIOS, embedded controller (a Lenovo's rules ask for it; '' when it has none, which
# the SMBIOS says as 255), Windows' build, edition, version, language (the one installed) and bits.
function Read-WmComputer {
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    $bios = Get-CimInstance -ClassName Win32_BIOS
    $board = @(Get-CimInstance -ClassName Win32_BaseBoard)[0]
    $cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $ec = ''
    $major, $minor = $bios.EmbeddedControllerMajorVersion, $bios.EmbeddedControllerMinorVersion
    if ($null -ne $major -and $null -ne $minor -and $major -ne 255 -and $minor -ne 255) { $ec = '{0}.{1}' -f $major, $minor }
    [pscustomobject]@{
        manufacturer = "$($cs.Manufacturer)".Trim()
        model        = "$($cs.Model)".Trim()
        sku          = "$($cs.SystemSKUNumber)".Trim()
        board        = "$($board.Product)".Trim()
        bios         = "$($bios.SMBIOSBIOSVersion)".Trim()
        ec           = $ec
        build        = "$($cv.CurrentBuildNumber)".Trim()
        edition      = "$($cv.EditionID)".Trim()
        version      = "$($cv.DisplayVersion)".Trim()
        lang         = [Globalization.CultureInfo]::InstalledUICulture.TwoLetterISOLanguageName
        bits         = $(if ([Environment]::Is64BitOperatingSystem) { 64 } else { 32 })
    }
}

# expand.exe, Windows' own (HP's cabinets are LZX), a function of its own for the tests to stand in for: its output
# and exit code.
function Invoke-WmExpand([string]$Cabinet, [string]$Destination) {
    $out = & (Join-Path $env:SystemRoot 'System32\expand.exe') $Cabinet '-F:*' $Destination 2>&1
    [pscustomobject]@{ Output = ($out | Out-String).Trim(); ExitCode = $LASTEXITCODE }
}

# A maker's file (a cabinet, a BIOS update; v1.4, parts 33a and 33d-1) whose Authenticode signature passes Windows'
# check, its signer's certificate naming one of Signers as its subject's name and organization (CN and O, as Dell's,
# HP's and Lenovo's have it): throws otherwise, What naming the file. The file is in the agent's folder, SYSTEM's and
# the administrators' only: no one else replaces it between the check and its use.
function Assert-WmSigned {
    param(
        [Parameter(Mandatory = $true)][string]$File,
        [Parameter(Mandatory = $true)][string[]]$Signers,
        [string]$What = 'the file'
    )
    $sig = Get-AuthenticodeSignature -LiteralPath $File
    if ([string]$sig.Status -ne 'Valid') { throw "$What's signature: $($sig.Status)" }
    $cert = $sig.SignerCertificate
    $name = $cert.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    $org = ''
    if ([string]$cert.Subject -match '(?:^|,\s*)O=(?:"([^"]*)"|([^,]*))') { $org = "$($Matches[1])$($Matches[2])".Trim() }
    if ($Signers -notcontains $name -or $Signers -notcontains $org) { throw "$What is signed by $name ($org), not its maker" }
}

# A maker's cabinet unpacked into Destination, once its signature is its maker's (Assert-WmSigned).
function Expand-WmCabinet {
    param(
        [Parameter(Mandatory = $true)][string]$Cabinet,
        [Parameter(Mandatory = $true)][string]$Destination,
        [Parameter(Mandatory = $true)][string[]]$Signers
    )
    Assert-WmSigned -File $Cabinet -Signers $Signers -What 'the cabinet'
    $r = Invoke-WmExpand -Cabinet $Cabinet -Destination $Destination
    if ($r.ExitCode -ne 0) { throw "expand.exe: $($r.ExitCode): $($r.Output)" }
}
