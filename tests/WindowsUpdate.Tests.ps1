# Tests for Windows Update's kinds and what wmanager installs (lib\WindowsUpdate.ps1, v1.1, requirement 15).
BeforeAll {
    . (Join-Path $PSScriptRoot '..\lib\WindowsUpdate.ps1')
    function New-Update {
        param([string[]]$Categories, [bool]$BrowseOnly = $false, [string[]]$KB = @('5034441'), [double]$Size = 52428800,
              [bool]$AsksInput = $false, [string]$Title = 'An update')
        [pscustomobject]@{
            Title = $Title; BrowseOnly = $BrowseOnly; KBArticleIDs = $KB; MaxDownloadSize = $Size
            Categories = @($Categories | ForEach-Object { [pscustomobject]@{ CategoryID = $_ } })
            InstallationBehavior = [pscustomobject]@{ CanRequestUserInput = $AsksInput }
        }
    }
    $security = '0FA1201D-4330-4FA8-8AE9-B877473B6441'
    $driver = 'ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0'
    $upgrade = '3689bdc8-b205-4af4-8d4a-a63924c5e9d5'
    $product = 'a3c2375d-0c8a-42f9-bce0-28333e198407'   # a product's category (Windows 10), no kind
}

Describe 'Get-WmUpdateKind' {
    It 'takes the kind from the classification, whatever the case of its id, past the product''s category' {
        Get-WmUpdateKind (New-Update @($product, $security)) | Should -Be 'security'
        Get-WmUpdateKind (New-Update @($driver)) | Should -Be 'driver'
        Get-WmUpdateKind (New-Update @($product)) | Should -Be 'other'
        Get-WmUpdateKind (New-Update @($security, $upgrade)) | Should -Be 'upgrade'
    }
}

Describe 'Test-WmUpdateWanted' {
    It 'installs the security, critical, rollup, definition and plain updates; not optional ones, drivers, upgrades' {
        Test-WmUpdateWanted (New-Update @($security)) | Should -BeTrue
        Test-WmUpdateWanted (New-Update @('cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83')) | Should -BeTrue
        Test-WmUpdateWanted (New-Update @('e0789628-ce08-4437-be74-2495b842f43b')) | Should -BeTrue
        Test-WmUpdateWanted (New-Update @($security) -BrowseOnly $true) | Should -BeFalse
        Test-WmUpdateWanted (New-Update @($security) -AsksInput $true) | Should -BeFalse
        Test-WmUpdateWanted (New-Update @($driver)) | Should -BeFalse
        Test-WmUpdateWanted (New-Update @($driver)) -Drivers | Should -BeTrue
        Test-WmUpdateWanted (New-Update @($upgrade)) -Drivers | Should -BeFalse
    }
}

Describe 'ConvertTo-WmUpdateInfo' {
    It 'shows an update with its KB, kind, size, and whether wmanager installs it' {
        $i = ConvertTo-WmUpdateInfo (New-Update @($security) -Title '2026-12 Cumulative Update')
        $i.kb | Should -Be 'KB5034441'
        $i.kind | Should -Be 'security'
        $i.size_mb | Should -Be 50
        $i.optional | Should -BeFalse
        $i.wanted | Should -BeTrue
        $d = ConvertTo-WmUpdateInfo (New-Update @('e0789628-ce08-4437-be74-2495b842f43b') -KB @() -Size 0)
        $d.kb | Should -Be ''
        $d.size_mb | Should -BeNullOrEmpty
        (ConvertTo-WmUpdateInfo (New-Update @($security) -Title ('x' * 300))).title.Length | Should -Be 250
        (ConvertTo-WmUpdateInfo (New-Update @($security) -Size (90GB))).size_mb | Should -BeNullOrEmpty
    }
}
