# Tests for the library's network-drive sign-in script (library\logon\network-drive.ps1): the share a drive maps,
# {user} in its path (v1.3, requirement 31). Its functions are read from the script (the rest of it maps drives).
# To run (Pester 5): Invoke-Pester .\tests\NetworkDrive.Tests.ps1

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    $file = Join-Path $root 'library\logon\network-drive.ps1'
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$null)
    foreach ($f in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
        . ([scriptblock]::Create($f.Extent.Text))
    }
}

Describe 'Resolve-DriveShare' {
    It 'leaves a share without {user} as it is, whichever login' {
        Resolve-DriveShare -Share '\\nas\documents' -User 'jkowalski' -Shared $false | Should -BeExactly '\\nas\documents'
        Resolve-DriveShare -Share '\\nas\documents' -User 'jkowalski' -Shared $true | Should -BeExactly '\\nas\documents'
    }
    It 'puts the account''s name for {user}, in any case, with each person''s own login' {
        Resolve-DriveShare -Share '\\nas\home\{user}' -User 'jkowalski' -Shared $false | Should -BeExactly '\\nas\home\jkowalski'
        Resolve-DriveShare -Share '\\nas\{USER}$' -User 'Jan.K' -Shared $false | Should -BeExactly '\\nas\Jan.K$'
        Resolve-DriveShare -Share '\\nas\home\{user}\docs' -User 'a$1' -Shared $false | Should -BeExactly '\\nas\home\a$1\docs'
    }
    It 'refuses {user} with the shared login, which would open every person''s folder to everyone' {
        { Resolve-DriveShare -Share '\\nas\home\{user}' -User 'jkowalski' -Shared $true } | Should -Throw '*never the shared one*'
    }
    It 'refuses what isn''t a share, {user} in the server''s name, another name in braces, a name that can''t go in a path' {
        { Resolve-DriveShare -Share 'nas\documents' -User 'j' -Shared $false } | Should -Throw '*\\server\share*'
        { Resolve-DriveShare -Share '\\{user}\home' -User 'j' -Shared $false } | Should -Throw '*\\server\share*'
        { Resolve-DriveShare -Share '\\nas\home\{computer}' -User 'j' -Shared $false } | Should -Throw '*only name in braces*'
        { Resolve-DriveShare -Share '\\nas\{username}' -User 'j' -Shared $false } | Should -Throw '*only name in braces*'
        { Resolve-DriveShare -Share '\\nas\home\{user}' -User '' -Shared $false } | Should -Throw '*can''t go in a share''s path*'
        { Resolve-DriveShare -Share '\\nas\home\{user}' -User '..' -Shared $false } | Should -Throw '*can''t go in a share''s path*'
        { Resolve-DriveShare -Share '\\nas\home\{user}' -User 'a\b' -Shared $false } | Should -Throw '*can''t go in a share''s path*'
        foreach ($bad in @('. ', 'jan.', ' jan', 'jan ', ".jan", "ja`tn", "ja$([char]0x200B)n", "ja$([char]0xE000)n", "ja$([char]0x2028)n")) {
            { Resolve-DriveShare -Share '\\nas\home\{user}' -User $bad -Shared $false } | Should -Throw '*can''t go in a share''s path*'
        }
    }
    It 'leaves braces that name nothing as a folder''s own' {
        Resolve-DriveShare -Share '\\nas\backup{2024}' -User 'j' -Shared $true | Should -BeExactly '\\nas\backup{2024}'
        Resolve-DriveShare -Share '\\nas\{2024}\{user}' -User 'Jan Kowalski' -Shared $false | Should -BeExactly '\\nas\{2024}\Jan Kowalski'
    }
}
