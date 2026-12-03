# Wi-Fi networks for every user of the computer (v1.1, requirement 39): the profile's XML (Windows' WLANProfile v1)
# from the library's `wifi` item's settings, and its adding. The item (library/scripts/wifi.ps1) dot-sources this
# from %ProgramData%\wmanager\lib, so its functions are kept as they are for the items' copies of older revisions.
# Compatible with Windows PowerShell 5.1.

. (Join-Path $PSScriptRoot 'Profiles.ps1')

$script:WmWifiSecurity = @{
    'WPA2-Personal'   = @{ Auth = 'WPA2PSK'; OneX = $false }
    'WPA3-Personal'   = @{ Auth = 'WPA3SAE'; OneX = $false }
    'WPA2-Enterprise' = @{ Auth = 'WPA2'; OneX = $true }
    'WPA3-Enterprise' = @{ Auth = 'WPA3ENT'; OneX = $true }
}

# Whether the computer has Wi-Fi now: Windows' WLAN service running and a Wi-Fi interface it gives (WlanEnumInterfaces:
# what netsh adds a profile to; an adapter turned off has none). No WLAN API (a Windows without the service): none. A
# failure to ask throws (an error, not "not now").
function Test-WmWifiThere {
    if ([string](Get-Service -Name 'WlanSvc' -ErrorAction SilentlyContinue).Status -ne 'Running') { return $false }
    if (-not ('WmWlanInterfaces' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class WmWlanInterfaces {
    [DllImport("wlanapi.dll")] static extern uint WlanOpenHandle(uint version, IntPtr reserved, out uint negotiated, out IntPtr handle);
    [DllImport("wlanapi.dll")] static extern uint WlanCloseHandle(IntPtr handle, IntPtr reserved);
    [DllImport("wlanapi.dll")] static extern uint WlanEnumInterfaces(IntPtr handle, IntPtr reserved, out IntPtr list);
    [DllImport("wlanapi.dll")] static extern void WlanFreeMemory(IntPtr memory);
    // The Wi-Fi interfaces' count, 0 when the service isn't running (ERROR_SERVICE_NOT_ACTIVE); else Windows' error
    public static int Count() {
        uint version; IntPtr handle, list;
        uint e = WlanOpenHandle(2, IntPtr.Zero, out version, out handle);
        if (e == 1062) { return 0; }
        if (e != 0) { throw new System.ComponentModel.Win32Exception((int)e); }
        try {
            e = WlanEnumInterfaces(handle, IntPtr.Zero, out list);
            if (e != 0) { throw new System.ComponentModel.Win32Exception((int)e); }
            try { return Marshal.ReadInt32(list); } finally { WlanFreeMemory(list); }
        } finally { WlanCloseHandle(handle, IntPtr.Zero); }
    }
}
'@
    }
    try { return [WmWlanInterfaces]::Count() -gt 0 }
    catch [DllNotFoundException] { return $false }
}

# What is wrong with the settings ('' none): the name's length, the kind of security, a password Windows takes, what
# an Enterprise network needs.
function Test-WmWifiSettings {
    param([string]$Ssid, [string]$Security, [string]$Password, [string]$Eap, [string]$SignIn, [string]$ServerNames,
          [string]$RootThumbprint, [string]$LoginUser, [string]$LoginPassword)
    $len = [Text.Encoding]::UTF8.GetByteCount([string]$Ssid)
    if ($len -lt 1 -or $len -gt 32) { return "the network's name must be 1 to 32 bytes (it is $len)" }
    if ($Ssid -match '["\x00-\x1F]') { return "the network's name can't have a double quote or a control character" }
    if (-not $script:WmWifiSecurity.ContainsKey([string]$Security)) { return "Security must be one of: $(($script:WmWifiSecurity.Keys | Sort-Object) -join ', ')" }
    if (-not $script:WmWifiSecurity[$Security].OneX) {
        if ($Password.Length -lt 8 -or $Password.Length -gt 63 -or $Password -notmatch '^[\x20-\x7E]+$') {
            return 'the password must be 8 to 63 printable ASCII characters'
        }
        return ''
    }
    if ($Eap -cnotin @('PEAP', 'TLS')) { return "Eap must be PEAP or TLS" }
    if ($Eap -eq 'PEAP' -and $SignIn -cnotin @('user', 'computer', 'login')) { return "PeapSignIn must be user, computer or login" }
    if ($Eap -eq 'PEAP' -and $SignIn -eq 'login' -and (-not $LoginUser -or -not $LoginPassword)) { return "PEAP's login needs its user and password (LoginUserSecret, LoginPasswordSecret)" }
    if (-not $ServerNames.Trim()) { return 'an Enterprise network needs the RADIUS server''s name (ServerNames): its certificate is checked against it' }
    if ($RootThumbprint -notmatch '^[0-9A-Fa-f]{40}$') { return 'an Enterprise network needs the thumbprint of the root certificate of the RADIUS server''s certificate' }
    return ''
}

function ConvertTo-WmXmlText {
    param([AllowEmptyString()][string]$Text)
    return [Security.SecurityElement]::Escape($Text)
}

# The EAP configuration of an Enterprise network: PEAP with MSCHAPv2 and the Windows sign-in, or TLS with the
# computer's certificate; the server's certificate checked (its names, its root), no prompt to trust another.
function New-WmWifiEapXml {
    param([Parameter(Mandatory = $true)][string]$Eap, [Parameter(Mandatory = $true)][string]$ServerNames,
          [Parameter(Mandatory = $true)][string]$RootThumbprint, [switch]$Login)
    $winLogon = 'true'
    if ($Login) { $winLogon = 'false' }   # a login from secrets (Set-WmWifiLogin), not the Windows sign-in
    $names = ConvertTo-WmXmlText (($ServerNames -split '[;,\s]+' | Where-Object { $_ }) -join ';')
    $root = (($RootThumbprint.ToLowerInvariant() -split '(..)' | Where-Object { $_ }) -join ' ')
    $validation = "<ServerValidation><DisableUserPromptForServerValidation>true</DisableUserPromptForServerValidation><ServerNames>$names</ServerNames><TrustedRootCA>$root</TrustedRootCA></ServerValidation>"
    $type = 25
    if ($Eap -eq 'TLS') { $type = 13 }
    $method = "<EapMethod><Type xmlns=`"http://www.microsoft.com/provisioning/EapCommon`">$type</Type><VendorId xmlns=`"http://www.microsoft.com/provisioning/EapCommon`">0</VendorId><VendorType xmlns=`"http://www.microsoft.com/provisioning/EapCommon`">0</VendorType><AuthorId xmlns=`"http://www.microsoft.com/provisioning/EapCommon`">0</AuthorId></EapMethod>"
    if ($Eap -eq 'TLS') {
        $config = "<Eap xmlns=`"http://www.microsoft.com/provisioning/BaseEapConnectionPropertiesV1`"><Type>13</Type><EapType xmlns=`"http://www.microsoft.com/provisioning/EapTlsConnectionPropertiesV1`"><CredentialsSource><CertificateStore><SimpleCertSelection>true</SimpleCertSelection></CertificateStore></CredentialsSource>$validation<DifferentUsername>false</DifferentUsername><PerformServerValidation xmlns=`"http://www.microsoft.com/provisioning/EapTlsConnectionPropertiesV2`">true</PerformServerValidation><AcceptServerName xmlns=`"http://www.microsoft.com/provisioning/EapTlsConnectionPropertiesV2`">true</AcceptServerName></EapType></Eap>"
    } else {
        $config = "<Eap xmlns=`"http://www.microsoft.com/provisioning/BaseEapConnectionPropertiesV1`"><Type>25</Type><EapType xmlns=`"http://www.microsoft.com/provisioning/MsPeapConnectionPropertiesV1`">$validation<FastReconnect>true</FastReconnect><InnerEapOptional>false</InnerEapOptional><Eap xmlns=`"http://www.microsoft.com/provisioning/BaseEapConnectionPropertiesV1`"><Type>26</Type><EapType xmlns=`"http://www.microsoft.com/provisioning/MsChapV2ConnectionPropertiesV1`"><UseWinLogonCredentials>$winLogon</UseWinLogonCredentials></EapType></Eap><EnableQuarantineChecks>false</EnableQuarantineChecks><RequireCryptoBinding>false</RequireCryptoBinding><PeapExtensions><PerformServerValidation xmlns=`"http://www.microsoft.com/provisioning/MsPeapConnectionPropertiesV2`">true</PerformServerValidation><AcceptServerName xmlns=`"http://www.microsoft.com/provisioning/MsPeapConnectionPropertiesV2`">true</AcceptServerName></PeapExtensions></EapType></Eap>"
    }
    return "<EAPConfig><EapHostConfig xmlns=`"http://www.microsoft.com/provisioning/EapHostConfig`">$method<Config xmlns=`"http://www.microsoft.com/provisioning/EapHostConfig`">$config</Config></EapHostConfig></EAPConfig>"
}

# The profile's XML (checked by Test-WmWifiSettings first). A Personal network's password is in it as typed: the
# file is written where only SYSTEM and the administrators read, and removed once added.
function New-WmWifiProfileXml {
    param([Parameter(Mandatory = $true)][string]$Ssid, [Parameter(Mandatory = $true)][string]$Security,
          [string]$Password = '', [string]$Eap = 'PEAP', [string]$SignIn = 'user', [string]$ServerNames = '',
          [string]$RootThumbprint = '', [switch]$Hidden, [switch]$Manual)
    $s = $script:WmWifiSecurity[$Security]
    $hex = -join ([Text.Encoding]::UTF8.GetBytes($Ssid) | ForEach-Object { $_.ToString('X2') })
    $name = ConvertTo-WmXmlText $Ssid
    $mode = 'auto'
    if ($Manual) { $mode = 'manual' }
    $nonBroadcast = 'false'
    if ($Hidden) { $nonBroadcast = 'true' }
    if ($s.OneX) {
        $authMode = 'user'
        if ($Eap -eq 'TLS' -or $SignIn -eq 'computer') { $authMode = 'machine' }
        $key = "<OneX xmlns=`"http://www.microsoft.com/networking/OneX/v1`"><authMode>$authMode</authMode>$(New-WmWifiEapXml -Eap $Eap -ServerNames $ServerNames -RootThumbprint $RootThumbprint -Login:($Eap -eq 'PEAP' -and $SignIn -eq 'login'))</OneX>"
        $useOneX = 'true'
    } else {
        $key = "<sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>$(ConvertTo-WmXmlText $Password)</keyMaterial></sharedKey>"
        $useOneX = 'false'
    }
    return @"
<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
<name>$name</name>
<SSIDConfig><SSID><hex>$hex</hex><name>$name</name></SSID><nonBroadcast>$nonBroadcast</nonBroadcast></SSIDConfig>
<connectionType>ESS</connectionType>
<connectionMode>$mode</connectionMode>
<MSM><security><authEncryption><authentication>$($s.Auth)</authentication><encryption>AES</encryption><useOneX>$useOneX</useOneX></authEncryption>$key</security></MSM>
</WLANProfile>
"@
}

# Adds the profile for all users (replacing one of that name), from a file in a folder only SYSTEM and the
# administrators read, removed after. Throws with netsh's words when Windows refuses it (no Wi-Fi adapter, say).
function Add-WmWifiProfile {
    param([Parameter(Mandatory = $true)][string]$Xml, [Parameter(Mandatory = $true)][string]$Folder)
    if (-not (Test-Path -LiteralPath $Folder -PathType Container)) {
        New-Item -ItemType Directory -Force -Path $Folder | Out-Null
        Set-WmExplicitAcl -Path $Folder   # lib\Common.ps1: SYSTEM and the administrators only
    }
    $file = Join-Path $Folder ('wifi-' + [guid]::NewGuid().ToString('N') + '.xml')
    try {
        [IO.File]::WriteAllText($file, $Xml, (New-Object Text.UTF8Encoding $false))
        $out = & netsh.exe wlan add profile "filename=$file" user=all 2>&1
        if ($LASTEXITCODE -ne 0) { throw "netsh wlan add profile: $((@($out) | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) -join ' ')" }
    } finally {
        Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
    }
}

# PEAP's login from secrets (v1.1, requirement 39b): the EAP user data of MSCHAPv2 inside PEAP, its user (DOMAIN\user
# or user@domain or user) and password escaped.
function New-WmWifiLoginXml {
    param([Parameter(Mandatory = $true)][string]$User, [Parameter(Mandatory = $true)][string]$Password)
    $domain, $name = '', $User
    if ($User -match '^([^\\]+)\\(.+)$') { $domain, $name = $Matches[1], $Matches[2] }
    $e = { param($t) [Security.SecurityElement]::Escape($t) }
    return '<EapHostUserCredentials xmlns="http://www.microsoft.com/provisioning/EapHostUserCredentials" xmlns:eapCommon="http://www.microsoft.com/provisioning/EapCommon" xmlns:baseEap="http://www.microsoft.com/provisioning/BaseEapMethodUserCredentials">' +
        '<EapMethod><eapCommon:Type>25</eapCommon:Type><eapCommon:AuthorId>0</eapCommon:AuthorId></EapMethod>' +
        '<Credentials xmlns:eapUser="http://www.microsoft.com/provisioning/EapUserPropertiesV1" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:baseEap="http://www.microsoft.com/provisioning/BaseEapUserPropertiesV1" xmlns:MsPeap="http://www.microsoft.com/provisioning/MsPeapUserPropertiesV1" xmlns:MsChapV2="http://www.microsoft.com/provisioning/MsChapV2UserPropertiesV1">' +
        '<baseEap:Eap><baseEap:Type>25</baseEap:Type><MsPeap:EapType><MsPeap:RoutingIdentity>' + (& $e $User) + '</MsPeap:RoutingIdentity>' +
        '<baseEap:Eap><baseEap:Type>26</baseEap:Type><MsChapV2:EapType><MsChapV2:Username>' + (& $e $name) + '</MsChapV2:Username>' +
        '<MsChapV2:Password>' + (& $e $Password) + '</MsChapV2:Password><MsChapV2:LogonDomain>' + (& $e $domain) + '</MsChapV2:LogonDomain>' +
        '</MsChapV2:EapType></baseEap:Eap></MsPeap:EapType></baseEap:Eap></Credentials></EapHostUserCredentials>'
}

# Sets the login for every user of the profile, on each Wi-Fi interface (WlanSetProfileEapXmlUserData with
# WLAN_SET_EAPHOST_DATA_ALL_USERS); throws with Windows' error when one refuses it.
function Set-WmWifiLogin {
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][string]$Xml)
    if (-not ('WmWlan' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class WmWlan {
    [DllImport("wlanapi.dll")] static extern uint WlanOpenHandle(uint version, IntPtr reserved, out uint negotiated, out IntPtr handle);
    [DllImport("wlanapi.dll")] static extern uint WlanCloseHandle(IntPtr handle, IntPtr reserved);
    [DllImport("wlanapi.dll")] static extern uint WlanEnumInterfaces(IntPtr handle, IntPtr reserved, out IntPtr list);
    [DllImport("wlanapi.dll")] static extern void WlanFreeMemory(IntPtr memory);
    [DllImport("wlanapi.dll", CharSet = CharSet.Unicode)]
    static extern uint WlanSetProfileEapXmlUserData(IntPtr handle, ref Guid iface, string profile, uint flags, string xml, IntPtr reserved);
    // The interfaces' count and, for each, Windows' error (0: set)
    public static uint[] SetForAllUsers(string profile, string xml) {
        uint version; IntPtr handle, list;
        uint e = WlanOpenHandle(2, IntPtr.Zero, out version, out handle);
        if (e != 0) { return new uint[] { e }; }
        try {
            e = WlanEnumInterfaces(handle, IntPtr.Zero, out list);
            if (e != 0) { return new uint[] { e }; }
            try {
                int count = Marshal.ReadInt32(list);
                uint[] result = new uint[count];
                for (int i = 0; i < count; i++) {
                    // WLAN_INTERFACE_INFO: a GUID, a 256-character description, a state (532 bytes), after 8 bytes of counts
                    IntPtr item = new IntPtr(list.ToInt64() + 8 + i * 532);
                    Guid g = (Guid)Marshal.PtrToStructure(item, typeof(Guid));
                    result[i] = WlanSetProfileEapXmlUserData(handle, ref g, profile, 1, xml, IntPtr.Zero);
                }
                return result;
            } finally { WlanFreeMemory(list); }
        } finally { WlanCloseHandle(handle, IntPtr.Zero); }
    }
}
'@
    }
    $r = [WmWlan]::SetForAllUsers($Name, $Xml)
    if (@($r).Count -eq 0) { throw 'no Wi-Fi interface to set the login on' }
    $bad = @($r | Where-Object { $_ -ne 0 })
    if ($bad.Count) { throw "Windows refused the login (error $($bad -join ', '))" }
}
