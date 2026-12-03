# Trials of stage 0

> The short trials of what could overturn the design of v1, before its stages are built
> ([Implementation plan](implementation.md#stage-0-trials)). Each says what was tried, how, and what it showed.

The code is on the branch of this document:

| Code | What it is | Kept for |
| --- | --- | --- |
| `verify/` | checks 3 to 5 of a statement's signature, and reading a key's COSE public key | stage 2a |
| `verify/softkey/` | a software FIDO2 authenticator, for tests only | the tests of every stage |
| `internal/certtag/` | the installer's tag (from Omaha's `certificate_tag`) | stage 3b (server) and 3a (agent) |
| `internal/tpmkey/` | the computer's key in the TPM, through NCrypt | stage 3a |
| `trials/` | `wmtrial` and the virtual machine script | removed once the stages take the code over |

## Trial 1: FIDO2 signatures from Go

**Tried:** checking a signature the way the agent will (checks 3 to 5 of
[Signed statements](architecture.md#signed-statements)), for ES256, EdDSA and RS256, against a software
authenticator that builds the authenticator data and the signature as a security key does. There is no real key yet.

**Showed:**

- A good signature passes for all three algorithms, also with the public key read from its COSE form, as a key gives
  it at registration.
- Each of these is refused, and the tests check the reason: another relying party, no touch, no PIN, a synced
  passkey (*backup eligible*, or *backed up* alone), attested data or extensions in a signature, a web page's
  origin, `crossOrigin: true`, a registration (`webauthn.create`) instead of a signature, an unknown member of the
  client data, a member twice, a member in other case, another statement's hash, a changed byte in the
  authenticator data or the signature, extra bytes after the authenticator data, and a signature with another
  algorithm than the one pinned for the key.
- A key's COSE form is accepted only as a real key writes it: one canonical CBOR encoding (no unknown labels, no
  byte string written as an array, shortest integers, no tags), P-256 on the curve, an Ed25519 key not of small
  order (with the identity point as the key, a fixed signature verifies on any message), and RSA of 2048 to 4096
  bits with exponent 65537.
- `encoding/json/v2` with `RejectUnknownMembers` refuses a member twice and a member in other case. The old
  `encoding/json` keeps the last of two members and binds `"SERIAL"` to `serial`, even with `DisallowUnknownFields`
  (checked with Go 1.27.4).

**Windows Hello, tried (2026-12-02):** on the test machine (Windows 11 Pro, its TPM swtpm's), a Windows Hello PIN
set up, `TestWindowsHello` (`sign/internal/fido/hello_windows_test.go`, run in the session at the screen, the PIN
typed on Windows' dialog through QEMU's keyboard) made a signing key as `wmanager-sign key` makes one: Windows'
dialog "save a passkey for wmanager-sign.invalid, on this device", then the PIN; the key *user present* and *user
verified*, not *backup eligible* (ES256, its COSE 77 bytes), so one `wmanager-sign` takes. It then signed a
statement's hash (the PIN again), and the signature checked as the agent checks it (`verify.CheckAssertion`); for
another hash it is refused.

**Still open:** the same with a real security key (libfido2 on Linux, and through Windows' dialog): that it signs
the client data hash we give it for the relying party `wmanager-sign.invalid`, and reports *user verified* and
*backup eligible* as expected. The code is in `sign/internal/fido` (stages 2b and 2c); the try waits for a security key.

## Trial 2: the tag in a signed exe

**Before the virtual machine, in CI** (`tests/ci/check-certtag.sh`): a Go exe signed by `osslsigncode` with a
leaf certificate under a CA, the chain written leaf first as a commercial certificate brings it, stays valid for
`osslsigncode verify` after a tag, a 30 kB tag, and the first tag again (the file doesn't grow). A first version
of `certtag`, which re-encoded the signature with `encoding/asn1` as Omaha does, would have broken this: DER sorts a
SET OF, so about half of all two-certificate chains were refused. It now keeps the signature's bytes and only
replaces its certificates, in their order. A fuzz test (`FuzzGetSet`) finds no input that crashes it.

**On Windows** (2026-11-28, first with a certificate written by `crypto/x509` under the example number 32473, then
again with the tag's OID of 2.25 from a UUID and the certificate written by hand, with the same results; Windows 11
Pro build 26300, a virtual machine with a TPM 2.0 from swtpm;
`trials/vm/stage0.ps1`): a Go exe signed with Authenticode by a self-signed certificate trusted on that machine.

| File | Signature, padding check off | Signature, `EnableCertPaddingCheck` on |
| --- | --- | --- |
| signed | Valid | Valid |
| tagged (a 50-byte tag) | Valid | Valid |
| tagged again (a 30 kB tag) | Valid | Valid |
| data appended after the signature (the old way, a control) | Valid | NotSigned |

- The tag keeps the signature valid with the padding check on, which refuses the old way: the check was really on.
- The tagged exe reads its own tag.
- **SmartScreen:** an exe marked as downloaded from the internet and opened from Explorer is blocked as an
  "unrecognized app", tagged or not, signed by the trusted self-signed certificate or unsigned alike. SmartScreen
  judges by reputation, which a self-signed certificate never has. So a self-signed release certificate (one of the
  three the release may use, as decided) means an installer checked with `wmanager-sign check-installer` or taken
  from GitHub. An installer copied from a USB drive carries no mark of the web and isn't checked by SmartScreen.
- `Import-Certificate` is refused for the Root store on this build (also as SYSTEM); `certutil -addstore` works.

## Trial 3: the computer's key in the TPM

On the same virtual machine (the TPM: `TPM-Version:2.0`, maker IBM, from swtpm), with `internal/tpmkey`:

| Run as | Provider | Made | Signed | Opened again | Deleted |
| --- | --- | --- | --- | --- | --- |
| an administrator (SSH) | Platform Crypto Provider (TPM) | 438 ms | 47 ms, verifies | the same key | yes |
| an administrator (SSH) | Software Key Storage Provider | 12 ms | 1 ms, verifies | the same key | yes |
| SYSTEM (a scheduled task, as the agent will run) | Platform Crypto Provider (TPM) | 224 ms | 49 ms, verifies | the same key | yes |
| SYSTEM | Software Key Storage Provider | 21 ms | 1 ms, verifies | the same key | yes |

- An ECDSA P-256 machine key in the TPM works for SYSTEM, which is how the agent runs: made once at enrollment,
  then about 50 ms a signature, fine for signing the agent's requests.
- The software provider is the fallback for a computer without a TPM (the key then stays on the disk, protected by
  Windows, not by a chip).
- CI's Windows runner tests the key's life with the software provider (`internal/tpmkey`); it has no TPM.

## Trial 4: Defender and Go exe files

On the same virtual machine, with real-time protection on and cloud protection (MAPS 2): Defender
(signatures 1.437.1.0, engine 1.1.25080.5) found no threat in the Go exe unsigned, signed or tagged, by a scan of
each file, and none ran into a detection. A single trial on one machine and one day: Defender's cloud verdicts
change, so the release's exe files are still to be signed (the release certificate, stage 3).

## Trial 5: the restart's notice (v1.1)

On the test machine (Windows 11 Pro, Polish, a person signed in at its screen), 2026-12-02: `TestNoticeTrial`
(`agent/internal/winagent/notice_trial_windows_test.go`, only with `WMANAGER_NOTICE_TRIAL=1`), run as SYSTEM as the
agent is, showed the payload's `Show-RestartNotice.ps1` through the agent's own code (the person's token, their
desktop, no console window) and took their choice as the agent takes it; the window answered through QEMU's tablet:

- shown in Polish, on top: the time left counting down, the text, "Możesz go odłożyć do sob. 5 gru, 12:47", and
  "Za 1 godz." (the default, focused), "Za 4 godz.", "W następnym oknie (czw. 3 gru, 12:47)", "Uruchom ponownie
  teraz";
- "Za 1 godz." gave the agent `1h`; the close button minimized it (its process went on), and it came back on top a
  minute before its time; with no choice it closed at its time, the agent's restart then;
- "Uruchom ponownie teraz" asked "Zamknąć programy i uruchomić ponownie teraz? Niezapisana praca przepadnie."
  ("Nie" the default); "Tak" gave the agent `now`;
- past the deadline (`WMANAGER_NOTICE_PAST=1`) only "Uruchom ponownie teraz" was left, with "Odkładano go już tak
  długo, jak można: nie da się go dalej odłożyć."

A mistake the trial found first: PowerShell's names ignore case, so a variable named as a parameter
(`$restartAt` and `[string]$RestartAt`) is the parameter, a string; the script failed before its window. Fixed (the
times' variables named otherwise), and its functions are in `tests/RestartNotice.Tests.ps1`. Not tried there: the
restart itself (`shutdown.exe /r /f`) and the agent's whole loop, which `TestRestarter` covers with a clock of its own.
After the review, a deadline passing while the notice is open was tried too: its postponing buttons went off and its
text became "Odkładano go już tak długo, jak można".

## Trial 6: installing Windows' updates (v1.1)

On the same test machine, 2026-12-02: `Install-WmWindowsUpdates` (`lib\WindowsUpdate.ps1`), run as SYSTEM from a
scheduled task as the payload runs, searched Windows Update online, accepted the licence, downloaded and installed
the update it was let choose for the trial (Defender's platform, KB4052623, 38 MB: the cumulative one is gigabytes),
said "installed", no restart needed, in 207 seconds. The first try found that PowerShell unrolls an empty COM
collection returned from a function to nothing (`New-WmUpdateCollection`): returned whole now. `Test-WmInWindow`
told a window over midnight as the agent does in Windows PowerShell 5.1.

## Trial 7: the Chocolatey packages in the inventory (v1.1)

On the same test machine, 2026-12-02, with Chocolatey 2.7.5 installed for it (and `jq`): `Get-WmInventory` in
Windows PowerShell 5.1 gave `packages` `{"chocolatey":"2.7.5","jq":"1.8.2"}` and no section's error; `choco list`
took 10 seconds, once a day. Without Chocolatey the section is an error, as meant.

## Trial 8: the target version of Windows (v1.1)

On the same test machine, 2026-12-02, the library's `windows-update` revision 2, run as an administrator:
with `TargetVersion = '24H2'` and no product it wrote `TargetReleaseVersion` 1, `TargetReleaseVersionInfo` 24H2
and `ProductVersion` Windows 11 (the machine's own, by its build) under the Windows Update policies, and said so; a
product named (Windows 10, 22H2) was written as named; run again without a version, the three values were gone;
`24h2` was refused (exit 1). Whether Windows then moves to a version named isn't tried (the machine has
the newest it is offered); Microsoft documents the policy as the way to stay on a version or skip one.

## Trial 9: the Wi-Fi item without a Wi-Fi card (v1.1)

On the same test machine, 2026-12-02, which has no Wi-Fi card: the library's `wifi` (WPA2-Personal, its password
from `WMANAGER_SECRET_WIFIPASSWORD`) in Windows PowerShell 5.1 loaded the payload's `lib\Common.ps1` and
`lib\Wifi.ps1`, made its folder for the profile's file with SYSTEM and the administrators only (the file removed
after), and failed with netsh's own words ("The Wireless AutoConfig Service (wlansvc) is not running."), exit 1,
recording nothing; removing a profile then said the service isn't running (tried again at the next run). The trial
with a Wi-Fi card (a USB one passed through to the machine) is the next.

## Trial 10: the profiles' records and cleanup (v1.1)

On the same test machine, 2026-12-02, with the Wi-Fi service stopped and a profile's file of Windows for an
interface the machine hasn't (as one unplugged): two scripts' records of one network; the cleanup with one script
gone let go of its record and kept the profile (the other script has it); with both gone it removed the profile's
file itself and the last record. A name is matched as it is (another case isn't the profile).

## Trial 11: Windows' own VPN connection (v1.1)

On the same test machine, 2026-12-02, the library's `vpn-windows` in Windows PowerShell 5.1 as the payload runs it:
IKEv2 with EAP added the connection for every user; L2TP with its pre-shared key from `WMANAGER_SECRET_VPNPSK`,
split tunnelling, a DNS suffix and two routes added it so (Windows listed L2tp, MsChapv2, the suffix and both
routes); run again with other routes, the connection was updated and its routes made those given (one removed, one
added); without the key's secret it refused (exit 1); the cleanup with its script gone removed the connection and its
record. No server was there: connecting isn't tried.

## Trial 12: a VPN connection updated (v1.1)

On the same test machine, 2026-12-02: `Set-WmVpnConnection` added an IKEv2 connection with a DNS suffix, then
updated it to SSTP with MSChapv2 and no suffix (`Set-VpnConnection` took the new protocol, and an empty suffix
cleared the old one); a connection without routes lists none (not a null); a name with a `|` is refused by Windows
("The format of the specified profile name is incorrect"), so the item refuses the characters a file's name can't
have; a record of such a name reads back whole (`Kind|Name|Source`, the name between the first and the last `|`).

## Trial 13: a WireGuard tunnel (v1.1)

On the same test machine, 2026-12-02, WireGuard 0.5 from Chocolatey: the library's `vpn-wireguard` without an
address for the computer made its key (in `state\wireguard`, SYSTEM and the administrators only), said its public key
and stopped (exit 1); with its address it wrote the tunnel's file and installed its service (running, the server
unreachable as meant); with other networks it rewrote the file and restarted the service; the inventory gave the
public key (`wireguard`); the cleanup uninstalled the service and removed the file, the key kept. The first try
found that `wireguard.exe`, a program with windows, isn't waited for by PowerShell (its exit code read too soon): it
is started and waited for, and its service looked at.

## Trial 14: an OpenVPN configuration (v1.1)

On the same test machine, 2026-12-02, OpenVPN 2.7.9 from Chocolatey: its MSI doesn't install the automatic service
(OpenVPNService, which runs `config-auto`), only the interactive one; `msiexec /i <its product> ADDLOCAL=OpenVPN.Service`
added it (disabled), which `vpn-openvpn` does when it isn't there. The item with Mode auto and a login from secrets
put the group's `.ovpn` in `config-auto` and the login's file in `state\openvpn`, both for SYSTEM and the
administrators only, its `auth-user-pass` naming that file, and set the service automatic and running; with Mode
user it moved the file to `config` (Users may read it, OpenVPN GUI lists it) and removed the login's file; the
cleanup removed the configuration. No server was there: connecting isn't tried.

## Trial 15: OpenVPN's review points (v1.1)

On the same test machine, 2026-12-02: Mode auto without a login refused an `.ovpn` asking one (exit 1); with one, the
file moved into `config-auto` kept its own ACL (SYSTEM and the administrators); the service disabled and stopped by
hand was made automatic and running again by the group scripts' repair (`Repair-WmProfiles`, logged); Mode user kept
the `.ovpn`'s own `auth-user-pass` (OpenVPN GUI asks the person) and took it out of `config-auto`; the cleanup
removed it.

## Trial 16: the Wi-Fi item with a Wi-Fi card (v1.1)

On the same test machine, 2026-12-03, a USB Wi-Fi card (TP-Link, 802.11ac) passed through to it (Windows had its
driver: nothing to install) and a WPA2-Personal access point: the library's `wifi` added the profile for every user
and recorded it; connected, the card had an address from the access point; run again with another password, the
profile was replaced (its key the new one); with the right one again it connected again. PEAP's login for every
user (`Set-WmWifiLogin`, `WlanSetProfileEapXmlUserData`) was taken by Windows on an Enterprise profile (no RADIUS
server: connecting with it isn't tried). The cleanup with the script gone removed the profile and its record and
the card disconnected. The profile, set to connect automatically, wasn't joined by Windows on its own while the
machine's wired network was connected: Windows' default (minimize simultaneous connections) doesn't start a new
automatic connection when one of a preferred kind (a cable) is there; with that policy off (`fMinimizeConnections`
0) it connected in 2 s. A laptop without a cable joins it; one on a cable joins it when unplugged.

## What the trials decide

- **The installer's tag** (the superfluous certificate) works with Windows' strict check: the plan stays.
- **The computer's key in the TPM**, for SYSTEM, through NCrypt: the plan stays; the software provider is the
  fallback without a TPM.
- **The release certificate:** SmartScreen blocks a downloaded installer without reputation, so the proposal (a
  publicly trusted certificate) stands; asked before stage 3.
- **Still open:** the FIDO2 trial with a real key (trial 1), once there is one.
