# Trials

> The short trials of what could overturn a design before it is built: those of v1 (stage 0, [Implementation
> plan](implementation.md#stage-0-trials)), of v1.1 (trials 5 to 16), of v2 (trials 17 to 21, 27 and 28,
> [v2](v2.md#trials-first)), of v1.2 (trials 22 to 26, [v1.2](v1.2.md#the-order-a-pull-request-or-more-each)), of v1.3
> (trials 29 to 42, [v1.3](v1.3.md#the-order-a-pull-request-or-more-each)), of v1.4 (trial 43,
> [v1.4](v1.4.md#the-order-a-pull-request-or-more-each)), of identity (trials 44 to 52,
> [Identity](identity.md#the-trials-planned)) and of v1.5 (trials 53 to 65, [v1.5](v1.5.md#trials-s1-to-s5)). Each
> says what was tried, how, and what it showed.

The code is on the branch of this document:

| Code | What it is | Kept for |
| --- | --- | --- |
| `verify/` | checks 3 to 5 of a statement's signature, and reading a key's COSE public key | stage 2a |
| `verify/softkey/` | a software FIDO2 authenticator, for tests only | the tests of every stage |
| `internal/certtag/` | the installer's tag (from Omaha's `certificate_tag`) | stage 3b (server) and 3a (agent) |
| `internal/tpmkey/` | the computer's key in the TPM, through NCrypt | stage 3a |
| `trials/` | `wmtrial`, v1.5's `wmactivity`, `wm2fa` and Credential Provider (`trials/cp`), the virtual machine script | removed once the stages take the code over |
| `tests/trials/v14-lan/` | trial 43's network: its router, devices and Go discovery | v1.4's parts and their tests |
| `tests/trials/identity/` | the identity trials' containers: the domain controller | the identity trials |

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

## Trial 17: the fork's build (v2, trial 1)

RustDesk 1.5.3 built from [wmanager-remote](https://github.com/lechup/wmanager-remote)'s branch `trial/build`,
2026-12-04, with RustDesk's own recipe (its removed workflows) in builds of ours:

- **Linux** (`wmanager/build/build-linux.sh`): an image of ours, pinned except Ubuntu's packages (Ubuntu 22.04 by
  digest, Rust 1.75.0 and Flutter 3.24.5 by checksum, vcpkg by commit; `apt-get` takes the archive's packages of the
  day), from the commit's own files. It gives a .deb of 27.6 MB (its program 89 files, 88.6 MB unpacked).
- **Windows** (`wmanager/build/build-windows.ps1`): GitHub's Windows runner, as Flutter builds Windows programs only
  on Windows. It gives 92 files, 82 MB.
- **CI** (`.github/workflows/wmanager-build.yml`) builds each platform twice on fresh runners and compares, in 30 to
  50 minutes. The repository's Actions are limited to GitHub's own and LLVM's installer, its token reads only.

**The same bytes:** the .deb built on this computer and on CI's two runners was the same, and the two Windows builds
on CI were the same, once four causes were fixed:

| Different because | Fixed by |
| --- | --- |
| `hbb_common` writes the build's local time into the program | the commit's time (`SOURCE_DATE_EPOCH`), a patch to `hbb_common` |
| MSVC puts times into each program | `/Brepro` through `CL` and `LINK` |
| `mozjpeg-sys` (JPEG for the camera, through `nokhwa`) takes its assembly files in the directory's order, which depends on the file system | a patch sorting them |
| `build.py` lists the .deb's `md5sums` in the directory's order | sorted |

On Windows the mozjpeg-sys patch is given LF line ends first (the checkout's are CRLF). Comparing the library's parts
(vcpkg's libraries, the archives crates build, the compiled crates) found mozjpeg-sys. Only builds of the same
commit can be compared: the commit's time goes into OpenSSL, mozjpeg and RustDesk.

**Not shown:**

- **A later rebuild of an old commit:** Ubuntu's packages in the image aren't pinned.
- **The Windows part rebuilt at the maintainer's:** the same bytes are shown between CI's runners only, on GitHub's
  `windows-2022` image, which isn't pinned; that would need Windows with the same Visual Studio.
- **The fork's own builds in a session:** trials 18, 19 and 21 used RustDesk's official packages, and CI ran only
  `--version`.

**Not built from source:**

- RustDesk's own Flutter engine for Windows, a prebuilt binary from its moving "main" release of 2024-12-01, which
  RustDesk's build takes unpinned. It is pinned here by its SHA-256.
- Amyuni's virtual display driver (`usbmmidd_v2`, which RustDesk's packages carry prebuilt) and RustDesk's printer
  driver, both left out. Trial 18's privacy mode needs the first (decided 2026-12-05: RustDesk's own open driver
  instead, [v2](v2.md#trials-first)).

`WindowInjection.dll` (privacy mode) is built from its source at RustDesk's commit.

## Trial 18: RustDesk's privacy mode on Windows (v2, trial 2)

On the test machine (Windows 11 Pro, build 26300, QEMU's basic display adapter), 2026-12-04, RustDesk 1.5.3's
official MSI installed as its service, a session from a Linux RustDesk 1.5.3 through trial 19's relay only:

- **Mode 1** (1.5.3's default on Windows 10 2004 and later: a window excluded from capture, injected through
  `WindowInjection.dll`) failed every time on this machine ("Expected privacy windows to cover 1 monitors, covered
  0"). It is to be tried on real hardware; the basic display adapter is suspected.
- **Mode 2** (a virtual display through Amyuni's `usbmmidd_v2` driver, which the official package carries and
  installs) worked:
  - the computer's own screen went black while the technician saw and used the desktop;
  - the person's keyboard and mouse were blocked on the desktop;
  - the screen stayed black on the lock and sign-in screens.
- **Its first switch of displays** dropped the session ("Timeout"). No session went through for about 7 minutes, and
  two more tries dropped before one held.
- **Not as the design wants:**
  - **Nothing says who is connected:** while privacy mode is on, the black screen shows no message, no name, no time.
  - **The person's keys reach the sign-in screen** and the Ctrl+Alt+Del screen: typed letters went into the password
    box unseen.
  - **Ctrl+Alt+Del is no way out:** Windows' security screen opened on the technician's display, the person's stayed
    black. **Ctrl+P** at the computer ended privacy mode, the session going on, but nothing on the black screen tells
    the person that Ctrl+P is the way out.
  - RustDesk's connection window, with privacy mode off, shows who and since when; the person can minimize it, and
    closing it ends the session.
- **Also seen:**
  - On the loaded machine, sessions dropped at their start ("Failed to connect to connection manager"), the viewer
    trying again, until RustDesk's connection window process was up.
  - Installed before its settings were written, the service sent its id, uuid and public key once to RustDesk's
    public server (which answered `UUID_MISMATCH`), as in trial 21.

## Trial 19: an ID server and relay in Go (v2, trial 3)

On this computer, 2026-12-04: an ID server and relay written in Go for the trial (967 lines, on RustDesk's
`rendezvous.proto`; since 2026-12-05 in branch `trial/go-relay`, `tools/trials/relay`, under AGPL-3.0) carried
sessions between two unmodified RustDesk 1.5.3 clients (its official .deb, Xvfb, a Docker network without internet
access), every byte through the relay (9 MB in 2 minutes, the desktop shown, input working, end-to-end encryption
on), none directly:

- **Registration:**
  - The computer's part tests its NAT (21116, 21115) and registers its id, a uuid and its public key (`RegisterPk`):
    over UDP in plain by default, or over TCP after the server's signed key exchange (`disable-udp`).
  - It also calls an API on 21114 (system information, heartbeats, connections) and tolerates its absence.
- **A session:** the viewer asks over TCP. The server sends the computer `RequestRelay` with `secure` set (without
  it the session isn't encrypted end to end), and the viewer `RelayResponse` with the computer's key signed by the
  server (`IdPk`); both join the relay by uuid.
- **Refused:**
  - a viewer with a wrong server key ("Key mismatch");
  - a computer offline;
  - a computer with a wrong key, which doesn't register.
  - With a server that doesn't check, a wrong key makes the viewer offer "Continue anyway" **without encryption**: for
    the fork to remove.
- **Where a signed registration fits:** `RegisterPk` is what binds an id to a key. RustDesk 1.5.3 already lets the
  ID server refuse a computer not deployed (`--deploy` posts its id, uuid and key to the API with a token), so the
  agent can register the computer's key in its own signed request, the client unchanged. The relay must pair only
  uuids the ID server has just given.
- **Not wanted:**
  - the viewer prints the arguments it is started with, so a password given with `--connect` lands in its log; the
    session's password must not go on a command line;
  - the computer's part still listens for LAN discovery on UDP 21119 with discovery off;
  - TCP hole punching stays allowed in the client: "always relay" holds because the server never gives an address.
    For the fork to cut.

## Trial 20: a TOTP secret sealed by the TPM (v2, trial 4)

On the test machine (Windows 11 Pro, swtpm), 2026-12-04, `tools/trials/tpmseal` (branch `trial/totp-tpm`):

- **The key:** an RSA-2048 machine key made in the TPM (Microsoft Platform Crypto Provider), not exportable, its
  access list SYSTEM's only.
- **Sealing:** a random 20-byte TOTP secret encrypted to that key (OAEP, SHA-256) into a file; read back only by the
  TPM's decryption.
- **Who reads it:**
  - SYSTEM (a scheduled task) sealed it and read it back, also after a restart, the TOTP code computed from it;
  - the elevated administrator was refused the key (`NTE_PERM`), and its file in `PCPKSP` too;
  - exporting the private key was refused.

The way stands for 43c. An administrator can still run as SYSTEM: the TPM keeps the secret from a copied disk and
from the person, not from the computer's administrators.

## Trial 21: RustDesk on a Linux computer (v2, trial 6)

On a test machine of its own, 2026-12-04 (Ubuntu 24.04 LTS, GNOME 46 and GDM, QEMU, made from Ubuntu's cloud image
by a script kept outside the repository for now), RustDesk 1.5.3's official .deb as its service, sessions from a
Linux RustDesk 1.5.3 through trial 19's relay only:

- **How RustDesk runs there:**
  - The service runs as root (`--service`) and starts `--server` as the user of the active graphical session (as
    `gdm` at an Xorg greeter); the connection window (`--cm`) comes with a session.
  - Its settings, with its key pair and the password's hash, are copied into the served account's home.
- **X11** (GDM with `WaylandEnable=false`): sessions with nobody at the computer, no question asked, input working.
  - RustDesk's connection window shows, but RustDesk minimizes it after 3 s.
  - The lock screen is seen and used.
- **Wayland** (Ubuntu's default):
  - The first session asks the person through GNOME's screen-sharing portal ("Share Screen", "Remember this
    selection"). Unanswered, it fails after 3 minutes.
  - Once answered, RustDesk keeps the portal's restore token in the account's settings, and later sessions start with
    no question: after a disconnect, a restart, a sign-out and back.
  - Input goes through uinput from the root service. GNOME shows its sharing indicator.
  - The person's "stop" on the indicator freezes the picture, but control goes on.
- **The sign-in screen:**
  - **Under Xorg:** seen and used. Signing in from the viewer works, and the session follows into the desktop after
    about 10 s.
  - **Ubuntu's default Wayland greeter:** refused ("Login screen using Wayland is not supported").
  - **RustDesk's other official package for 1.5.3** (`rustdesk-unattended-wayland`, capture through DRM/KMS in the
    root service) reached the Wayland greeter and Wayland sessions with no question and no sharing indicator.
- **Privacy mode:** not offered on Linux, as the design expected.
- **Outside the company's server, in RustDesk as it is:**
  - It registered once with RustDesk's public server when installed before its settings were written (written first,
    it didn't; the kept logs show it on Windows, trial 18).
  - Every start asks public STUN servers about IPv6.
  - It listens for LAN discovery with discovery off.
  - All three are for the fork to cut.
- **The signed-in user can read RustDesk's key pair and the password's hash.** The service copies them into the
  account's own settings, and per RustDesk's source the hash is encrypted with a key from `/etc/machine-id`, which
  every user can read. How 42g keeps the session's password and the key from the account was open; decided
  2026-12-05 ([v2](v2.md#trials-first)): in the root service only, built in 42g.

## Trial 22: BitLocker turned on, its keys and their change (v1.2)

On the test machine (Windows 11 Pro, build 26300, Polish, swtpm, Secure Boot), 2026-12-05, from PowerShell as an
administrator and WMI's `Win32_EncryptableVolume`, as the agent and the `bitlocker` item would:

- **Windows had encrypted the drive by itself:** device encryption, never set up by anyone (a local account), XTS-AES
  128, 85% done, protection off and no protector at all (its key in the clear on the drive, "waiting for
  activation"). So the case "encrypted before with another method" is a fresh Windows 11 24H2 and later, not only an
  older laptop: the item meets it on most computers.
- **Changing it to XTS-AES 256:** `Disable-BitLocker` decrypted 28 GB of used space in about 10 minutes; a recovery
  password **added to the decrypted drive** stays there with protection off (WMI reads it), so the key can reach the
  server before anything is encrypted; then `Enable-BitLocker -EncryptionMethod XtsAes256 -UsedSpaceOnly
  -TpmProtector -SkipHardwareTest` kept it, added the TPM, asked for no restart, and encrypted in about 17 minutes.
  **Protection shows off until the encryption ends**, then on.
- **Restarts** with the TPM only go on unattended, to Windows' sign-in.
- **The key change** (`bitlocker-new-key`): a new recovery password added and the older removed, by their ids,
  also during the encryption.
- **An external key** (a `.bek` file on a stick) is refused on the system drive by `Add-BitLockerKeyProtector`
  ("value out of range") but added by `manage-bde -protectors -add C: -rk`: such copies exist, and the lock removes
  them (trial 23).

## Trial 23: the lost computer's lock (v1.2)

On the same machine, the lock's order from [v1.2](v1.2.md#30-a-lost-computer), after the message set as Group
Policy does (`RecoveryKeyMessageSource` 2 and `RecoveryKeyMessage` under `HKLM\SOFTWARE\Policies\Microsoft\FVE`), a
second recovery password and an external key there as the copies:

- **The order works:** a new recovery password added, the other one and the external key removed, then
  `manage-bde -forcerecovery C:` (exit code 0) removed the TPM protector: "only a recovery password or recovery key
  can unlock volume C:". Protection stayed on.
- **The recovery screen** after the restart showed the new key's id, and under it the message, with Polish
  (`Zażółć gęślą jaźń ŁÓŚ`) and Romanian (`ăâîșț ĂÂÎȘȚ`) letters drawn right. No hint where a copy is, as there is
  none left.
- **The recovery screen turns the computer off** after about a minute without a key pressed (each key starts the
  minute again). Good for a lost laptop's battery; whoever types the key starts within that minute.
- **The 48 digits and Enter** start Windows (the screen adds the dashes). Windows doesn't put the TPM protector
  back: the next start asks again. A second `-forcerecovery` then changes nothing and ends with exit code 0, so the
  agent can repeat it at each start.
- **Found:** the TPM protector added back and the recovery password changed: the next restart is unattended again.
- **Suspended BitLocker** (`Suspend-BitLocker -RebootCount 0`, as a firmware update does): `-forcerecovery` is
  **refused** ("BitLocker protection must be turned on to force a recovery", exit code -1), the TPM protector stays
  and Windows starts as before. The agent resumes protection first, as designed, and checks the exit code.

## Trial 24: Windows' MDM wipe (v1.2)

On the same machine, `MDM_RemoteWipe.doWipeProtectedMethod` through WMI (`root\cimv2\mdm\dmmap`), called as SYSTEM
from a scheduled task, without Intune or any enrolment, after the wipe's order from v1.2 (the recovery passwords
removed, the TPM protector left):

- **It works:** Windows restarted about 30 seconds after the call, into its recovery environment, which opened the
  drive with the TPM alone; "resetting this PC" ran (about 90 minutes on the loaded host for the 80 GB drive, as the
  protected wipe cleans it), then Windows was set up again, up to the first screen of its setup (the country).
- **BitLocker wasn't suspended** before the restart (polled every 6 seconds up to it): until the reset reformats
  the drive only that computer's TPM opens it. After it the system partition is plain NTFS: BitLocker off, nothing
  of the old Windows (the agent gone with it).
- **It asks to clear the TPM:** after the reset, before Windows' setup, the firmware asked "A configuration change
  was requested to clear this computer's TPM ... Press F12 to clear the TPM, Press ESC to reject" and waited (more
  than 3 minutes, on OVMF) for a person. F12 went on (Esc wasn't tried); computers' own firmware may ask the same.
- **Without the recovery environment** (`reagentc /disable`) the call fails after 17 seconds ("a general error"),
  and nothing changes: the agent sees the error and takes the fallback (trial 23 showed a drive with only an unknown
  recovery password stops at the recovery screen). `reagentc /enable` put the environment back on this machine, so
  the agent tries that first.
- **Without BitLocker** (the drive decrypted): `-forcerecovery` is refused ("no recovery methods exist", as it is
  whenever the drive has no recovery password), and the MDM wipe starts the reset as with it (seen up to 8%).

## Trial 25: Windows Home (v1.2)

On the second test machine (Windows 11 Home, build 26300, `EditionID` Core, swtpm), 2026-12-06:

- **Device encryption** was on by itself, as on Pro: XTS-AES 128, the used space encrypted, protection off, no
  protector.
- **Its keys can be made:** a recovery password added, then the TPM protector, then `Resume-BitLocker`: protection
  on. Home can't turn BitLocker on, but it can give device encryption a key the server holds and switch its
  protection on.
- **No lock:** `-forcerecovery` fails ("This version of Windows doesn't support this feature of BitLocker", error
  `0x8031005A`), and so does removing the TPM protector by PowerShell or WMI: Windows still starts by itself.
- **The MDM wipe works on Home:** `MDM_RemoteWipe` is there with all its methods, and `doWipeProtectedMethod`
  started "resetting this PC" (seen up to 11%), although Microsoft's documentation lists the wipe for Pro,
  Enterprise and Education only.

## Trial 26: security events (v1.2)

On the first test machine (Windows 11 Pro), Windows' audit as it comes (no policy set), 2026-12-05:

- **Logged without changing the audit:** Logon (success and failure), Security Group Management and User Account
  Management (success). The audit's subcategories have translated names: `auditpol` by their GUIDs.
- **A change of the local Administrators:** 4732 and 4733 with the group's SID `S-1-5-32-544` (its name translated,
  "Administratorzy"), the member's SID (its name `-` for a local account) and who did it.
- **Failed sign-ins (4625):** the account, the kind of sign-in (2 at the screen, 3 over the network, 8 for OpenSSH's
  passwords), the reason (`0xc000006a` a wrong password, `0xc0000064` no such account) and the process. **A wrong
  Windows Hello PIN** at the lock screen is a 4625 too (kind 2, as a wrong password), with
  `HelloForBusiness/Operational` 7001 beside it. The address is empty for local and OpenSSH sign-ins (OpenSSH's own
  log, `OpenSSH/Operational`, has it).
- **A new service (7045** in the System log): its name, program and account; its kind and start are translated text.
- **A USB drive:** `Microsoft-Windows-Partition/Diagnostic` 1006, on by default: bus 7 (USB), maker, model, serial,
  size, and the device's id (`USB\VID_…&PID_…\serial`); taken out, another 1006 with size 0.
- **The Security log** holds 20 MB, overwritten in a circle; every SSH session adds 4648s, noise to leave out.

## Trial 27: RustDeskIddDriver built from its source (v2, trial 7)

On CI and the test machine (Windows 11 Pro, build 26300, Secure Boot on), 2026-12-06, the fork's branch
`trial/idd` (lechup/wmanager-remote, `147267c80` and `0210f93fe`):

- **The build:** RustDeskIddDriver at `1eac3d2`, with the WDK 10.0.26100 on GitHub's Windows runner; it needs the
  64-bit MSBuild (the 32-bit one fails on `x86\InfVerif.dll`, which is also why the driver's own CI fails). Two
  builds gave the same unsigned files (`.dll`, `.inf`, license); the catalog and the signatures carry a time.
- **Signing:** a throwaway self-signed certificate, made in the job, its key never leaving it. On the test machine
  with Secure Boot on, that certificate in the machine's Root and TrustedPublisher stores was enough: `pnputil`
  added the package with no prompt, and the device ("RustDeskIddDriver Device") ran. No test signing, no Microsoft
  signature: it is a user-mode driver.
- **A fix in the fork:** with `IDD_IMPL` switched to RustDesk's driver, privacy mode 2 first failed ("create_device
  method not found"): RustDesk's release build limits the DLL search to System32 and added directories, not the
  program's own, and opened `dylib_virtual_display.dll` by its bare name (error 126). Upstream never reaches that path,
  as its packages use Amyuni's driver. Opened by its full path, it works (`0210f93fe`).
- **Privacy mode 2 on it:** the computer's screen black, the technician seeing and using the desktop; in the one
  session tried, it held through the first switch of displays, which dropped sessions with Amyuni's driver (trial 18,
  where it came and went).
- **Ctrl+P at the lock screen** (privacy mode on, Windows locked): privacy mode ended ("Peer exit"), the lock screen
  showed at the computer and the technician's, the session going on.
- **The sign-in screen after a sign-out:** signing out ended the session, which the viewer opened again by itself
  without privacy mode, and privacy mode 2 couldn't be turned on there ("Failed ChangeDisplaySettingsEx", -1, on the
  test machine's basic display adapter). So there the person at the computer saw what the technician did. (Trial
  18's black sign-in screen was the locked session's.)
- **Also seen:** installed before its settings, the service asked RustDesk's public server first (as in trials 18
  and 21); `--silent-install` over an installed copy left no service (`--install-service` made it again); the
  connection window started minimized in these sessions, with either engine (trial 28).

## Trial 28: Flutter's own engine (v2, trial 8)

On the same machine, 2026-12-06, the fork's branch `trial/flutter-engine` (`ee0ad93d4`): the Windows build with
Flutter's own 3.24.5 engine instead of RustDesk's (whose one change, `ClearCurrent()` to `MakeCurrent()` in
`flutter_windows_engine.cc`, works around a crash on closing windows of `desktop_multi_window`, flutter/flutter#155685,
still open):

- **As the viewer**, to a Linux RustDesk through trial 19's relay: sessions and file transfer windows work. 40
  times a session window opened into the running main window and closed (Alt+F4), every other time with a file
  transfer window opened after it and closed while the session window was open (60 windows in all): the main
  process lived on, no crash in the Application log (event 1000).
- **As the computer's part:** five sessions in (six connections), no crash.
- **What it doesn't show:** the test machine has no GPU (Microsoft's basic display adapter), where the crash RustDesk
  patched may not happen, and RustDesk's engine wasn't put through the same cycles there. The engine is to be
  checked on a computer with a GPU before RustDesk's is dropped.

## Trial 29: an employee's account without a password (v1.3)

On the first test machine (Windows 11 Pro, a workgroup, its password policy as it comes), as SYSTEM, 2026-12-09:

- **`New-LocalUser -NoPassword`** makes the account with an empty password that has expired and "password not
  required" (`UserFlags` 0x800221): a sign-in with the empty password is told to change it (1907).
- **"Password required" can't be set once the minimum length is above 0:** clearing the flag (ADSI's `UserFlags`, or
  `net user /passwordreq:yes`) is refused ("the password doesn't meet the policy", 2245) while the empty password is
  shorter. So the order is: the account, the flag cleared, then the minimum length raised (`net accounts /minpwlen:12`,
  read back). With the length already raised, `net user <name> "" /add` makes no account at all.
- **`net user` on such an account changed it:** after `net user /passwordreq:yes /logonpasswordchg:yes` and later
  `net user /comment` calls, the account's expiry was gone and the empty password refused as a wrong one (1326):
  the job uses `New-LocalUser`, ADSI and `Set-LocalUser` only. `net user /comment` writes another field than the
  account's description that `Get-LocalUser` reads.
- **The description holds 48 characters** (`Set-LocalUser` refuses 49): the mark `wmanager:e:` and 32 hex digits (43)
  fits.
- **At the console** (the sign-in screen asking for a name, `dontdisplaylastusername`): the account with the empty
  password is told "the user's password must be changed before signing in"; an empty new password is refused ("it
  doesn't meet the machine's requirements of length, complexity or history"), a 14-character one taken, then
  Windows set the profile up and showed the desktop. An account still marked "password not required" had its empty
  new password refused the same way: the minimum length alone keeps it from staying empty, and clearing the flag is
  a second guard. The account's flags after: 0x201 (no longer expired), so the inventory tells an account that still
  has to change its password by the expiry flag (`UserFlags` 0x800000).
- **Off the console:** the empty password refused for a network sign-in (`LimitBlankPasswordUse` on as it comes).
- **A full name with Polish letters** in a UTF-8 script without a BOM came out garbled ("DziewiÄ…ty"): Windows
  PowerShell 5.1 reads such a file as the ANSI code page. The values reach the job's script as environment variables.

## Trial 30: a leaver's profile copied (v1.3)

On the same machine, the employee's account of trial 29 signed in once (its profile made by Windows), a plain file
and one encrypted by EFS written in its session, a share on the machine itself (`\\127.0.0.1\leavers`, its own
login with the right to change, as the company's would be), `robocopy` as SYSTEM after `net use` with that login:

- **While the employee is signed in:** the registry's files (`ntuser.dat` and its logs) are refused, in use (error
  32), the rest is copied: the job signs the account out first.
- **Signed out, the account disabled:** a new profile holds 981 MB in 4621 files, most in `AppData\Local` (OneDrive's
  program, installed for each user, and Edge's): 8.5 minutes on the loaded test host in backup mode (`/B`). The
  restartable mode (`/ZB`) was much slower on the many small files, and a copy cut short goes on file by file
  anyway: of a copy stopped before, 1794 files were skipped as there already.
- **31 files failed:** the apps' aliases in `AppData\Local\Microsoft\WindowsApps` (error 1920), which no copy can
  read: left out, with `AppData\Local\Temp` and OneDrive's program.
- **The EFS file came out empty:** with `/EFSRAW` to the share, `robocopy` wrote it with 0 bytes and reported no
  error (on the share's own NTFS, through SMB). Without it SYSTEM can't read such a file. The job leaves the encrypted
  files out (`/XA:E`) and lists them in its output: they stay in the profile on the computer's disk.
- **OneDrive's files kept only in the cloud** weren't tried: the test machine has no Microsoft account. They are left
  out by their attribute (`/XA:O`) and stay in the company's Microsoft 365.

## Trial 31: Defender's detections (v1.3)

On the first test machine (Windows 11 Pro, Defender's real-time protection on, signatures 1.465.20.0), the EICAR test
file written by PowerShell, 2026-12-09:

- **1116** (detected) at once, in `Microsoft-Windows-Windows Defender/Operational`: the threat's name
  (`Virus:DOS/EICAR_Test_File`) and id, its severity (id 5), category (id 42), the source (3, real-time protection),
  the process, the user (`computer\account`), the path (`file:_C:\...`), the action (9, none yet), the signatures'
  and engine's versions.
- **1117** (action taken) 53 seconds later: action 2, quarantine, status 3; the file gone.
- **The names are translated** (severity "Poważny", category "Wirus", action "Kwarantanna"): the agent sends the ids,
  and the server names them.

## Trial 32: deleting a company's logs in Loki (v1.3)

Loki 3.3.2 with the kit's configuration, `deletion_mode: filter-and-delete` for every tenant and a runtime override
for the audit heads' tenant (`deletion_mode: disabled`, `retention_period: 0s`), 2026-12-09:

- **A company's tenant:** a delete request (`POST /loki/api/v1/delete` with the tenant's `X-Scope-OrgID`, a selector
  and a time range) taken (204), `processed` once its cancel period (set to a minute for the trial) passed: the line
  in the range gone, the newer one kept.
- **The heads' tenant:** refused, 403 "deletion is not available for this tenant"; both its lines kept.
- **A tenant's own retention** (`retention_period: 0s` for the heads' tenant, a day for the others in the trial):
  not seen at work within 20 minutes, as Loki applies retention when it compacts an index it has uploaded; to be
  watched in 26a's test over a day. Loki took the override (its deletion one worked from the same file).
- **A query to the heads' tenant** logs Loki's warning "deletion is not available for this tenant" each time
  (`GetCacheGenNumbers`), as Grafana's reading of the heads will: noise to leave be.

## Trial 33: a Windows reset from a single job (v1.3)

On the first test machine (Windows 11 Pro, device encryption still encrypting as it comes: XTS-AES 128, no
protector), `MDM_RemoteWipe.doWipeMethod` through WMI as SYSTEM from a scheduled task, without a lost mark, 2026-12-09:

- **It works:** the call returned 0 after 23 seconds; Windows restarted into "resetting this PC" (24 % after 8
  minutes, 98 % after 32), installed itself again and showed the first screen of its setup (the country) about 50
  minutes after the call, on the loaded host: faster than the protected wipe of trial 24, which cleans the drive.
- **No question about the TPM** this time, unlike trial 24's protected wipe on a drive BitLocker protected.
- **Windows' setup after it** asked for the country and the keyboard, looked for updates, then went to the sign-in
  of an organisation's Windows Autopilot ("set up for work or school", with that organisation's page): the test
  machine's hardware identity, QEMU's defaults, matched a registration of another organisation's. Nothing was typed
  there. On a company's own computer that is what Autopilot does when the company registered it; one that isn't
  asks as Windows' setup always does (Home for a Microsoft account, Pro offers a local one through its sign-in
  options), and the person at the console makes the account and installs wmanager. The test machines are to get a
  hardware identity of their own (SMBIOS serial and UUID, the network card's address) before the next reset.
- **Not checked:** that the old recovery password opens nothing after the reset, as the drive had no protector to
  begin with; and Windows Home, whose protected wipe trial 25 showed.

## Trial 34: Loki's retention and the audit heads (v1.3, 26a)

The kit's Loki of 26a (3.3.2: `loki.yaml` with `deletion_mode: filter-and-delete`, `loki-overrides.yaml` for the
heads' tenant, `-config.expand-env` with `WMANAGER_LOKI_KEEP=1d`), its compactor's and ingester's intervals shortened
to minutes so as not to wait hours, 2026-12-10. Lines 3 days and 2 hours old, pushed into three tenants and flushed:

- **Loki's own retention** (a day) deleted the 3-day line of a tenant without requests about 32 minutes after the
  push, and kept its 2-hour line: lines older than the period are deleted by Loki whatever their day's index, so
  waiting a day wasn't needed.
- **The heads' tenant** (`retention_period: 0s`, `deletion_mode: disabled`) kept its 3-day lines, of both pushes, through
  the 53 minutes watched, after the retention had deleted the other tenant's line too; its delete request was refused, 403 "deletion is not available for this tenant".
- **A company's delete request** as the server makes it (`{computer=~".+"}`, from 5 days ago to 3 hours ago) was taken
  (204) and hid its old line from queries at once, its 2-hour line kept; `processed` once the cancel period passed.
- **A request starting at the epoch's first seconds** (`start=1`) is refused as no time at all (400): the kit's CI
  check of the heads' refusal had passed on that 400; it now asks for a real range and wants the 403.

## Trial 35: the syslog receivers in SIEMs (v1.3, 21c)

The server's own sending (`TestSamples` with `WMANAGER_SIEM_ADDRESS`: a message of each type, CEF and JSON, over TLS
with a client certificate the server made) and its messages, against SIEMs' receivers in containers, one at a time,
2026-12-12:

- **rsyslog** 8.2404 (GnuTLS, `imtcp`, `x509/certvalid`, the client certificate in its CA file) took all 14 messages,
  the RFC 5425 framing and the RFC 5424 header split as sent (`RSYSLOG_SyslogProtocol23Format` gave them back
  unchanged). OpenSSL 3 (`openssl verify -purpose sslclient`) takes the self-signed client certificate as its own
  anchor too.
- **A client certificate rsyslog doesn't trust** was refused by closing the connection after the handshake, with no
  TLS alert: the sender took the turn for sent, and nothing came. Changed: the connection is read a moment before the
  events are written (first a second; after the review the connection's own time and 0.1 s, which rsyslog's refusal
  met too), and its end there is a refusal ("the receiver ended the connection after the handshake: does it take the
  client certificate?"), which the next run showed. Filebeat refused one with an alert (`unknown certificate
  authority`), seen the same way; a receiver's
  certificate from a CA not given is refused by the sender (`certificate signed by unknown authority`).
- **Filebeat** 8.15.3, its TCP input over TLS with `client_authentication: required` and `framing: rfc6587`, then
  `syslog` (rfc5424), `decode_cef` and `decode_json_fields`: all 14 messages, the header in `log.syslog.*` (facility
  local0, the severities sent, `appname`, `msgid`, `hostname`), every CEF line decoded without an error (the ECS
  fields `event.code` the class, `event.action`, `event.outcome`, `event.start`, `observer.*`, `destination.domain`,
  `source.user.name`, the rest in `cef.extensions.*`), every JSON one in `wmanager.*`.
- **Wazuh** 4.9.2 (`wazuh-logtest`) decoded neither form itself: its pre-decoding takes no RFC 5424 header nor
  rsyslog's file lines with an ISO time and no colon after the program, and it has no CEF decoder; it takes no syslog
  over TLS either. So `docs/siem/wazuh/` has decoders (PCRE2: the JSON by Wazuh's JSON decoder, CEF's header and each
  key) and rules: all 28 lines (the raw messages and rsyslog's file lines, CEF and JSON) were decoded and met their
  rule, the levels as `docs/siem.md` says.
- **Not run:** Microsoft Sentinel (a cloud service): each CEF key is held by a unit test to Microsoft's
  CommonSecurityLog mapping. Splunk has no CEF mapping of its own published, so it got a trial of its own (36).

## Trial 36: the syslog receivers in Splunk (v1.3, 21c)

Splunk Enterprise 9.3.2 in a container (its trial licence, accepted at the maintainer's request), 2026-12-12, given
the messages of trial 35 as files: rsyslog's lines (`RSYSLOG_FileFormat`) and the RFC 5424 messages as sent, CEF and
JSON, each read with the sourcetype of its format from the add-on `docs/siem/splunk/TA-wmanager`:

- **Splunk's TCP input** wasn't used: it breaks a stream into events by a pattern, and RFC 5425's frames have no line
  break between them, so a message ending in digits (`start=...`) would lose them to the next one's length. rsyslog in
  front, as for Wazuh.
- **All 28 lines** were indexed with the event's time, the syslog header cut by `SEDCMD` (in both forms), and each
  sourcetype's fields found: the JSON's by its paths, CEF's header and every key with its whole value, and the CIM's
  aliases (`dest`, `dvc`, `user`, `vendor_product`, `signature`).
- **Found on the way:** an app's search-time fields are its own unless its `metadata/default.meta` exports them
  (`export = system`): without it only the index-time part worked, and Splunk's automatic pairs cut CEF's values at
  their first space (`msg=C:`), so the add-on exports them and turns the automatic pairs off for `wmanager:cef`. The
  container's start chowns `/opt/splunk`, so the add-on is copied in, not mounted.

## Trial 37: the OpenTelemetry receivers (v1.3, 21d)

The server's own sending (`TestSamples` with `WMANAGER_SIEM_OTLP`: a record of each type, with an `Authorization`
header), 2026-12-12, against OTLP's receivers in containers, one at a time:

- **OpenTelemetry's Collector** 0.115.1, its `otlp` receiver over HTTPS with `client_ca_file` (the client certificate
  of trial 35) and the `debug` exporter: all 7 records, decoded as sent (the resource's `service.name`, `host.name`
  and company, the scope `wmanager` 1, each record's time, `WARN` 13 or `INFO` 9, its data a map, `event.name` and the
  event's type, kind and number as attributes, a `gap`'s numbers as ints). A client certificate it doesn't know was
  refused with a TLS alert (`certificate required`), shown as the client certificate's refusal.
- **Loki** 3.3.2, its own OTLP endpoint (`/otlp/v1/logs`): all 7, the body as the line (JSON, read by `| json`),
  `service_name` the stream's label, the attributes structured metadata (`wmanager_event_type="gap"` found its
  one), the level detected from the severity. A record hours older than the newest of its stream is refused, and one
  older than `query_ingesters_within` (3 hours) isn't shown until it reaches the store: Loki's own rules, so the trial's
  records had the time of their sending.

## Trial 38: the fields of Defender's detections (v1.3, 21e)

On the first test machine (Windows 11 Pro from its clean state, Defender's real-time protection on, signatures
1.437.1.0), the EICAR test file written by PowerShell again, 2026-12-12, to read the fields' names trial 31 hadn't kept:

- **1116 and 1117** came at once, of the provider `Microsoft-Windows-Windows Defender`, their `EventData` named with
  spaces: `Threat Name`, `Threat ID`, `Severity ID`, `Category ID`, `Source ID`, `Process Name`, `Detection User`,
  `Path` (`file:_C:\wmtrial\eicar.com`), `Action ID` (9 found, 2 quarantined), `Status Code` (1, 3), `Detection ID`
  (the same GUID in both), `Error Code`, and each id's name in Windows' language (`Severity Name` "Poważny", `Action
  Name` "Kwarantanna"). The agent sends the ids, the server names them (`tests/Events.Tests.ps1` holds these fields).
- **`events.ps1` itself**, run there against another EICAR file, read the detection's 1116 and 1117 (51 seconds
  apart) as `threat` events with every field, the same `detection` in both, its bookmark past them, nothing lost.

## Trial 39: the claims of Keycloak and Authentik (v1.3, before 20a)

Keycloak 26.0.7 (`start-dev`) and Authentik 2024.12.3 (with its PostgreSQL and Redis) in containers, one after the
other, 2026-12-12: a realm or a provider of their own with a confidential OIDC client, a group `wm-admins` and a user
in it, each sign-in done as a browser does it (Keycloak's forms; Authentik's flow executor, as its interface drives
it), the code exchanged and the ID token's claims read:

| | Keycloak | Authentik |
| --- | --- | --- |
| groups | `groups: ["wm-admins"]` with a group mapper on the client (`full.path` off, else `/wm-admins`) | `groups: ["wm-admins"]` in its `profile` scope as it comes |
| `amr`, a password | `[]`: empty until the browser flow's executions are given references (`pwd`, `otp`); then `["pwd"]` | `["pwd"]` |
| `amr`, a password and a TOTP code | `["pwd", "otp"]` (with the references): no `mfa` | `["pwd", "mfa"]` |
| `amr`, the sign-in that set the TOTP up | `["pwd"]` (Keycloak's required action doesn't count) | (set up in a flow of its own, after the sign-in) |
| `acr` | `"1"` signed in now, `"0"` from the provider's session: not the second factor (that wants its levels mapped) | always `goauthentik.io/providers/oauth2/default` |
| the provider's session | a new token without a sign-in, `auth_time` the old one's | the same |
| `prompt=login` | a sign-in again, the TOTP code too, `auth_time` now | the same |
| `max_age=0` | a sign-in again | **ignored**: a token from the session, `auth_time` 3 seconds old (honest) |
| `email_verified` | `true` (set by its administrator) | `true`, as its default `email` mapping gives it for every user: it proves nothing |

- **The panel checks `auth_time` itself**, as the design says: `prompt=login` does the forcing in both; `max_age`
  alone isn't enough, as Authentik leaves it out, and only its honest `auth_time` shows it.
- **An e-mail is trusted by its approved domain**, as the design says, not by `email_verified` alone: Authentik's says
  `true` of any address its administrator typed.
- **What proves the second factor is the connection's own list of `amr` values** (`mfa`; Keycloak's `otp`, `hwk`), not
  `mfa` alone, and not `acr` by default: Keycloak gives no `amr` until its flow names them, so a Keycloak connection
  without them is a provider that proves none (the panel's own second factor follows, as for Google).
- **Groups by their names:** both give them; Keycloak's group mapper on the client, its full path off.
- **Not run here:** Entra ID (decided 2026-12-12: taken by Microsoft's documentation, no trial) and Google Workspace
  (its SAML attributes, before 20b).

## Trial 40: SAML from Keycloak and Authentik (v1.3, before 20b)

Keycloak 26.0.7 (`start-dev`) and Authentik 2024.12.3 (with its PostgreSQL and Redis) in containers, one after the
other, 2026-12-13, each with a SAML client or provider for the panel (entity id `https://wm.example.com/saml/metadata`,
its ACS `/signin/saml/acs`, NameID the e-mail), groups `wm-admins` and `helpdesk` and users with a password, one also
with TOTP. The service provider's side was [crewjam/saml](https://github.com/crewjam/saml) v0.6.3 (BSD-2-Clause;
goxmldsig v1.6.1, Apache-2.0; beevik/etree v1.8.1, BSD-2-Clause; jonboulle/clockwork v0.5.0, Apache-2.0): each sign-in
SP-initiated (the AuthnRequest by redirect, the response POSTed), driven as a browser does it (Keycloak's forms;
Authentik's flow executor), and its response read by `ServiceProvider.ParseResponse`:

| | Keycloak | Authentik |
| --- | --- | --- |
| signatures | the client made from the panel's metadata turns on a signed AuthnRequest and an encrypted assertion; the assertion signed, the response signed, both or neither as set | the assertion or the response (one of them required with a signing key) |
| encryption | aes128-cbc and rsa-oaep-mgf1p to the panel's key (decrypted by crewjam/saml) | only with an encryption key chosen (not tried) |
| NameID | `emailAddress`, the e-mail | `emailAddress`, the e-mail (the Email mapping chosen as NameID) |
| groups | `groups`, **one `Attribute` element per group** (its mapper's "single" off), basic name format | `http://schemas.xmlsoap.org/claims/Group`, one `Attribute` with every group as a value |
| e-mail attribute | `email` | `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress` |
| `AuthnContextClassRef`, a password | `urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified` | `...:PasswordProtectedTransport` |
| `AuthnContextClassRef`, a password and TOTP | `...:unspecified`: **no second factor shown** | `...:MobileTwoFactorContract` |
| the provider's session | a response without a sign-in, `AuthnInstant` the old one's | a response at once, without a sign-in (its `AuthnInstant`: below) |
| `ForceAuthn="true"` | a sign-in again, TOTP too, `AuthnInstant` now | **ignored**: a response from the session |
| `AuthnInstant` | the sign-in's time | **the assertion's `NotBefore`**: 5 minutes before the response by default (`assertion_valid_not_before`), "now" with it at 0, fresh or not |
| Conditions | 1 minute | 5 minutes either side |

crewjam/saml refused a response with no signature on the response or the assertion, a signed e-mail changed, and a
response to another request; it took the **same response twice** (it keeps no record of the assertions it took).
govulncheck v1.9.0 found nothing in crewjam/saml, goxmldsig or etree.

Google Workspace was taken from its documentation, no trial (decided 2026-12-13): a custom SAML app signs the assertion
(the whole response with "Signed response"), its NameID format and value chosen (the primary e-mail by default), its
attributes named freely, the groups chosen (75 at most) given as the values of one attribute, only those the user is a
member of (directly or through nesting); nothing is said of `ForceAuthn`, of `AuthnInstant` or of the authentication
context, and a third party's sample response (2022) has `AuthnContextClassRef` `...:unspecified`.

- **A signature required:** on the response or the assertion (crewjam/saml takes either, and refuses a response with
  neither); an encrypted assertion taken when the provider encrypts it.
- **Each assertion's id kept** until its `NotOnOrAfter`, and a response with one seen refused: crewjam/saml takes a
  response twice.
- **Groups gathered from every `Attribute` of the connection's name** (Keycloak, its mapper's "single" off, gives one
  element per group), and the attribute's name a connection's setting (`groups`, Authentik's URI, or whatever Google's
  administrator typed).
- **What proves the second factor is the connection's own list of `AuthnContextClassRef` values** (Authentik's
  `MobileTwoFactorContract`), none by default: Keycloak proves none, nor Google by that sample, and the panel's second
  factor follows.
- **Freshness by `AuthnInstant`** (decided 2026-12-13, as `auth_time` for OIDC): a fresh sign-in (`ForceAuthn`) is one
  whose `AuthnInstant` is after the panel's request, less a minute. Keycloak passes; Authentik's SAML never does by
  default, and with its offset at 0 an old session would pass, so wmanager's documentation recommends OIDC for
  Authentik; Google's is not known until a real Workspace tries it.

## Trial 41: a Windows reset on Home, and the old recovery password (v1.3, before 31a's reset)

On the second test machine (Windows 11 Home, build 26300, swtpm), given a hardware identity of its own first (SMBIOS
serial and UUID, the disk's serial, the network card's address: `tests/vm/vm.sh`), 2026-12-14:

- **Its drive as a company's:** device encryption ended (XTS-AES 128, fully encrypted) with a recovery password and
  the TPM protector added, protection on, as the `bitlocker` item leaves it.
- **The reset works on Home:** `MDM_RemoteWipe.doWipeMethod` as SYSTEM from a scheduled task returned 0 after 3
  minutes (on a host under heavy load; 23 seconds on trial 33's), Windows restarted 35 seconds later into "resetting
  this PC" and showed the first screen of its setup (the country) about 94 minutes after the call, asking nothing on
  the way: no question about the TPM or the drive's protection.
- **The old recovery password opens nothing:** at the setup's screen (Shift+F10), `manage-bde -status c:` says the
  system drive is no BitLocker volume any more ("BitLocker Version: None", fully decrypted, no key protector): the reset
  formatted it, its protectors gone with it, and device encryption starts again after the setup with keys of its own.
  The server deletes the old keys when the reset's run starts all the same, so nobody holds one (a disk read sector
  by sector for what the format left of the old volume wasn't tried).
- **After it:** Windows' setup asked for the country and the keyboard; nothing more was done there (Home goes on to a
  Microsoft account, trial 33).

## Trial 42: uninstall from a single job (v1.3, 26c-1)

On the first test machine (Windows 11 Pro, Polish), 2026-12-14. The machine was set up as an enrolled computer is,
without a server:
- the service `wmanager` and the program under Program Files;
- a machine key `wmanager-agent`;
- the payload under `C:\ProgramData\wmanager`, with its sign-in and startup tasks under `\wmanager\`;
- a separate administrator account.

`library\once\uninstall.ps1` then ran as SYSTEM from a task, as the agent runs a job.

- **The ScheduledTasks module is slow as SYSTEM:** its first cmdlet (`New-ScheduledTaskAction`) took 54 seconds
  in one try and didn't end within 90 seconds in another, while the same took no time as an administrator over SSH.
  A task given a time two minutes on before such a wait could be past its start by the time it is registered, so
  the script and the agent use the Task Scheduler's COM (`Schedule.Service`) instead, which answers at once and
  doesn't depend on Windows' language. Windows PowerShell also stops a script with `$ErrorActionPreference = 'Stop'`
  at a native program's words on stderr when they are redirected, so the check of the agent's `-yes` runs with
  `Continue`. It asks `isolation status`, which changes nothing. `status` panicked on the trial's empty identity
  file, and now shows what id the file holds.
- **The job:** it ended with "uninstall started" and exit code 0, after 60 seconds to 3 minutes, most of it
  PowerShell starting as SYSTEM. The task `\wmanager-uninstall` was there, as SYSTEM, its start two minutes on, its
  command line as written.
- **The task:** it ran `wmanager-agent uninstall -yes`, which took 5 to 6 minutes on the machine, again mostly
  PowerShell starting as SYSTEM to remove the tasks, within the task's 30 minutes. Then the task deleted itself.
  Gone after it:
  - the service, the key, `C:\ProgramData\wmanager` whole;
  - the tasks under `\wmanager\` and the folder;
  - the program, put aside until the restart.

  After a restart `C:\Program Files\wmanager` was gone too. The administrator account stayed.
- **Again, after the review (2026-12-15):** decided then, the folder `C:\ProgramData\wmanager` stays, emptied, so
  nobody else makes it again; the payload's tasks go first, each stopped while it runs; the VPN tunnels the payload
  made go too; the task of the uninstall is made new. The setup was as before, and also:
  - a payload task running at the time (a 30-minute wait, as SYSTEM);
  - a task `\wmanager-uninstall` already there;
  - the folder with the security Windows gives it in `ProgramData`, which lets users make folders in it.

  The job ended "uninstall started" after 26 seconds. The task already there was replaced, its security SYSTEM's
  and the administrators' only. The uninstall took a minute. After it:
  - the task that ran was stopped, and the tasks and their folder were gone;
  - the service and the key were gone;
  - `C:\ProgramData\wmanager` was there, empty, its security wmanager's (`O:BA`, protected: SYSTEM and the
    administrators full, the users read).

  `uninstall -yes` run again on that computer (no tasks, no service) ended with exit code 0 after 29 seconds.
- **Third, after the second review (2026-12-15):** decided then, every network profile the payload made goes (Wi-Fi
  networks and Windows' VPN connections too), and the uninstall's end is written in Windows' Application log. Now
  the agent checks wmanager's folder first (this run: held open; the hold was dropped after the next review) and
  runs the payload's scripts only when they are the administrators' only; the task's name is new each run. The folder was made as the payload makes it (`Initialize-WmRoot`), with:
  - a Windows VPN connection for all users and its record;
  - a Wi-Fi network's record (no network on the machine);
  - the restart's flag in the registry.

  The job ended "uninstall started" after 24 seconds, its task `\wmanager-uninstall-<id>` SYSTEM's and the
  administrators' only. The uninstall took 32 seconds. After it:
  - the VPN connection, the records and `HKLM\SOFTWARE\wmanager` were gone;
  - the running task was stopped, the tasks, the service and the key gone;
  - the folder was empty and wmanager's, nothing put aside.

  The Application log had "wmanager-agent uninstall: wmanager was removed from this computer" (information, id 1),
  shown with Windows' note that the source's description is missing, as the source goes after it (`Get-WinEvent`
  doesn't find it by the source's name then; by the log it does). Run again by an administrator: exit code 0 after
  24 seconds, a second such entry, the source gone. WireGuard and OpenVPN weren't tried there (neither is on the
  machine): the Pester tests run their removal through the payload's own scripts with the programs mocked, and the
  Go tests on the Windows runner a folder not wmanager's put aside.
- **The last build (2026-12-15):** the folder checked on one handle of the thing at the path, not held. The same
  setup: the job, the uninstall, everything gone as in the third run, the log's entry written. Then, by an
  administrator, over a folder the users were let change, with a script planted in its `lib`: the folder was put
  aside as `wmanager.untrusted-<time>-<random>`, the script not run, a new folder made; exit code 0, the entry
  saying where the folder went.

## Trial 43: discovery, SNMP, Wake-on-LAN and the makers' catalogs (v1.4)

On the first test machine (Windows 11 Pro, Polish), 2026-12-17, given a second network card cabled to a network of
its own and the hardware identity of a real ThinkPad T440p (`WM_VM_LAN` and `WM_VM_SMBIOS` of
`tests/vm/vm.sh`: maker LENOVO, model 20AN00C1MS, BIOS GLET99WW 2.53). The network's router is a container
(`tests/trials/v14-lan`): DHCP and DNS (dnsmasq), NAT to the internet, and the devices a discovery should find:
- an SNMP agent with a printer's toner (net-snmp: v2c, and v3 with SHA-256 and AES-128);
- mDNS names and services (Avahi: `printer-e2e`, IPP, port 9100);
- a NetBIOS name (Samba's nmbd: `NAS-E2E`);
- an SSDP device with its description;
- the ports 9100 and 631 open.

`tcpdump` there shows what reaches it.

**Discovery as SYSTEM, in Go** (`tests/trials/v14-lan/trialnet`, run from a scheduled task, as the agent runs):

- **The adapters** (`GetAdaptersAddresses`): both cards with their MAC address, kind (Ethernet), address and prefix,
  gateway and DNS suffix (`lan.e2e.test`, from DHCP).
- **The gateway's MAC address** (`SendARP`), what a network is known by: 42 ms.
- **A ping of the /24** (`IcmpSendEcho`, no raw socket, 50 at once, 800 ms each): 3.7 seconds. **An ARP of every
  address** (`SendARP`, 50 at once): 20 seconds, as Windows waits about 3 seconds on each silent one. The ARP table
  (`GetIpNetTable`) then has the devices that answered.
- **NetBIOS's node status** (UDP 137) gives the device's names (`NAS-E2E` and its workgroup).
- **mDNS's legacy unicast** (a query to 224.0.0.251:5353 from a port of its own, the multicast's interface set to the
  network's card) gets the services (`_ipp._tcp` and `_pdl-datastream._tcp` among them) and, by a reverse lookup,
  the name `printer-e2e.local`. The answers come through Windows' firewall as answers to the query, no rule added.
- **SSDP's M-SEARCH** (MX 2) gets the device's answer. Its description, fetched from the device's own address with no
  redirect followed and at most 64 KB read, names it ("NAS E2E").
- **The ports**: 9100, 631 and 8080 found open, the others closed (700 ms each).
- **SNMP** (`gosnmp`): v2c with its community and v3 (SHA-256, AES-128) with its user both read the description and
  the printer's toner (Printer-MIB: "Black Toner Cartridge", 7 of 100). A wrong community gets no answer, only a
  timeout, as SNMP does.
- **Wake-on-LAN**: the magic packet (102 bytes), sent three times to the network's broadcast address on UDP 9,
  reached the router.

The same discovery in PowerShell, tried first (`Get-NetAdapter`, `Get-NetNeighbor` and the like, as SYSTEM), waited
over 100 seconds on its first cmdlet on the busy machine (Defender and Windows Update at 95% of its processor). The
agent's calls to Windows' functions took milliseconds there.

**The makers' tools and catalogs**, searched only (decided 2026-12-17: no BIOS flashed):

- **Lenovo's Thin Installer** (1.04.02.0024, from Lenovo's site, Lenovo's valid signature) needs a repository made
  with Update Retriever (its readme: it "searches for the update packages from a repository that you create"). Run
  as SYSTEM with `-search A -action LIST` and no repository given, it did nothing for 20 minutes (1.7
  seconds of processor time, no log) and was stopped.
- **The makers' catalogs**, what their tools read, are public, over HTTPS:
  - **Lenovo**: `download.lenovo.com/catalog/<machine type>_Win10.xml` (and `_Win11`) lists each package's
    descriptor with its SHA-256. The descriptor gives:
    - the file's SHA-256 and size;
    - the rule that says it applies (the BIOS's level, the embedded controller's version);
    - the Windows versions it is for;
    - its command (`winuptp.exe -r`, once extracted).

    For the 20AN: the BIOS 2.56 (GLETA2) of 2021, newer than the machine's 2.53, for Windows 7 to 10 only. Its Windows
    11 list has no BIOS.
  - **HP**: `hpia.hpcloud.hp.com/ref/<platform>/<platform>_64_<Windows version>.cab`, signed by HP Inc., is one
    model's reference for one Windows version. Each update has its address, MD5 and SHA-256, size and silent
    command. For the platform 8549 (EliteBook 840 G6) on Windows 11 24H2: the BIOS R70 01.37.01 of 2026-12-11,
    `HpFirmwareUpdRec.exe -r -b -s`.
  - **Dell**: `downloads.dell.com/catalog/CatalogPC.cab`, signed by Dell Technologies, is one catalog of every model: 3
    MB packed, 58 MB of UTF-16 XML. Each update has its path, MD5 (no SHA-256 anywhere in it) and size, and the systems
    it is for by their system id (the SMBIOS's SKU: 0816 is the Latitude 5490). For the Latitude 5490: the BIOS 1.41.0
    of 2025.
- **The three BIOS files**, downloaded from those addresses, match their catalogs' hashes. Windows'
  `Get-AuthenticodeSignature` on the test machine finds them and HP's and Dell's CABs `Valid`, each signed by its
  maker (Lenovo, HP Inc., Dell Technologies) and timestamped. On Linux, osslsigncode checks HP's file and both CABs,
  but not Lenovo's and Dell's files: their chains need certificates Linux's list doesn't have.

**Not tried:**
- the SSID as SYSTEM (the machine has no Wi-Fi);
- SNMP v3 with AES-256;
- a real printer or NAS;
- a magic packet waking a real computer, and the makers' BIOS settings for it;
- the firmware Windows Update offers a real Dell, Lenovo or HP (the machine's has none);
- a BIOS's flash (search only).

These wait for the parts that build them, on real hardware, asked then.

**Decided after it** (2026-12-17, asked): wmanager reads the makers' catalogs itself, and no maker's tool is
installed on the computers ([v1.4](v1.4.md#33-drivers-and-bios)).

## Trial 44: a domain and a join (identity, I1)

On the first test machine (Windows 11 Pro, Polish, 4096 MB), 2026-12-24, its second card on trial 43's network
(`tests/trials/v14-lan`), and a domain controller in a container on that network only (`tests/trials/identity/dc`):
Samba 4.25.4 from Debian trixie-backports, the realm `AD.E2E.TEST`, Samba's own DNS, NetBIOS off, at 192.168.77.2.
None of its ports was on the host's network. The host was busy throughout (a load of 13 to 18 on 4 cores, from
other projects' work).

- **The DC in a container** needs `SYS_ADMIN` and nothing more (not privileged). Without it provisioning fails: Samba
  keeps the files' NT ACLs in `security.*` attributes (`set_nt_acl_conn: fset_nt_acl returned NT_STATUS_ACCESS_DENIED`).
  It took about 260 MB. Bound to its address only: with loopback too, its DNS clashed with the router's dnsmasq on
  `::1:53` (the two share one network namespace).
- **The offline join.** Samba's own `net offlinejoin provision` (as the domain's administrator, its password from a
  file) made the computer account `WM-DOM1$` (its SPNs `HOST/` and `RestrictedKrbHost/`, its DNS name) and a 5.7 KB
  blob. It needs the DC's own DNS to find the DC. On the machine, its DNS set to the DC, `djoin /requestODJ /loadfile
  <blob> /windowspath %SystemRoot% /localos` took it ("a reboot is required"). After the restart the machine was a
  member of the domain, named `WM-DOM1`, its secure channel up (`nltest /sc_query`: `NERR_Success`, the DC with
  `HAS_TIMESERV`).
- **The join adds `E2E\Domain Admins` to the local Administrators** (and `Domain Users` to Users): Security's event
  4732 at the first start, the group's SID ending in `-512`. v1.2's event alert on the Administrators group would
  see it at each join.
- **The computer's password changed after the join**: `nltest /sc_change_pwd:AD.E2E.TEST`, run as the machine's
  administrator, changed it (the account's `pwdLastSet` newer at the DC). Not tried: whether the blob's old password
  still works for a while (Samba's `old password allowed period`, 60 minutes, over NTLM), and the design's
  `Reset-ComputerMachinePassword` instead of `nltest`.
- **A domain user's sign-in**: a user made at the DC (Samba's `SamDB.newuser`) signed in at the console (by Windows'
  automatic sign-in): its profile `C:\Users\e2euser1`, the domain's SID, event 4624 of type 2 (interactive).
- **A sign-in from the cache, the DC stopped**: the same user signed in after a restart with the DC's container
  stopped, event 4624 of type 11 (cached interactive), Netlogon's 5719 (no DC). With the DC back, type 2 again and
  the secure channel back by itself.
- **Signed time.** After the join, Windows' time service was set to the domain's hierarchy (`NT5DS`) but kept the
  machine's own clock: Samba serves no time itself. chrony 4.6 beside it (`ntpsigndsocket` set to Samba's `ntp_signd`;
  run as root in the trial: `start.sh` now makes that folder first for chrony's group and runs chrony as its own user,
  which no Windows has asked yet) served it, and `w32tm /resync /rediscover` took the DC as its source. Both the request
  and the answer were 68 bytes long: 48 and MS-SNTP's signature (a key id and a checksum).
- **The local accounts' policy** stayed Windows' own after the join (the longest age 42 days, no minimum length,
  locked after 10 tries for 10 minutes): Samba's default domain policy is empty (`gpresult`: "Not Applied
  (Empty)"), its password policy is the domain accounts' only.

**Found on the way:** `vm.sh restart` returned with the old Windows still running. The restart command's SSH had 20
seconds, and the busy machine took longer to open the session. Fixed in `vm.sh`
([#281](https://github.com/lechup/wmanager/pull/281): the command given 120 seconds, the new Windows told by a volatile
registry key). And the trial's DC rewrote its `/etc/resolv.conf`, which Docker shares with the router whose network it
uses: the router's dnsmasq would then ask the DC for outside names, and the DC ask it back (not watched). `start.sh` now
unmounts Docker's files in the DC's container and writes its own, and gives the DC a name of its own (it had the
router's container id).

**Not tried yet** (left for I1's next run): a local account's profile moved to a domain account by USMT (it needs
the ADK's USMT on the machine), and wmanager's provisioning and payload on a joined computer (with the server's kit).

## Trial 45: a directory computer (identity, I2)

On trial 44's machine and DC, 2026-12-24, the machine `WM-DOM1` (joined in trial 44) as the directory computer. At
the DC (`samba-tool`): wmanager's units (`OU=wmanager` with `Employees` and `Computers`), a group `wm-staff`, and
`WM-DOM1$`'s delegation, attribute by attribute (`samba-tool dsacl set`, the GUIDs read from the DC's schema):
- on `Employees`: users made and deleted, their password reset (User-Force-Change-Password), and these attributes of
  theirs written: `userAccountControl`, `pwdLastSet`, `accountExpires`, `userWorkstations`, `displayName`,
  `givenName`, `sn`, `description`;
- on `Computers`: computers made and deleted;
- on both, inherited, OWNER RIGHTS (`S-1-3-4`) given reading the permissions only;
- on `wm-staff`: its members written.

**As SYSTEM on `WM-DOM1`** (a scheduled task, so its computer account at the DC), through ADSI:

- **Done:** a user made (its `sAMAccountName` and UPN given as it is made), a random password set, enabled, a change
  asked at the next sign-in, an expiry in 2 hours, its names and description, a "log on to" list, disabled, put in
  `wm-staff`, deleted.
- **Refused** (access denied): put in Domain Admins; its `servicePrincipalName`, `altSecurityIdentities` and
  `scriptPath`; its permissions (an entry for Everyone added), as OWNER RIGHTS took the owner's implicit right away
  (the owner was `WM-DOM1$`); a user outside the units written, or its password reset; a group made in the employees'
  unit.
- **ADSI's cache:** a refused `SetInfo` leaves its change in the object's property cache, and the next `SetInfo` of the
  same object sends it again, refused again ("constraint violation"). After a refused one, a fresh binding.

**A computer made by the directory computer** (`djoin /provision /machineou`, as SYSTEM, into `Computers`): made
with Create Child alone, its blob 6.2 KB. The computer class's default descriptor gives its creator (its owner, the
directory computer):
- every extended right (Reset Password among them: its password reset, done), delete and delete tree, reading;
- writing User-Account-Restrictions (which holds `msDS-AllowedToActOnBehalfOfOtherIdentity`), User-Logon,
  `sAMAccountName`, `description` and `displayName`;
- the validated writes of its DNS name and SPNs (another host's SPN refused).

Its permissions stayed refused (OWNER RIGHTS). Samba refused `msDS-AllowedToActOnBehalfOfOtherIdentity` to it all the
same, in three forms of its value: "can only be modified as system" (its `objectclass_attrs`); the DC's own system
session wrote the same value. An administrator's write over LDAP and `samba-tool delegation` were not tried.

**The schema edited**: `dsdb:schema update allowed = true`, the computer class's `defaultSecurityDescriptor` without its
8 CREATOR OWNER entries (20 left 12), the DC restarted. `djoin /provision` by the directory computer still made
`WM-NEW3` and `WM-NEW4` and their blobs; the creator got no entry at all; its password reset and description refused;
the computer deleted through the unit's right. `WM-NEW4`'s blob, loaded on the machine reverted to a clean Windows
(`djoin /requestODJ`), made it a member as `WM-NEW4` after its restart, its secure channel up, its password then changed
(`nltest /sc_change_pwd`).

**At the KDC and LDAP:**

- **An expiry**: `accountExpires` an hour past, `kinit` refused ("Client's credentials have been revoked").
- **The "log on to" list and LDAP simple binds**: a simple bind needs TLS (Samba's default: "Transport encryption
  required"). Over LDAPS: no list, taken; a list without the DC's name, refused (49, `data 531`); with the DC's
  NetBIOS name added, taken.
- **The list and a network sign-in from `WM-DOM1`** (a share on the DC, the password through SSH's input): the list
  `OTHERPC`, refused (`NT_STATUS_INVALID_WORKSTATION` at the DC); the list `WM-DOM1` and the DC, taken. `kinit` at the
  DC itself was not held by either list (no client's name in its request): a list limits sign-ins, not tickets.

**Found on the way:** the trial's router's `tcpdump` (`tests/trials/v14-lan/start.sh`) spun at a whole core with almost
no traffic, slowing the busy machine; paused (`SIGSTOP`) for the trial. The router alone, afterwards, didn't (perhaps
the DNS loop trial 44 records); stage 8's full test is to watch it.

**Not tried:** `msDS-KeyCredentialLink` (not among the attributes given), the ActiveDirectory module (Samba has no web
services for it), another computer's account acting, an owner changed, a move, the attributes `djoin` writes.

## Trial 46: two DCs and a restore (identity, I6)

Containers only, 2026-12-24, on trial 43's network: the router, and a fresh domain's first DC from
`tests/trials/identity/dc` (its `start.sh` of then, before the fixes trial 44 records).

- **A second DC** (`samba-tool domain join ad.e2e.test DC`, its own address and NetBIOS name, in a container of its own
  on the same network): the domain replicated to it at the join (`samba-tool drs showrepl`: its inbound neighbours
  successful, no failure). The other way, the first DC had no connection from it within the 45 seconds waited;
  `samba-tool drs kcc` made it, and `samba-tool drs replicate` by the first DC's full name brought a user made on the
  second over (by its short name, the container's own address answered, refused).
- **SYSVOL** copied from the first DC to the second, its extended attributes and ACLs kept (`tar --xattrs --acls`):
  `samba-tool ntacl sysvolcheck` found nothing wrong there.
- **An online backup** (`samba-tool domain backup online`, taken from the second DC of the first): 1.4 MB, encrypted
  with `age` 1.2 to a key made for the trial (`age-keygen`), the plain file removed.
- **A restore**, both DCs stopped: the backup decrypted and restored into a new container (`samba-tool domain backup
  restore --newservername`), started. It held every role (`samba-tool fsmo show`) and the domain's users, the one
  made on the second DC among them, and its KDC gave the administrator a ticket.
- **Its configuration** came from the DC the backup was taken from (its address and interfaces): the recipe's restore
  sets the restored DC's own. Restored with the first DC's address (`--host-ip`), it ran on the second's, so its own DNS
  record likely names the first's.

**Not tried:** a computer signing in against the restored DC; the restored DC at the first one's address; the old DCs'
objects removed after a restore; a backup encrypted to two administrators' keys; an offline backup; replication from the
second DC to the first on its own, with no command.

## Trial 47: an identity provider against the domain (identity, I4)

Containers only, 2026-12-24, on trial 43's network: the router, the DC from `tests/trials/identity/dc` (its LDAPS
certificate from a CA of the trial's, naming `wmdc1.ad.e2e.test` and its address), and in turn Keycloak 26.0.7 and
Authentik 2024.12.3 (with its PostgreSQL and Redis), the versions at hand from trials 39 and 40, each in the router's
network, so the DC's ports never left it. At the DC: `emp1`, `emp2` (disabled) and `emp3` (its "log on to" list
`WM-PC1`, without the DC's name) in wmanager's employees' unit, `emp1` and `emp2` in `wm-staff`, and the providers'
read-only account `svc-idp`, in no group but Domain Users, its list naming the DC only (`WMDC1`). Each provider was set
up through its API, its sign-ins done as a client does them: Keycloak's password grant, Authentik's flow executor.

| | Keycloak | Authentik |
| --- | --- | --- |
| LDAPS, the DC's certificate | its CA in the truststore; by the DC's address (its certificate names it) | its CA as the source's peer certificate; by the DC's **name** only (its `ldap3` matched no address in the certificate) |
| the bind account, its list naming the DC | binds, the users read | the same |
| that list without the DC's name | its bind test and a sync refused (`AuthenticationFailure`), `emp1`'s grant failing (500) | (not tried) |
| the users and groups read | a full sync: 3 users, `emp2` disabled, `emp1` in `wm-staff` | 3 users, `emp2` inactive, `wm-staff` with its two; the sync run by hand (`ak ldap_sync`) once the source named the DC; its own sync after that not waited for |
| `emp1`'s password | a token (a bind as `emp1`) | signed in (its LDAP backend's bind) |
| a wrong password, `emp2` (disabled) | refused | refused |
| `emp3` (its list without the DC's name) | refused | refused |
| `emp1` disabled at the DC after the sync | refused at once | refused at once (its copy still active) |
| a password reset through the provider, read-only | refused ("account is read only") | (not tried: the source's write-back, `sync_users_password`, set off) |
| the same, writable, the bind account with no right to reset | refused ("Could not modify attribute") | (not tried) |

**The old password after a change.** `emp1`'s password set anew at the DC (as an administrator resets one), its old one
still gave a token through Keycloak's bind: Samba's `old password allowed period` (60 minutes by default) covers LDAP
simple binds too (tried right after the reset; the period is up to an hour). Set to 0, the old one was refused at once.
So a reset doesn't shut the old password out until that hour has passed: a leaver's account is disabled (refused at
once, above), and the recipe sets that period to 0, or the first-password job's new password leaves the old one usable
for an hour.

**Not tried:** Kerberos from a joined computer's browser to either provider (it waits for a joined machine with a domain
user's session); TOTP and a passkey (trial 39 had them, without a domain); the versions current now; a password changed
through the provider's writable mode with a bind account allowed to reset, and Samba's policy hints; `amr` and
`auth_time` for the panel against the domain; Authentik with the bind account's list lacking the DC's name; a user's own
password change (only an administrator's reset was tried for the old password).

## Trial 48: away from the office, through WireGuard (identity, I3)

The machine (Windows 11 Pro, build 26300, from its clean state) on QEMU's user network only, as a laptop at home: the
office's network not attached, the DC reachable only through a WireGuard tunnel. Trial 43's router held, in its own
network, the DC (`tests/trials/identity/dc`, a new domain) and a WireGuard endpoint (an Alpine container, `wg0`
10.77.9.1/24, port 51820). The machine got WireGuard 1.1.1 (the MSI from download.wireguard.com, its Authenticode
signature WireGuard LLC's, valid), made its own key in a folder for SYSTEM and the administrators only, as the
`vpn-wireguard` item does, and installed the tunnel `away` as WireGuard's service (`/installtunnelservice`): its address
10.77.9.2, `AllowedIPs` the office network 192.168.77.0/24 only, `DNS = 192.168.77.2, ad.e2e.test` (the DC and the
domain as a search suffix), a keepalive of 25 s. Only its public key went to the endpoint.

- **Before the join:** the tunnel's adapter had the interface metric 5, the user network's 25, the domain's SRV record
  and the DC's name resolved (the user network's DNS knows nothing of them), and outside names resolved too (which
  server answered them not checked). The DC's LDAP port answered through the tunnel.
- **The join:** offline (`net offlinejoin provision` at the DC, `djoin /requestODJ ... /localos` on the machine, then a
  restart), as WM-AWAY1. After the restart, before anyone signed in, `nltest /sc_query` gave `NERR_Success` with the DC
  at 192.168.77.2, and the computer's password was changed at the DC (Netlogon 5823).
- **The order at a start, from Netlogon's debug log (`nltest /dbflag:0x2080FFFF`):** Netlogon started some 8 s before
  WireGuard's service (the start with the debug log); its first session setup found no DC (no DNS answer, `0xC000005E`)
  and logs event 5719. The tunnel was up 7 to 11 s after its service started (three starts). At that start the DC was
  found 3 s after the tunnel was up and the secure channel set up at Netlogon's next try, some 20 s after it; at the
  first start the computer's password was changed 5 s after it.
- **A second 5719 at that try:** Netlogon first tried to authenticate the secure channel with Kerberos ("could not
  authenticate with Kerberos 0xC002002E"), which failed; the usual session setup succeeded in the same second. Netlogon
  logs a repeated failure only once ("Didn't log event since it was already logged"), a different one again: the
  Kerberos 5719 came at each of the three starts, the no-DC one at the start with the debug log only.
- **A new employee's first sign-in:** `emp1`, never signed in anywhere, signed in at the console (one automatic sign-in,
  `AutoLogonCount` 1) 3 s after the tunnel was up: Security 4624 type 2 and its profile made. No cached sign-in can do
  that.
- **A password change at the sign-in screen:** `emp4`, made with "must change the password at the next sign-in", typed
  in at "Other user" (`Zaloguj do: E2E`, the keys through QEMU's monitor from a file, never on a command line): "the
  user's password must be changed before signing in", the new password twice, "your password has been changed", then
  signed in (4624 type 2) with a profile made. At the DC its `pwdLastSet` was the change's time and `badPwdCount` 0.

**What it decides:** a tunnel as WireGuard's service is enough for a laptop away: no WireGuard feature before sign-in
beyond the service itself is needed. A laptop away logged one or two Netlogon 5719 events at each start, none of them a
fault: one when Netlogon finds no DC before the tunnel is up, one when its Kerberos attempt at the secure channel fails,
which may come on the office's network too (no start there was logged to compare). So no alert may take a 5719 alone as
one, and the inventory's read of the secure channel just after a start isn't a fault either.

**Not tried:** a laptop away with its own network's DNS answering the domain's names (here the user network's DNS knew
nothing of them); the tunnel down after sign-in (trial 44's DC stopped gave a cached sign-in); a password change through
the tunnel by Ctrl+Alt+Del after sign-in; wmanager's payload and `vpn-wireguard` item themselves (the tunnel was made by
hand as the item makes it); a LAN start's Netlogon log, to compare the Kerberos attempt there.

## Trial 49: a smart card through PKINIT (identity, I5)

The machine (from its clean state) on trial 43's office network, a new domain from `tests/trials/identity/dc`, a CA of
the trial's (OpenSSL, its key in a file, deleted after). The DC's KDC certificate had the `pkInitKDC` EKU (with server
and client authentication), the DC's and the domain's DNS names, the KDC's own principal (`krbtgt/AD.E2E.TEST`) and the
DC's `msADGUID`, and a CRL distribution point at `http://wmdc1.ad.e2e.test/trial49.crl`, which the DC served. The KDC
got a `[kdc]` section in `/etc/krb5.conf`: `enable-pkinit`, its identity, the CA as its anchor, `pkinit_revoke` naming
the CRL's file, `pkinit_principal_in_certificate` and `pkinit_win2k_require_binding`. Samba 4.25's default
`strong certificate binding enforcement` is `full`.

- **At the DC first,** with file certificates and MIT's `kinit -X X509_user_identity` (the `krb5-pkinit` package):
  - a certificate with the user's UPN and the SID extension (`1.3.6.1.4.1.311.25.2`): a TGT;
  - one without the SID extension: refused ("Certificate mismatch"); with the account's `altSecurityIdentities` set to
    `X509:<SKI>` and its subject key identifier: a TGT; set to the weak `X509:<I>...<S>...` (issuer and subject):
    refused;
  - the first one revoked, the CRL's file replaced with no restart: refused at once ("Client not trusted").
- **The machine:** joined offline (WM-SC1), the CA added to its trusted roots and to its own NTAuth store
  (`certutil -enterprise -addstore NTAuth`, not the domain's `certutil -dspublish`). A TPM virtual smart card in its
  TPM (swtpm): `tpmvscmgr create ... /pin default /generate`, the PIN being the virtual card's default `12345678`.
  The key was made on the card and the request written by Windows' CertEnroll objects from PowerShell, the PIN given
  to the key object (`Pin`, `Silent`), so no window asked for it; the CA signed the request with the UPN and the SID
  extension, and the same process wrote the certificate to the card.
- **A sign-in with the card:** the sign-in screen offered the card under "Other user" (its UPN shown), the PIN typed in
  (`vm.sh keys`): signed in (4624 type 2) with a profile made, no password typed. `klist` in that session (a task run
  in it as the user, no password): a TGT from the DC and service tickets for the DC's `cifs`, `LDAP` and
  `ProtectedStorage`.
- **"Smart card required" set** (`userAccountControl` 0x40000, written with Samba's own database API): Samba replaced
  the account's NT hash (the key version 2 to 3, `pwdLastSet` unchanged), and the old password was refused over NTLM to
  a share (`NT_STATUS_LOGON_FAILURE`); Kerberos refused it as it refuses any password for such an account ("KDC policy
  rejects request"). The card still signed in, and the DC's share by its name listed. The same share by the DC's address
  didn't open ("cannot find path"), and `net use` to it gave nothing before the task's end; a card's sign-in normally
  carries NTLM credentials for that, so it's not settled.
- **From the cache:** the DC stopped, the card signed in (4624 type 11).
- **Revoked:** the card's certificate revoked and the new CRL put in `pkinit_revoke` and on the web: the card refused
  at the sign-in screen ("the authentication certificate was not trusted", 4625 `0xC000006D`/`0xC000038C`; the
  machine's Kerberos event 8, "the domain controller rejected the client certificate"). Then the DC stopped: refused
  again ("the specified domain is unavailable", 4625 `0xC000005E`), where the same card had signed in from the cache
  before.
- **The trials' DC** didn't start again after `docker stop` and `docker start` once: chronyd found its last run's pid
  file and a process of that number. `start.sh` now removes the file first.

**What it decides:** PKINIT on Samba works with Windows' own smart card sign-in, a strong mapping, and a CRL whose
replaced file took effect with no restart; setting "smart card required" replaces the password at once. A lost card is
stopped at the DC as soon as its certificate is in the KDC's CRL.

**Not tried:** a YubiKey's PIV applet (no key at hand); the domain's NTAuth store (`certutil -dspublish`); a revoked
card on a computer that had not seen the refusal, with the DC out of reach (a lost laptop away); an expired CRL at the
KDC; the timer's new random password for such an account; NTLM to a share by address from a card's session.

## Trial 50: a computer against a restored DC (identity, I6)

Trial 46's restore again, with the machine (from its clean state) on trial 43's office network, a new domain's first
DC from `tests/trials/identity/dc` at 192.168.77.2.

- **Before the backup:** the machine joined offline (WM-RST1) and `emp1` signed in at its console (one automatic
  sign-in; its profile made). The computer's key version at the backup was 2 (as the restored DC showed): its password
  changed once after the join, as at trial 48's first start.
- **The backup:** `samba-tool domain backup online` from the DC itself, 1.4 MB. After it, `emp2` made at the DC, and
  the computer's password changed once more (`nltest /sc_change_pwd`): its key version at the DC went to 3.
- **The restore:** the first DC stopped, the backup restored into a new container under a new name
  (`samba-tool domain backup restore --newservername=WMDC3 --host-ip=192.168.77.2`); its `smb.conf` came with the first
  DC's address as its only interface, from the DC backed up (trial 46), here the address wanted. It held the schema and
  infrastructure roles (the two lines read of `samba-tool fsmo show`), WM-RST1 at key version 2, one change behind the
  computer, and no `emp2`.
- **The computer against it:** after `Clear-DnsClientCache` and `nltest /sc_reset`, the secure channel was set up with
  `wmdc3.ad.e2e.test` and `/sc_verify` succeeded (`NERR_Success`); `nltest /dsgetdc /force` then found it at the same
  address. The computer, one change ahead, was let in, as Windows' Netlogon keeps the previous password too (known
  behaviour, not seen in a log here), and changed its password again: key version 3 at the restored DC right after. A
  restart alone, without the reset, was not tried.
- **A sign-in through it:** `emp1` signed in after a restart (one automatic sign-in): Security 4624 type 2, not 11, so
  from the restored DC and not from the cache, and the secure channel named `wmdc3.ad.e2e.test`.

**What it decides:** a restore at the first DC's address took one `nltest /sc_reset` on a computer whose password
changed once after the backup (perhaps not even that: a restart alone was not tried). What changed after the backup is
back to the backup's: an account made after it is gone (here `emp2`), one deleted after it comes back, a computer
joined after it has no account and is joined again. How often the DCs are backed up bounds all that: a computer
changes its password every 30 days.

**Not tried:** a restart alone after the restore; two computer password changes after the backup (beyond the previous
password Netlogon keeps; by this design, a new join, or `Test-ComputerSecureChannel -Repair` with an administrator's
password); a password an employee changed after the backup (the old one comes back); the old DC's objects removed
after the restore; the restored DC at a new address.

## Trial 51: a local profile moved to a domain account (identity, I1)

D7's proposal on the machine (from its clean state) on trial 43's office network, a new domain's DC from
`tests/trials/identity/dc`: a local standard user's profile moved in place to a domain account by USMT.

- **Before:** a local standard user `anna`, signed in once (automatically): a file in Documents and one on the Desktop,
  a wallpaper and a short date format set (`HKCU`), a Credential Manager entry (`cmdkey /generic`, a random value).
- **USMT from Microsoft:** `adksetup.exe` from Microsoft's link (`go.microsoft.com/fwlink/?linkid=2289980`), its
  Authenticode signature Microsoft Corporation's and valid; `/quiet /norestart /ceip off /features
  OptionId.UserStateMigrationTool` exited 0 and left USMT 10.0.26100.9457 in the ADK's folder.
- **The join first:** the offline join's first `djoin` crashed (exit 0xC0000005), perhaps on a blob that came short, as
  in trial 52, where the trials' upload helper, retrying on the busy host, sent its later tries an input already read
  (its size wasn't printed here); not seen at once, so USMT ran on a computer still outside the domain, and `LoadState`
  stopped with exit 71, Windows error 1332 (no mapping between account names and SIDs: `E2E\emp1` unknown). A new blob
  joined it (exit 0), and after a restart the secure channel was up.
- **The move:** `ScanState C:\usmt-store /hardlink /nocompress /i:migdocs.xml /i:migapp.xml /ue:*\* /ui:<computer>\anna
  /o /c` exited 0, `anna` not signed in; `LoadState` with the same and `/mu:<computer>\anna:E2E\emp1` exited 3, its log
  "Success, 1 errors ignored": a write error 5 on a file of Windows Defender's under `C:\ProgramData`, outside the
  profile, which would have stopped it without `/c`; besides it, errors of two input methods' plugins and "Cannot launch
  command: sleep 3", which `/c` did not count. The store held 218 files, 1.6 GB of lengths summed (hard links to the
  files in place; the disk's free space not compared).
- **What came over:** `emp1` signed in once (automatically; Security 4624 type 2) into a new profile `C:\Users\emp1`
  with both files, the wallpaper and the date format. The document was one file with three names (`fsutil hardlink
  list`: the store's, `anna`'s and `emp1`'s), its rights now SYSTEM's, the Administrators' and `emp1`'s only, so no
  longer `anna`'s. The Credential Manager entry was not usable for `emp1` (`cmdkey` listed none; whether its file came
  over was not checked).
- **What DPAPI protects:** a second round, `anna` this time signed in at the console during `ScanState` (a real move
  would have her signed out): a random value protected with DPAPI for the current user (as Edge's and Chrome's key for
  their saved passwords is), USMT run again into the profile `emp1` already had, merging (`ScanState` 0, `LoadState` 3
  as before). `emp1` could not open it ("Key not valid for use in specified state"): `anna`'s master keys came over in a
  folder named by her SID, beside `emp1`'s own; by Microsoft's documentation DPAPI opens a user's master keys with that
  user's own password and SID. A browser itself was not tried.

**What it decides:** D7's proposal moves files in place with no copy of their data (hard links), and settings, of which
two were tried. The job runs after the join's restart with the employee signed out, checks the domain account resolves
to a SID first, and limits the run to the user's own components (a `config.xml` made by `ScanState /genconfig`, the
machine's left out), so that `/c` hides nothing that matters: exit 3 then passes only when the log's ignored errors are
outside the profile, any error on the profile's files fails it. What the employee saved as passwords stays behind
(Credential Manager's entries; what DPAPI protects, so by it Edge's and Chrome's saved passwords, untried; Firefox keeps
its own key in its profile, so its may come over with the files, not tried), so the employee is told before the move to
export them or keep them in an account that syncs.

**Not tried:** a browser's saved passwords themselves (Edge, Chrome, Firefox); a `config.xml` limiting the run; `anna`'s
account disabled and her profile removed after (a hard link removed leaves `emp1`'s name of the file); a profile of many
gigabytes; mail and cloud programs' settings; wmanager's provisioning and payload on a joined computer (they wait for
stage 8's full test with a domain).

## Trial 52: Kerberos from a joined computer to Keycloak (identity, I4)

The rest of I4 with the machine (from its clean state) on trial 43's office network: a new domain's DC from
`tests/trials/identity/dc`, Keycloak 26.0.7 (`start-dev`, plain HTTP) beside it at `idp.ad.e2e.test` (a DNS record at
the DC), the machine joined offline (WM-KRB1) and `emp1` signed in at its console.

- **Keycloak against the domain:** its LDAP federation (read-only) over LDAPS by the DC's name, trusting the certificate
  Samba made itself at its provisioning, by name; Kerberos on, with the keytab of `HTTP/idp.ad.e2e.test` (an SPN on an
  account of its own, `samba-tool domain exportkeytab`) and a `krb5.conf` naming the DC. Its browser flow's Kerberos
  step was found ALTERNATIVE afterwards, not set by hand (not read before).
- **Edge without a policy:** Edge 152, headless in `emp1`'s session with a fresh profile each run (no Keycloak session
  kept), sent to the authorization endpoint: an empty page, no ticket for `HTTP/idp.ad.e2e.test` asked (`klist`), no
  code. From PowerShell and Python the same address answered 401 with `WWW-Authenticate: Negotiate` and a page that goes
  on to the password form. The likely reason: Windows' zones count a dotted name as the internet's unless told
  otherwise.
- **With Edge's `AuthServerAllowlist` policy** naming `idp.ad.e2e.test` (`HKLM\SOFTWARE\Policies\Microsoft\Edge`):
  signed in with no password asked, the redirect given a code, and `emp1` holding a ticket for `HTTP/idp.ad.e2e.test`.
- **The claims:** `auth_time` as for any sign-in, `acr` `"1"`; `amr` empty, for the password too, until the steps were
  given reference values (`default.reference.value`), which Keycloak took though it lists those steps as not
  configurable; then `["kerberos"]` for Kerberos, `["pwd"]` for the password, `["pwd", "otp"]` with a TOTP code (set
  up through Keycloak's required action, as a browser does it).
- **The second factor skipped:** with TOTP set up, the Kerberos sign-in still gave a code with `amr` `["kerberos"]` and
  no TOTP asked. Keycloak's default browser flow has Kerberos as an alternative to the whole forms subflow, the
  conditional OTP inside it.
- **A flow of the realm's own:** a copy of the browser flow with Kerberos removed from its top, and inside the forms
  subflow a required subflow of Kerberos or the password form, the conditional OTP after it. Then Edge's Kerberos
  sign-in ended on the TOTP form, no code given; a password sign-in asked the TOTP code and gave `["pwd", "otp"]`.

**Found on the way:** the first offline join crashed (`djoin` 10.0.26100.8521, exit 0xC0000005 in `ntdll`, Application
event 1000), and the second ran on a blob of 0 bytes (exit 0xC0000374): the trials' upload helper (a script of the
session's, not in the repository) wrapped all its retries in one redirect of its input, so a retry after a failed first
try sent nothing. Fixed there (each try reads the file again, the size written checked); the third try sent all of it,
`djoin` exited 0.

**What it decides:** Kerberos from joined computers takes the browsers' policy for the provider's address, a signed
item: Edge's `AuthServerAllowlist`, the one way tried (Chrome's policy of the same name by its documentation; the
address in the Local Intranet zone would be another way); the recipe's Keycloak gets a browser flow of its own, where
Kerberos stands for the password only and the second factor follows, and the steps' reference values, without which
`amr` names nothing.

**Not tried:** the TOTP code entered after Kerberos (headless Edge stops at the form), so `amr` `["kerberos", "otp"]` is
expected, not seen; passkeys; Chrome and Firefox; HTTPS in front of Keycloak; Authentik's Kerberos source; a computer
outside the domain against the same flow; the address in the Local Intranet zone instead of the policy.

## Trial 53: a helper in each session (v1.5, S1)

On the test machine (Windows 11 Pro in Polish, 4096 MB), a trial program, `trials/cmd/wmactivity`: a service running
as SYSTEM (Go's `golang.org/x/sys/windows/svc`) that starts a helper in each active session with the session's token
(`WTSQueryUserToken`, `CreateProcessAsUser` on `winsta0\default`, its output a pipe it inherits), the helper writing a
sample every 5 seconds: the session's last input, its foreground window's process, class and title. A standard
account `emp1` signed in at the console by an automatic sign-in, programs started in its session by a task.

- **Started in each session:** in the console session of the machine's administrator (its filtered token, not
  elevated) and, after a restart, of `emp1`, in the second its sign-in's notice came.
- **At a sign-out:** the helper ended with the session (exit 0x40010004), and the service's 30-second look started
  another into the session being closed, which failed (0xC0000142).
- **The sessions' notices:** logon, logoff, lock and console-connect came; their session id was right for the logon
  and wrong for the logoff (640) and a console-connect (530): Go's `svc` package answers Windows before the service's
  loop reads the notice, so what the notice points at may be gone by then. Reading the sessions again
  (`WTSEnumerateSessions`, then `WTSQuerySessionInformation` with `WTSSessionInfoEx`) gave each one's user and its lock
  flag right, "locked" from the lock on.
- **The lock seen from the helper:** not at all: the input desktop stayed `Default`, the foreground became the lock
  screen's `LockApp.exe` ("Domyślny ekran blokady systemu Windows"). `WTSSessionInfoEx`'s last input was 0 for the
  console's session, so the last input is the helper's to read.
- **The last input:** `GetLastInputInfo` in the helper went under a second after keys typed by the task (`SendKeys`:
  injected input counts), over 60 seconds after 80 quiet ones, and back at the next keys.
- **The foreground program:** Calculator's window was once its frame's (`ApplicationFrameWindow` of
  `ApplicationFrameHost.exe`, titled "Kalkulator", the program inside not found among its child windows then) and then
  its own (`Windows.UI.Core.CoreWindow` of `CalculatorApp.exe`); the new Paint and Notepad have windows of their own
  processes under `WindowsApps`; the search box was `SearchHost.exe`'s; Windows Terminal's title was the shell's path.
  The files' version information gave "Calculator" and "Microsoft Calculator", "Microsoft Edge", "Google Chrome", and
  nothing for Paint.
- **Its cost:** 1.8 seconds of processor in 49 minutes (0.06 %), a working set of 9 to 14 MB.
- **The legal notice** (`LegalNoticeCaption` and `LegalNoticeText`, an English and a Polish sentence in one text) was
  shown before the sign-in, and the automatic sign-in waited on it: nobody signed in until OK was pressed (a key sent
  to the machine), then `emp1` did.

**What it decides:** the service starts the helpers on its sessions' notices and its own look, never into a session
being closed, and takes a notice as a cue to read the sessions again, not its data; the lock is the service's (its
notice and `WTSSessionInfoEx`), the last input and the foreground the helper's; a frame of `ApplicationFrameHost.exe`
whose program isn't found counts as "a Store program"; the legal notice holds an automatic sign-in, so a computer that
signs in by itself shows the notice through the helper instead.

**Not tried:** a Remote Desktop session (Windows Pro allows one session at a time, and the host has no client), a remote
control's input (v2 isn't built), an elevated window seen from a filtered token (no elevated program was run in a
session), the unlock (it needs the password typed), a policy holding a legal notice of its own, Windows in English.

## Trial 54: the browsers' windows (v1.5, S2)

In `emp1`'s session: Edge 152, Chrome (Google's enterprise MSI) and Firefox (Mozilla's Polish installer), the two
checked to be signed by their makers before they were installed; in each a normal window, a private one and, in Edge and
Chrome, a site opened as an app (`--app=<address>`), on `example.com`, `.org` and `.net`. The trial program listed the
session's visible windows: their process, class and title, their process's private-window flags, and their AppUserModel
ID and relaunch name (from the window's property store, `SHGetPropertyStoreForWindow`).

- **Edge:** the normal window "Example Domain i jeszcze 2 strony — Profil 1 — Microsoft Edge", its suffix translated
  ("and 2 more pages"), with the profile's name, em dashes, and a zero-width space (U+200B) inside "Microsoft Edge";
  InPrivate "Example Domain — [InPrivate] — Microsoft Edge"; the app's window "Example Domain" alone, its
  AppUserModel ID `MSEdge.example.net_/` (the other two's `MSEdge`); a translation bubble ("Przetłumacz stronę z
  rosyjskiego?") a window of its own, with no AppUserModel ID.
- **Firefox:** "Example Domain — Mozilla Firefox" and, private, "Example Domain — Mozilla Firefox — tryb prywatny",
  its AppUserModel ID the normal one's with `;PrivateBrowsingAUMID` added.
- **Chrome:** "Example Domain - Google Chrome" (a hyphen, the suffix untranslated) and a window titled "Google Chrome";
  the Incognito window (the screen showed it, Chrome's first choice of a search engine over it) was one of the two,
  and neither the titles nor the AppUserModel IDs (`Chrome` for both) told which: the one titled with the page had a
  relaunch name ("Google Chrome"), the other none. The app's window "example.net_/" (`Chrome.example.net_/`).
- **The processes:** each browser's windows in one process, started with its first window's flags (Chrome's with
  `--app=`); a private window's own launch handed over and kept only a small dialog. A process's command line tells
  nothing of a window.

**What it decides:** Firefox's private windows are told by their AppUserModel ID, Edge's by "[InPrivate]" in their
title; a site opened as an app by its AppUserModel ID (the browser's, a dot and the address), counted under it; a
browser's window with no AppUserModel ID (a bubble) is left out; Chrome's Incognito window isn't told by anything tried:
asked, the owner decided (2026-12-24) that Chrome's titles are gathered only where the company turned Incognito off by
Chrome's policy, else its time counts under Chrome. The suffixes are each browser's own ("— <profile> — Microsoft Edge",
" - Google Chrome", " — Mozilla Firefox"), with Edge's "and N more pages" in each language and plural.

**Not tried:** UI Automation, which may tell Chrome's Incognito window; Windows in English; other Chrome channels, Brave
and Opera; an installed web app (Chromium gives it an AppUserModel ID of its own, not the address); a second Edge
profile; the browsers' policies that turn private windows off (`IncognitoModeAvailability`,
`InPrivateModeAvailability`).

## Trial 55: the programs started (v1.5, S3)

The audit of process creation turned on by its GUID (it was off), the command lines left off, the Security log read
after the 75 minutes of trials 53 and 54.

- **How many:** 1,302 events 4688 from 12:58 to 14:12, 1,169 in the busiest hour, about 800 bytes each in the log
  (5,366 records in 4.2 MB); the Security log's 20 MB, overwritten when full, hold about 25,000, a day of such use.
- **Whose:** a program the person started names them as the subject and no target (`emp1` and "-": Edge, Chrome,
  Firefox, Notepad, Paint); one Windows started for them names the computer's account as the subject and them as the
  target (`WM-TEST-PRO$` and `emp1`: `dllhost.exe`, `RuntimeBroker.exe`, `backgroundTaskHost.exe`, Calculator, Windows
  Terminal, `sihost.exe`, `userinit.exe`).
- **What else:** the command line's field empty in all; `TokenElevationType` %%1936, the default, for `emp1`'s (a
  standard account). Most of the person's are Windows' own helpers (`dllhost.exe` 43, `backgroundTaskHost.exe` 36,
  `rundll32.exe` 27, `RuntimeBroker.exe` 22) beside the programs (Edge 43, Firefox 14, Chrome 12: browsers start
  processes of their own).

**What it decides:** the person is the target where there is one, else the subject; the programs started are counted
apart from Windows' own (those under `C:\Windows` and its system packages); the Security log gets a larger size while
gathering is on, or its own history on the computer shortens to a day.

**Not tried:** an elevated program, a day of real work.

## Trial 56: SRUM's network table (v1.5, S4)

- **The copy:** `esentutl /y C:\Windows\System32\sru\SRUDB.dat /vss /d <copy>` in 15 seconds (a shadow copy made and
  removed), 2.5 MB; the copy's state "Dirty Shutdown", as Windows holds the database open.
- **go-ese** (Velocidex's, Apache-2.0, 0.2.0, the one Go reader found), on the host: it panicked in
  `SruDbIdMapTable` (a slice out of range in its tagged values) and gave 694,766 rows of a network table that holds 189,
  with impossible times. The database's format (0x620, 300, written by Windows' engine 9620) is newer than it reads.
- **Windows' own engine** (`esent.dll`, from Go through its functions, read-only, recovery off, the page size 4096 from
  the header): it refused the dirty copy (-550, `JET_errDatabaseDirtyShutdown`); after `esentutl /p` on the copy (2
  seconds, warning 595 "repaired"), it read the id map (832) and the network table (189 rows, 15 November to 24
  December) in 0.3 seconds.
- **The rows:** per hour, program, account and network interface; programs as devices' paths
  (`\device\harddiskvolume3\program files\mozilla firefox\firefox.exe`), services by name (`DoSvc`, `BITS`, `wuauserv`),
  Store packages by their names, accounts by SID; the most bytes under no program and no account (ids not in the map,
  not looked into); Delivery Optimization (`DoSvc`) under the signed-in person's SID.
- **Late:** the newest row's time 13:02 UTC (14:02 at the machine, in Central European time) when copied at 14:12, so
  written about every hour; Edge's few kilobytes at 13:36 weren't among the 15 programs listed, the others not looked
  at.

**What it decides:** the agent reads SRUM through Windows' own engine, no reader of anyone else's, from a shadow copy
repaired on the computer; a day's network goes once SRUM has written past its midnight (its times are UTC, the day the
computer's own; the next poll after 02:00 at the computer); services' rows are Windows', not a person's, so only
programs by their path count.

**Not tried:** a recovery with the database's logs instead of a repair (`esentutl /r`), whether the repair drops rows
(not compared with Windows' own view), a laptop on Wi-Fi (its rows' profiles).

## Trial 57: prints and power (v1.5, S5)

- **The PrintService log:** off, then turned on (`wevtutil sl Microsoft-Windows-PrintService/Operational /e:true`);
  `emp1` printed a page (PowerShell's `Out-Printer`) to Microsoft Print to PDF on a file port, so with no dialog. Event
  307 holds the job's id, the document's name ("Drukuj dokument", `Out-Printer`'s), the account, the computer, the
  printer, the port (here the file's path), the bytes and the pages (1); its user the account's SID; the job's other
  events (800, 805, 842, 603) beside it.
- **The battery report** (`powercfg /batteryreport /xml`) on the virtual machine: no battery, the capacities 0, and
  still 7 days of use as active and suspended stretches, all on the mains.

**What it decides:** from event 307 the account, the printer and the pages are kept; the document's name and the port
(which may be a file's path) are dropped on the computer; the battery report gives the power's stretches with or
without a battery.

**Not tried:** a print server's shared queue, a real printer's pages, a real laptop's battery.

## Trial 58: a Credential Provider of one's own (v1.5, F1)

On the test machine (Windows 11 Pro in Polish, 4096 MB), 2026-12-25: `trials/cp/wmtrialcp.cpp`, a Credential Provider
DLL built with mingw-w64 (Ubuntu's 13.0.0, `trials/cp/build.sh`), wrapping Windows' password provider with a field for
a code added to each of its tiles, and a filter in the same DLL leaving only this provider; `trials/cmd/wm2fa`, a SYSTEM
service checking a TOTP code for an account's SID through a local pipe (`\\.\pipe\wmtrial-2fa`, SYSTEM's and the
administrators', signed-in accounts read and write it, no one from the network), the secrets in a folder only SYSTEM
and the administrators open. A standard account `emp1` and the administrator `tester`, each with a TOTP secret; the
keys typed through QEMU, a Remote Desktop client (FreeRDP 3) in a throwaway container with no network, reaching port
3389 through SSH.

- **The build:** one DLL with no runtime of its own (libgcc and libstdc++ linked in), importing only Windows' DLLs
  (`KERNEL32`, `msvcrt`, `ole32`, `SHLWAPI`, `ADVAPI32`, `credui`); ASLR, high-entropy addresses and NX on. Two builds
  in two folders came out different at first (the link's time and an image base chosen from the output's path); with
  `-Wl,--no-insert-timestamp,--disable-auto-image-base` they were the same byte for byte.
- **The sign-in and the lock:** the tiles of `emp1` and `tester` with the password and "Code (Kod)" under it; a wrong
  code refused with the provider's message, the password kept in its field; the right code signed in. Locking and
  unlocking came as the sign-in's scenario (`CPUS_LOGON`, never `CPUS_UNLOCK_WORKSTATION`), each lock in a new
  `LogonUI.exe`. A code taken once was refused at the next unlock in its 30 seconds (`used-before`).
- **The automatic sign-in** (`AutoAdminLogon` with `DefaultPassword`) was refused, a code missing, and LogonUI tried it
  again about every 30 seconds until it was turned off: the provider stops it.
- **UAC's prompt** for `emp1` (asking for an administrator's password) ran the provider in `consent.exe` as SYSTEM: the
  code field under `tester`'s password, the elevation given after the agent said yes.
- **A prompt from the employee's own program** (`trials/cp/credprompt.c`, `CredUIPromptForWindowsCredentialsW`): the
  provider ran in `CredentialUIBroker.exe` as `emp1`, not in the program, and asked the service through the pipe. Its
  tile had no SID (a name typed in it), so the provider takes the account from the password provider's serialization
  itself (unpacked, the name looked up) and checks the code for that one; the prompt shows no message of a provider,
  only the code field emptied. With the right code the program got the credential, and `LogonUserW` took it.
- **The agent not running:** with the service stopped, a right code was refused (`no agent`): it fails closed.
- **The DLL gone, its registration left:** Windows showed its own password tile at the next lock, and the password
  alone unlocked. The same with Windows' password provider excluded by policy (`ExcludedCredentialProviders`), also
  after a restart: when no provider gives a tile, LogonUI falls back to the password one. The guard is the DLL's being
  there: who can delete it (the administrators, SYSTEM) gets around it.
- **Remote Desktop with Network Level Authentication:** the password alone passed the network's check (CredSSP, NTLM);
  in the session the filter sent the client's credential to this provider (`UpdateRemoteCredential`), the tile signed
  in at once with no code and was refused, and Windows ended the session at the message's OK. No way to give the code:
  with NLA on, Remote Desktop can't be used, and the password's being right is told to whoever tries.
- **Remote Desktop without it** (`UserAuthentication` 0, the client's TLS security): the remote sign-in screen with the
  name, the password and the code; signed in with the right code. That screen closes itself after about 30 seconds
  with nothing typed.
- **Safe mode** (`bcdedit /set {current} safeboot minimal`): neither the provider nor its filter loaded, Windows'
  password tile alone, `emp1` signed in with the password.
- **The way back when the provider fails:** SSH (a key, a network sign-in) and safe mode with the password stayed open;
  the virtual machine went back to its saved state at the end.

**What it decides:** a provider of wmanager's own works on Windows 11 for the sign-in, the unlock, UAC's prompt, the
prompts of programs and Remote Desktop without NLA, built reproducibly with mingw-w64; the code is checked for the
account in the serialization, not the tile's; it fails closed when the agent doesn't answer, and open when its DLL is
gone or in safe mode, so the agent checks the DLL and its registration and tells the server. NLA and the automatic
sign-in don't go with it.

**Found after, in a review of its code:** "fails closed" held only while no one else answered the pipe. Its access
list let any signed-in account make an instance of it, and the provider didn't ask who answered, so a program of
theirs could answer "ok"; and the filter left the scenarios it didn't name (PLAP's among them) to every provider.
Both fixed and tried in [trial 62](#trial-62-safe-mode-and-the-reviews-fixes-v15-f7).

**Not tried:** the recovery environment (its command prompt), a password's change (`CPUS_CHANGE_PASSWORD`) and an
expired password, a second monitor or a touch screen, Windows Hello's PIN beside it. The limit on wrong codes and the
TPM-sealed secret with the pipe came in trial 59, the "Other user" tile and a domain account in trial 61, safe mode
in trial 62.

## Trial 59: TOTP sealed by the TPM, and recovery codes (v1.5, F2 and F5)

On the test machine, 2026-12-25, trial 58's provider and service (`trials/cmd/wm2fa`, `tpm_windows.go` added): the
service (SYSTEM) makes an RSA-2048 key in the TPM at its start (Microsoft Platform Crypto Provider, decrypt only, not
exportable, its access list SYSTEM's only, as [trial 20](#trial-20-a-totp-secret-sealed-by-the-tpm-v2-trial-4)'s) and
writes its public key beside the secrets; an administrator seals each TOTP secret to it (`wm2fa secret`, the secret on
standard input), the service decrypts it in the TPM at each check. Three recovery codes for `emp1` (16 base32
characters, 80 bits, in groups of four), only their SHA-256 kept (`wm2fa recovery`).

- **Sealing:** each secret 256 bytes sealed, no secret left in the clear; after a restart the service opened the key
  again and `emp1` signed in with a code; a decryption in the TPM (swtpm) took 25 to 237 ms.
- **A code used twice** was refused while the service ran (trial 58); **after the service's restart, the same code was
  taken again** in its 30 seconds: the last step taken has to be kept on disk.
- **A code taken before the password is checked:** a right code with a wrong password (typed too early) was used up,
  and Windows refused the password after (`0xC000006D`). The code is checked first, the password by Windows after: the
  person sees which of the two was wrong.
- **The clock:** with the machine's clock 3 minutes ahead, the right code (by the host's clock) was refused; the
  service takes the step before and after only.
- **The limit:** after five wrong codes in five minutes, a right code was refused (`too-many`), as anyone at the screen
  can make it be for the account's owner.
- **Recovery codes:** one typed in the code field (with its dashes) unlocked, two left; the same one again was refused.
  The field shows what is typed in it.
- **On the way:** after a wrong password Windows' tile shows "Resetuj hasło", the password reset disk's wizard (no
  disk, nothing done): a password changed that way still needs the code.

**What it decides:** the TOTP secret sealed by the TPM and opened by the agent works with the provider, fast enough at
each check; the agent keeps the last step taken and the wrong tries on disk, and allows a step's drift each way (30
seconds); the recovery codes are kept as hashes and taken once, typed where the code goes.

**Not tried:** a clock set back (a code taken again after it), the limit across the person's accounts, the code field
hiding what is typed, a recovery code given by an administrator from the panel, the TPM cleared (the secrets lost).

## Trial 60: a smart card's key (v1.5, F4)

On the test machine, 2026-12-25, trial 59's provider and service (`trials/cmd/wm2fa`, `piv_windows.go` added), no card
at hand: a TPM virtual smart card in its TPM (swtpm), as [trial 49](#trial-49-a-smart-card-through-pkinit-identity-i5)'s
(`tpmvscmgr create /name wmtrial /pin default /adminkey random /generate`, the default PIN `12345678`; the reader
`ROOT\SMARTCARDREADER\0000`). `wm2fa piv-enroll <SID>`, run by the administrator over SSH (the PIN on standard input),
made an RSA-2048 key on the card for `emp1` through Microsoft's Smart Card Key Storage Provider (the PIN given as the
key's `SmartCardPin` property, everything silent, no window) and kept its public key (283 bytes) and its container's
name: a key alone, no certificate, no CA. At a sign-in the code field holds the card's PIN; the service (SYSTEM) opens
the key on the card, gives it the PIN, has it sign a random challenge's SHA-256 (PKCS #1 v1.5) and checks the signature
against the public key kept.

- **The right PIN:** `emp1` signed in, the card's signature checked in 162 ms; an unlock later in 243 ms.
- **A wrong PIN:** refused when it was given to the key (`0x8010006B`, `SCARD_W_WRONG_CHV`), in 700 ms.
- **No card:** the reader turned off (`Disable-PnpDevice`): refused at opening the key (`0x8010002E`, no reader), in 334
  ms. Turned back on, the next sign-in's signature took 474 ms.
- **The service reaches the card** from the sign-in screen: the key made in the administrator's SSH session was opened
  and used by SYSTEM, the card's PIN its only guard.
- **The field shows what is typed**, the PIN too (trial 59's code field).

**What it decides:** a smart card's key works as a second factor with the provider, checked by the agent against a
public key it holds, offline, with no certificate or CA; a missing card and a wrong PIN are told apart. Built, the PIN
goes in a field hiding what is typed.

**Not tried:** a real PIV card (the owner's key has no PIV applet), Windows' own smart card sign-in for local accounts
(EIDAuthenticate), the card's own lockout after wrong PINs (the service's five wrong ones came first), a card at a
Remote Desktop session, a key made by the employee themselves.

## Trial 61: a domain account (v1.5, F6)

On the test machine, 2026-12-25, its second card on trial 43's network and a new domain from `tests/trials/identity/dc`
(as [trial 44](#trial-44-a-domain-and-a-join-identity-i1)'s: Samba 4.25.4, the realm `AD.E2E.TEST`, its NetBIOS name
`E2E`): a user `dom1` made at the DC, the machine joined offline as `WM-DOM1` (`djoin /requestODJ`), trial 59's provider
and service set up before its restart, `dom1`'s TOTP secret sealed for its domain SID. Its tile came first on the
sign-in screen (`LastLoggedOnUser`), with the code field.

- **The DC up:** `dom1` signed in with its password and a code (event 4624, type 2).
- **The DC stopped** (its container), the session locked: the unlock took the password and a code, the code checked as
  for a local account; `dom1` signed out, a wrong code was refused, a right one signed in from the cache (4624, type 11;
  Netlogon's 5719, no DC). The agent answered at once each time; Windows took 57 to 90 seconds more, trying to reach the
  DC.
- **The account, told by its name:** the provider takes the account from the password provider's serialization and looks
  its name up (`LookupAccountNameW`). `E2E\dom1` was found with the DC up or stopped. `dom1@ad.e2e.test` typed in the
  "Other user" tile was found with the DC up and signed in; with the DC stopped, its lookup failed after 78 seconds
  (1789, the trust relationship failed) and the provider refused it (no account, so no code checked). A tile naming the
  domain by its DNS name's first label (`AD\dom1`, set up by hand) wasn't found either (1332) and was refused: the
  provider fails closed on a name it can't tell.

**Found on the way:** with the DC stopped, the machine's SSH server answered nothing for minutes (banner exchange timed
out) and was back once the DC was; not looked into. The machine's DNS set to the DC was kept, as in trial 44.

**What it decides:** a domain account works with the same provider and agent, at the console, the unlock and the cached
sign-in, offline; but the account is to be told without asking the DC: the agent maps the names it may be given
(`DOMAIN\name`, the UPN) to the SIDs it holds secrets for, from the signed state, rather than the provider asking
Windows for a lookup that waits for the DC.

**Not tried:** whether Windows itself takes a UPN from the cache with no DC (the provider refused before), a domain
account that never signed in on the computer, the password changed at the DC while the computer is offline, Remote
Desktop to a domain computer, the domain's own policies (the smart card required, a fine-grained password policy).

## Trial 62: safe mode, and the review's fixes (v1.5, F7)

On the test machine, 2026-12-25, after a review of trials 58 to 61's code had found two ways past the factor in it: the
agent's pipe gave signed-in accounts `GENERIC_WRITE`, which holds `FILE_CREATE_PIPE_INSTANCE`, so a program of theirs
could make an instance of the pipe and answer "ok", the provider not asking who answered; and the filter kept every
provider in the scenarios it didn't name, the pre-logon access one (PLAP, "Network sign-in") among them. Fixed in the
trial's code: the pipe SYSTEM's (`O:SY`), signed-in accounts given read and write only (`0x12019b`), the service's first
instance made with `FILE_FLAG_FIRST_PIPE_INSTANCE`; the provider opening it for identification only
(`SECURITY_IDENTIFICATION`) and answering nothing unless its owner is SYSTEM; the filter the same in every scenario.
Safe mode was decided to be tried (requirement 45's decisions, 2026-12-25): the service registered under `SafeBoot`, and
a guard in it signing out, in safe mode, any session of an account with a factor.

- **The fixes:** `emp1` signed in with its code as before. A program of `emp1`'s (a scheduled task in its session)
  making an instance of the pipe while the service ran was refused (access denied); with the service stopped it made the
  pipe, and the provider refused the unlock ("the pipe isn't SYSTEM's"), the fake server's answer never read. LogonUI
  asks the filter about the PLAP scenario at each sign-in screen (13 providers), and the filter kept its own provider
  alone; the "Network sign-in" button itself didn't show with a VPN connection added for all users.
- **The provider in safe mode:** with its CLSIDs (the provider's and the filter's) added under `SafeBoot\Minimal` and
  `SafeBoot\Network`, safe mode with networking still showed Windows' password tile alone, no code field: LogonUI loads
  its own password provider only, as Microsoft writes.
- **The guard:** the service, under `SafeBoot\Network`, started in safe mode (`SafeBoot\Option` 2), the TPM's key opened
  there too. `emp1` signed in with the password alone (4624, type 2, at 13:09:07.797); the service signed the session
  out (`WTSLogoffSession`) and Windows logged its end at 13:09:08.024, about 230 ms later: the sign-in screen came back
  with no desktop seen. The password was taken (its being right is told), the session not kept.
- **The way into safe mode without an administrator,** BitLocker on (TPM and a recovery password; the clean machine's
  device encryption finished and resumed): the sign-in screen's Shift and Restart led to the recovery environment with
  no sign-in. Its command prompt asked for the drive's recovery key ("the operating system's drive is locked"). Its
  Startup Settings restarted the machine, which switched itself off with no screen seen; the same menu asked for once
  from Windows (`onetimeadvancedoptions`) showed why: BitLocker's screen first, "a recovery key is needed to reach the
  startup settings", and with none typed the machine switched itself off after a while.
- **An administrator's way:** `bcdedit /set {current} safeboot network` from Windows, BitLocker on, started safe mode
  with no key asked; the guard ran there as before.

**What it decides:** safe mode can't run the provider, but the agent runs there and signs out at once a session of an
account with a factor, so the password alone opens no desktop; with BitLocker on (v1.2), the way into safe mode and the
recovery environment's command prompt from the sign-in screen need the drive's recovery key, which only the company's
administrators have, and an administrator's own way (`bcdedit`) is an administrator's. So the gap is closed for everyone
but the administrators, who can remove the DLL anyway. The agent's pipe is SYSTEM's, checked by the provider, and the
filter acts in every scenario.

**Not tried:** a sign-in in safe mode before the agent's start (the guard signs out a session it finds on starting, not
seen), the guard's start without networking (`SafeBoot\Minimal`, registered but not booted), a fake server holding the
pipe's name before the agent starts (the agent then can't make its first instance; the provider refuses the fake, so it
fails closed), the "Network sign-in" itself with a provider of PLAP's, safe mode on a domain computer.

## Trial 63: a card's own certificate, offline (v1.5, F8)

On the test machine, 2026-12-25, asked for by the owner's decision on a smart card (both ways, per company): trial 62's
provider and service (`trials/cmd/wm2fa`, `pki.go`, `pkica.go` and `cardcert_windows.go` added), trial 60's TPM virtual
smart card and the key `piv-enroll` made on it for `emp1`. A company's PKI in small on the host (`wm2fa ca-new`,
`ca-issue`, `ca-crl`, a throwaway ECDSA P-256 CA deleted after): certificates for the card's public key, the UPN
`emp1@company.test` as an otherName in the subject alternative names and the smart card sign-in's extended key usage, as
a Windows CA issues them (OpenSSL reads the same code's certificate so); revocation lists. `wm2fa piv-put-cert` wrote
one onto the card with its key (`NCryptSetProperty`, `SmartCardKeyCertificate`, the PIN given); `piv-cert-trust` gave
the service the CA and a list, `piv-cert-account` the account's UPN. At a sign-in the service reads every certificate on
the card (`NCryptEnumKeys`, the same property read, no PIN needed), checks the first with Go's `crypto/x509` against the
CA it holds (the chain, the dates, the client's key usage, the UPN, the list's signature, its next update and the
serial), and only then gives the PIN to that certificate's key and has it sign a challenge, checked against the
certificate's public key. Nothing is fetched: no CA, DC or list's address is asked.

- **At the sign-in screen, the network cut** (QEMU's link down): `emp1` signed in with its password and the card's PIN,
  LogonUI's ask checked in 872 ms (the card's first use since the start), event 4624 type 2.
- **Through the pipe** (the provider's ask, the administrator's PowerShell): the right PIN `ok` (155 ms), a wrong one
  `no pin` (`0x8010006B`, 85 ms).
- **Refused before the PIN is given,** so no card's PIN try is spent: the certificate's serial in the list
  (`cert-revoked`), a list past its next update (`crl-old`), a list signed by another CA (`crl-bad`), a certificate
  expired (`cert-expired`), one from another CA (`cert-other-ca`), one for another UPN (`cert-other-account`); each
  answered in 58 to 147 ms. The good certificate put back: `ok`.

**What it decides:** a card's own certificate works as the second factor offline, the agent holding the company's CA and
its last revocation list, so the signed state can carry both; Windows' chain engine and its fetching are not used. What
the trial's rule leaves open for the design: how long a list past its next update is taken (here: not at all, every card
refused until a newer one comes, which offline can mean days), who fetches the list (the agent from the CA's address, or
the server, signed into the state), and a card holding several certificates (here the first that passes).

**Not tried:** a real card and a real company CA (Windows Server's AD CS), a list with many entries, a CA chain with an
intermediate, the card's certificate used by Windows' own smart card sign-in at the same time.

## Trial 64: the failure modes (v1.5, F9)

On the test machine, 2026-12-25, asked for by the design's review before 45b: trial 63's provider and service, the
provider given a switch for this trial only (`HKLM\SOFTWARE\wm-trial-2fa`, `CpFail`: 1 its object not made, 2 each
scenario declined, 3 no tile, 4 the tiles' count failing), and the design's proposed rule for a prompt naming another
host's account (its domain neither one of this computer's names nor its domain, nor an account Windows' lookup finds:
passed on unchecked, never in UAC's prompt). The service's failure action was a restart after 2 seconds. `emp1` and
the administrator `tester` had TOTP secrets, `emp1` recovery codes too; the automatic sign-in was off.

- **A provider failing at the sign-in screen:** with its object not made (1), LogonUI listed 12 providers, its own
  missing, the filter kept none, and LogonUI showed Windows' own password tile, no code field: `emp1` signed in with the
  password alone (4624, type 2, at 21:37:29). A first try there was refused as a wrong password (4625, `C000006A`),
  though the password checked right over SSH; with a simpler one set, the same tile signed in. With each scenario
  declined (2), no tile (3) or the count failing (4), the sign-in screen showed no tile and no field, only the power
  and accessibility buttons: no one could sign in, and Windows' own tile didn't come back.
- **The other scenarios** (2): the lock screen was as empty, Windows 11 asking the providers about the sign-in's
  scenario there too (no unlock scenario in any of the trials' logs); UAC asking an administrator for credentials
  (`ConsentPromptBehaviorAdmin` 1) showed no field, only "No".
- **The session guard,** written after the first result as the design proposes it: the service is told of each
  session's sign-in and unlock (`SERVICE_ACCEPT_SESSIONCHANGE`); one by an account with a factor that LogonUI got no
  "ok" for, for that SID, within the minute before is signed out (`WTSLogoffSession`), an unlock disconnected
  (`WTSDisconnectSession`: the session kept, the sign-in screen back); each "ok" is taken once. With the object not
  made (1), `tester`'s unlock with the password alone on Windows' tile was disconnected within the same second, and
  `emp1`'s new sign-in so was signed out. `tester` coming back to the disconnected session with the password alone,
  which Windows tells as an unlock, was disconnected again. With the provider whole, `emp1`'s sign-in with its code
  (told 1,381 ms after the "ok") and its unlock (372 ms after) were kept.
- **A password expired at the sign-in,** as `employee-join` leaves it ("never expires" off, "expired" set): a wrong code
  was refused with no change screen shown. The right code was taken, then came Windows' "the password must be changed"
  (`0xC0000224`) and its change screen: the old password, the new one twice and the code field again. The change with a
  new code went through (the agent asked again, `ok`): "the password was changed". Windows' own sign-in after it came
  with the code field empty and was refused, so the new password and a new code were typed once more, then it signed
  in.
- **The agent stopped** (`sc stop`): `emp1` and the administrator `tester`, each with the right password and code, were
  refused (`no agent`, the pipe not there), the provider showing the wrong code's message. With its process killed, the
  service manager logged it (7031, at 22:01:05.423) and the service ran again at 22:01:10, the 2 seconds' delay and its
  start (the TPM's key opened) included.
- **The way back with the agent broken** (disabled and stopped): the sign-in screen's Shift and Restart, the recovery
  environment, Troubleshoot, Command Prompt. The machine's BitLocker had a TPM and a recovery password but was still
  encrypting, its protection off, so no key was asked, and no account either: the command prompt opened as
  Administrator at once (Windows 11 24H2). A script there (`reg load` of the system drive's SOFTWARE hive, the
  provider's and the filter's registrations deleted, `reg unload`), then Continue: Windows' own password tile, and
  `tester` signed in with the password alone. With BitLocker's protection on, the same command prompt asks for the
  recovery key first (trial 62).
- **A prompt naming another host's account** (Windows' own, `CredUIPromptForWindowsCredentials`, in a program of
  `tester`'s): `OTHERHOST\bob` was passed on unchecked, as proposed (its lookup `ERROR_NONE_MAPPED`), and
  `WM-TEST-PRO\emp1`, this computer's, was asked for its code and refused with none. But `localhost\emp1`,
  `127.0.0.1\emp1` and `OTHERHOST\emp1`, with `emp1`'s password, were passed on unchecked too, and Windows took each as
  the local `emp1` (`LogonUser`, interactive, succeeded): on a computer not joined to a domain, an account whose domain
  Windows doesn't know is checked against the computer's own accounts.

**What it decides:** a provider failing in its scenario, the agent stopped and the agent's check failing leave no one
in; but the provider's object not made brings Windows' own tile back, as a missing DLL does (trial 58), so the session
guard is needed outside safe mode too, and it works: a session the agent gave no code for is ended, or sent back to the
sign-in screen, within the second. The service manager's restart covers the agent's crash in seconds; with the agent
broken, the provider's registration is removed offline from the recovery environment, which BitLocker's protection
guards with the recovery key: without it anyone at the computer gets an administrator's command prompt. A password's
change at the sign-in works with the code, and Windows' sign-in after it asks for the code again. The rule for another
host's account can't go by the name typed: any host's name with a local account's name and password is that account.

**Not tried:** the DLL itself failing to load (its filter then gone too, every provider back; the guard as with its
object not made), a provider crashing inside LogonUI, a sign-in in the seconds of the agent's restart (refused, as with
it stopped), the session guard with a fast user switch or Remote Desktop, or at a first sign-in making its profile (its
`ok` then older, the minute's bound perhaps too short), a domain computer, the prompt's other forms (the Remote Desktop
client's, a drive mapped with other credentials).

## Trial 65: the owner's FIDO2 key (v1.5, F3)

On the host, 2026-12-28, the owner at the key, each touch asked for in the chat: a Feitian BioPass FIDO2, a fingerprint
key, its info `U2F_V2`, `FIDO_2_0` and `FIDO_2_1_PRE`, with `clientPin` true (a PIN set), `uv`, `up` and `rk` true. The
trial's CTAP2 code (`wm2fa fido-try` on its hidraw device), the same the test machine's service runs, had been tested
against a key in software only (its tests, `ctap_test.go`).

- **CTAP2 with a PIN set:** a credential not resident, only a touch asked, was refused at once, "PIN required" (0x36),
  and so with the `uv` option asking the key's own fingerprint. A token by the key's own verification (ClientPIN's
  subcommand 6, CTAP 2.1's) was refused as malformed (0x12): its 2.1_PRE has no such token (no `uvToken` or
  `pinUvAuthToken` option). An assertion with a credential the key had made (below), only a touch asked, came back
  after the key's own 10 seconds as "PIN required" too, touched with the enrolled finger, with another one, and with
  `uv` asked; untouched it timed out, and another credential's id gave "user action timeout" (0x2f) after 10 seconds.
- **U2F** (CTAP1's APDUs in `CTAPHID_MSG`): its register, sent again while the key answers "conditions not satisfied"
  (6985), every 200 ms, made a credential with a touch alone, no PIN (2.1 to 21.5 s from the start to the touch): a
  96-byte key handle and a P-256 key, its attestation (`fido-u2f`) not checked. Its authenticate (the touch enforced)
  signed with a touch alone in 1.5 to 5.8 s, the signature right over the application's hash, the presence flag, the
  counter and the challenge, the counter one up each time; a finger not enrolled was taken as well: the fingerprint
  isn't checked, a touch is a touch. Untouched it timed out (41 tries in 10 s); another credential's handle was refused
  at once ("wrong data", 6a80), no touch asked. An untouched try 3 seconds after a touched one passed at 2.9 s (touched,
  or a touch the key kept); 12 seconds after, it timed out. The first runs' check, the challenge hashed once more,
  failed on the real key though the key in software had passed it: the key in software now has a PIN set and answers
  U2F too, and the tests cover that way.
- **In the test machine:** the key given to it through QMP (QEMU's `u2f-passthru`, the machine running), the service
  (SYSTEM) opened it and the enrolment for `emp1` took the U2F way, CTAP2 refusing it for the PIN; the key answered
  "conditions not satisfied" 210 times in the minute, untouched, the owner away. The machine was stopped with its setup
  kept; the sign-ins there are left. Tried again on 2026-12-30 from that setup: the key given to the machine and seen
  there ("HID-compliant fido"), the enrolment's minute passed untouched (274 tries), the owner called away; the
  machine stopped with its setup kept, the sign-ins left for before 45a.

**What it decides:** this key, its PIN set (as a key set up in Windows or a browser usually has), gave no assertion in
CTAP2 without its PIN, not even for a touch alone, though CTAP 2.0 lets a key sign with a touch alone then, and its
fingerprint doesn't stand for the PIN without CTAP 2.1's token, which this key's firmware hasn't. U2F gives a touch
alone with no PIN, and the same credential is the one CTAP2 asks the PIN for; but a fingerprint key then checks no
finger. So the factor is the key's touch (the key at hand), or the key's PIN at each sign-in. The owner's choice
(2026-12-28): an administrator picks, per company, with exceptions per group and per person.

**Not tried:** the sign-ins in the test machine (a touch, none, the key taken away, a recovery code), the PIN's way
(only a credential's making with it written, the PIN from a file, untried; no assertion with the PIN written), a key
with a PIN set and no U2F, other makers' keys, a key without a PIN through CTAP2 (the key in software only), a key with
CTAP 2.1's token by its fingerprint.

## What the trials decide

- **The installer's tag** (the superfluous certificate) works with Windows' strict check: the plan stays.
- **The computer's key in the TPM**, for SYSTEM, through NCrypt: the plan stays; the software provider is the
  fallback without a TPM.
- **The release certificate:** SmartScreen blocks a downloaded installer without reputation, so the proposal (a
  publicly trusted certificate) stands; asked before stage 3.
- **v1.2 (trials 22 to 26):** the design stands, with BitLocker's lock in the agent's order (protection resumed and
  the exit code checked, as a suspended drive refuses it) and the wipe trying `reagentc /enable` before its fallback.
  Changed after them (decided 2026-12-06, [v1.2](v1.2.md)): on Windows Home the `bitlocker` item finishes device
  encryption with a key on the server, a lock is a shutdown at each start, and the wipe is done as on Pro.
- **v2 (trials 27 and 28):** privacy mode 2 on RustDeskIddDriver built from its source, signed by a certificate the
  computer trusts, stands for 42a, with the fork's fix; Flutter's own engine showed no crash on the test machine, and
  is to be checked on a computer with a GPU before RustDesk's engine is dropped.
- **v1.3 (trials 29 to 41):** the design stands, with these changes made to it: an employee's account is made in the
  order the trial found (`New-LocalUser -NoPassword`, "password required" set, then the minimum length), never touched
  by `net user`; the leaver's copy leaves EFS files out and lists them, in backup mode without the restartable one;
  Defender's events are sent by their ids. Loki's own retention leaves the heads' tenant whole (trial 34). The syslog
  receivers' messages are read by rsyslog, Filebeat and, with the decoders in `docs/siem/wazuh/`, Wazuh; a refused
  client certificate is now seen after the handshake (trial 35); Splunk reads them from rsyslog's files with the
  add-on in `docs/siem/splunk/` (trial 36); OpenTelemetry's Collector and Loki read the OTLP receivers' records
  (trial 37). SSO (trial 39): Keycloak and Authentik give their groups by name and an honest `auth_time`; the second
  factor is a connection's own list of `amr` values (Keycloak's `otp` once its flow names it, Authentik's `mfa`); and
  Authentik ignores `max_age`, so the panel checks `auth_time` itself. Entra ID is taken by its documentation
  (decided 2026-12-12: no trial). SAML (trial 40): crewjam/saml stays, a signature required and each assertion's id
  kept (it takes a response twice), the groups gathered from every attribute of their name, the second factor a
  connection's list of `AuthnContextClassRef` values (Keycloak proves none, nor Google by a sample), and a fresh
  sign-in judged by `AuthnInstant` (decided 2026-12-13): Authentik's SAML ignores `ForceAuthn` and dates `AuthnInstant` by its
  assertion's offset, so OIDC is recommended for it; Google Workspace is taken by its documentation, its `ForceAuthn`
  and `AuthnInstant` known only once a real Workspace tries them. The reset (trial 41) works on Home as on Pro,
  asking nothing, and leaves the system drive a new volume: the old recovery password opens nothing.
- **v1.4 (trial 43):** the design stands for discovery, SNMP and the magic packet's sending, done in the agent's Go
  through Windows' own functions (PowerShell's network cmdlets, as SYSTEM, were too slow in that run on a busy
  machine). Changed after it
  (decided 2026-12-17, [v1.4](v1.4.md#33-drivers-and-bios)): a BIOS is found and installed from its maker's catalog
  by the agent itself, with no maker's tool (Lenovo's Thin Installer searches only a repository made for it).
- **Still open:** the FIDO2 trial with a real key (trial 1), once there is one.

## Trial 66: the helper and the service's side (v1.5, 44a-2)

On the test machine (Windows 11 Pro in Polish, 4096 MB, Edge 159), on 2026-12-30: the gathering as the service runs
it (`winagent.Activity`, by the test `TestActivityTrial`, run as SYSTEM by a task for 14 minutes, the sessions read
every 30 seconds, not on notices: a test isn't a service), the helper the agent's own program
(`wmanager-agent.exe activity`, in a folder under Program Files the users may run and not change). The standard
account `emp1`, its description the mark `wmanager:e:` and an id, signed in at the console; a task in its session
started Notepad and typed into it, left it 80 seconds, typed again, started Calculator, Edge on `example.com` and an
InPrivate window on `example.org`, and locked the session; it was unlocked by its password typed at the console, then
signed out (`logoff`) and in again.

- **The folder:** the first run refused to start, as the agent's check of its folders does: the trial's folder under
  `ProgramData` let the users change it. The days went to a folder of their own after.
- **The helper:** started in `emp1`'s session as `emp1`; at the sign-out it ended with the sign-out's code
  (0x40010004, 23 seconds after `logoff`), and wasn't started into the session being closed (no 0xC0000142 as in
  trial 53); started in the new session at the next look, 34 seconds after the sign-in (the service's notices would
  start it at once).
- **The sums:** 248 seconds active, as the steps' times give them: Notepad 80 (15 typed, then 60 of the 80 quiet ones
  still under a minute since the last key), Calculator 20 (its own window, `CalculatorApp.exe`, its name
  "Calculator"), Edge 129, and 20 with no foreground window (the desktop of the new session, just signed in). Edge's
  page title "Example Domain" (29 seconds) and "Bez tytułu" ("Untitled", 5 seconds, the page loading); the InPrivate
  window's time under Edge with no title; nothing active while the session was locked, and Edge's InPrivate window
  active again for the minute after the unlock (the typed password is input). The profile's name in the title, "Profil
  1", is the one in Edge's `Local State` (`profile.info_cache`), which the helper reads.
- **Not gathered:** 28 seconds, the sign-out's: the helper's samples stopped at `logoff`, before Windows ended it. The
  service now leaves a stretch under a minute uncounted until it ends, and that one before a sign-out's end not at all.
- **Notepad's name:** the new Notepad (`WindowsApps\...\Notepad.exe`) has no description or product name in its
  version information, as Paint in trial 53: its time counts under its path alone.

**What it decides:** the service's side as built ([The statistics' gathering](agent.md#the-statistics-gathering)),
with the sign-out's stretch not counted as not gathered.

**Not tried:** the service's own notices with the gathering (the agent's service takes them, part 44e runs the
gathering in it), a Remote Desktop session, an elevated window, Chrome and Firefox (their titles as trial 54 saw them
are the tests' cases), a second Edge profile, Windows in English.

## Trial 67: the programs started and the audit set back (v1.5, 44b-1)

On the test machine `pro` (Windows 11 Pro, Polish), 2026-12-30: the gathering run as SYSTEM by a task
(`TestActivityTrial`), on for its first minutes and off for its last two, the sources read every minute; `emp1` an
employee's account signed in, its steps in its session by a task (Notepad, Calculator, a copy of `whoami.exe` in its
profile's `AppData\Local` run three times, `cmd.exe`, Edge). Three runs; the last two with the steps.

- **Set:** found the audit of process creation off (0) and the Security log at 20 MB; at the first read the audit on
  (success) and the log at 196,608 KB, Windows' own functions refused nothing as SYSTEM.
- **Set back:** at the first read after gathering stopped, the audit off and the log at 20 MB again, as `auditpol`
  and `wevtutil gl Security` showed after; `sources.json` kept the period and the bookmark, the settings as found gone.
- **Counted for `emp1`:** Edge 5, the profile's program 3 (`%USERPROFILE%\AppData\Local\wm-trial67\tool67.exe`),
  Notepad 2 and Calculator 1 (the Store's, under `WindowsApps`: the person's), and as Windows' own `calc.exe` (the
  launcher), `cmd.exe`, the trial's `powershell.exe` and the compiler its `Add-Type` ran (`csc.exe`, `cvtres.exe`),
  `RuntimeBroker.exe`, `taskhostw.exe`, `backgroundTaskHost.exe`, `SoftLandingTask.exe` (under `SystemApps`) and
  others; the run without steps counted only Windows' own in the background (`backgroundTaskHost.exe` 7). Nothing
  of SYSTEM's own nor of the trial's process.
- **A slow start:** in the last run, the helper's first start took about 25 seconds from the look that started it
  (new program files, the first runs of each: Windows Defender's scan, most likely), and that stretch counted as not
  gathered (26 s), as a session without a helper's samples does; the service's log now names each stretch not
  gathered.
- **The CI's runner:** the same set and set back (its audit found on already), the events of the program it started
  read after the bookmark.

**What it decides:** nothing new: the rules of trial 55 hold as built.

**Not tried:** a policy setting the audit back while gathering is on (the next read sets it again), an elevated
program, a computer with the audit on by a policy before.

## Trial 68: the prints and the print log cleared (v1.5, 44b-2)

On the test machine `pro` (Windows 11 Pro, Polish), 2026-12-30, the gathering run as in trial 67 (on for its first
minutes, off for its last two, the sources read every minute); a printer to a file (`PDF-file`, the Microsoft Print
To PDF driver on a file's port), the PrintService log turned off and cleared before; `emp1` printed two documents
with `Out-Printer`, one a page, one 150 lines.

- **Counted for `emp1`:** `PDF-file`, 2 jobs and 3 pages; no document's name, no port, in the days' sums.
- **The log:** found off, turned on at the first read; cleared once the read after the prints was kept (the log
  held 14 records then, none after); at the first read after gathering stopped, set back off.
- **The clear:** Windows wrote it in the System log (104, the log's name, by `SYSTEM`); the v1.2 security events
  read after it gave none: the agent's own clear left out.
- **Also:** the helper's first start of new program files took 5 seconds this time (25 in trial 67).

- **Again, after the review's fixes** (the same day, the print log cleared before the trial): `emp1`'s first print
  counted (1 job, 1 page); the read once gathering stopped cleared the log (read to its record 21), and only then set
  it back off; again no `log_cleared` in the security events. The prints after the period's end weren't written: the
  log was off. The log's records went on from 15 after its clear (trial 68's first run had left 14): Windows keeps
  numbering a cleared log, as v1.2 found for the others. The first read of the empty log had kept 0 as its bookmark,
  so the next read gave records 1 to 14 as lost: an empty log's first read keeps no bookmark since.

**What it decides:** nothing new: the rules of trial 57 hold as built.

**Not tried:** a print server's queue, a real printer's pages, a print between the read and the clear (the clear
waits for the next read then), a print still printing when the log is set off (its 307 written after: not
counted, as it ended after the period).

## Trial 69: power, a hibernation and the battery report (v1.5, 44b-3)

On the test machine `pro` (Windows 11 Pro, Polish, no battery), 2026-12-30.

- **Its sleep states:** none but hibernation: standby (S3) is turned off by its display adapter (Microsoft's basic
  one), S0 low power idle not in its firmware. Hibernated (`shutdown /h`), started again, it resumed.
- **The events:** Kernel-Power 42 (entering, state 5), 107 (resumed), 566 (its sessions); Power-Troubleshooter 1
  with the sleep's and the wake's time (UTC), the state (5, hibernation), the wake's source (none here).
- **The battery report:** `Batteries` empty; recent usage's entries with their time, length (in 100 ns), `Ac` and
  type: `Active`, `Suspend` (the machine off as well as hibernated: the hours it was stopped between trials too) and
  `ReportGenerated` (its length not one). History's weekly entries too, not read.
- **Gathered:** the gathering run on for 7 minutes (the sources every minute), the machine hibernated 3 minutes in,
  for 13 minutes, so past the gathering's end, and started again: the first read after it closed the period (the
  change seen at a read), read the return and the report. The computer's row: 1 hibernation, 12.9 minutes asleep,
  3.75 minutes active on the mains (from the period's start to the hibernation: the report's stretch after the wake
  began after the read that closed the period), none on battery.
- **Fast Startup:** turned on (hibernation on, `HiberbootEnabled` 1), `shutdown /s /hybrid` still booted cold on the
  machine (Kernel-Boot 27, its type 0), with no Power-Troubleshooter event. A resume from hibernation is type 2;
  Fast Startup's boot would be type 1 (Microsoft's), which the agent takes as the computer off.

**What it decides:** sleeps come from the events, not the report's suspended stretches (off time too); a change of
gathering made while the computer sleeps is seen at its first read after it (part 44e may give the change's time).

**Not tried:** a real laptop's battery (its capacities and cycles, time on battery), standby (S3), modern standby
(S0 low power idle), Fast Startup's boot itself (whether it writes a Power-Troubleshooter event).

## Trial 70: SRUM's network read by the service (v1.5, 44b-4)

On the test machine `pro` (Windows 11 Pro, Polish), 2026-12-31, the Windows tests run as `SYSTEM` by a task, the
last 40 days taken as gathered.

- **SRUM:** the copy through a shadow copy, its repair and its read in 2 minutes 29 seconds (the shadow copy most of
  it, the machine slow that night; 15 seconds in trial 56); the copy's folder removed after.
- **Read:** 1,056 ids, 379 rows of the network table; 20 counted, `emp1`'s programs by their path on 30 December:
  Edge (`C:\program files (x86)\microsoft\edge\application\msedge.exe`, 1.0 MB sent, 2.7 MB received), OneDrive
  under `%USERPROFILE%` and 8 others; services' and packages' rows and other accounts' left.
- **Power, again:** the three hibernations of trial 69's day read (their boots of type 2), no Fast Startup.

- **Again, after the review** (the rows decided up to a floor, the read in a goroutine of its own): the first read
  1 minute 33 seconds, 301 rows after the floor (the last 10 days taken as gathered), the newest at 23:27 UTC, 16
  counted (none of the last two hours' or of an hour partly before the period); the second, at once, 89 rows after
  the new floor (the last two hours'), none counted: no row twice. A Windows program run in the person's account
  (`C:\windows\system32\wermgr.exe`) is theirs by its path, as the design has it.
- **On CI** (Windows Server): SRUM's database has no network table; the read (3 seconds, 219 ids) has none to count.

**What it decides:** nothing new: trial 56's way holds in the service. SRUM's paths are lower case (the programs
started keep Windows' own case): the server compares them so.

**Not tried:** a day of real work's network, a laptop on Wi-Fi, a read while SRUM writes (the shadow copy is the
database at one moment).

## Trial 71: the notice's window and the sign-in's legal notice (v1.5, 44e-3b)

On the test machine `pro` (Windows 11 Pro, Polish), 2027-01-01 and 02, the Windows tests run as `SYSTEM` by a task,
the employee's account `emp1` signed in by Windows itself (`AutoAdminLogon`), as on a computer whose sign-in can't
show the notice.

- **The window** (`wmanager-agent activity-notice`, started by the gathering's side as the service starts it): shown
  at the first look, in `emp1`'s session and as `emp1`, the notice of 10 languages of 4,000 characters each (40,515
  characters) whole in its text to scroll, the Polish letters as they are, the caption cut at the window's width
  with an ellipsis, the OK focused. Alt+F4 doesn't close it. Enter on the OK, and a click on it, gave the OK, told
  at once: counted, no window again; not counted (`WMANAGER_NOTICE_REFUSE=1`), shown again a minute later; ended by
  killing its process (which the employee may do, the process being theirs), shown again a minute later.
- **Found and fixed:** Tab and Enter did nothing once in the text: a multi-line edit control keeps them, the window
  being no dialog. The window takes them itself: Tab the text and the OK in turn, Enter the OK.
- **The sign-in's legal notice:** the agent's of 10 languages (40,517 characters) shown whole at the sign-in, to
  scroll by the wheel to its end, the caption on three lines.
- **Winlogon's older place** (`Winlogon\LegalNoticeCaption` and `LegalNoticeText`): its notice is shown while the
  policy's place is empty, and hidden once the policy's holds one. The agent's would hide a company's notice kept
  there, so such a one holds the sign-in as an automatic sign-in does (`LegalNotice.Held`: true with it, false
  without it and with no automatic sign-in), and the window shows the agent's.
- **A `REG_MULTI_SZ` text:** shown by Windows (its first line). The agent reads it as not text, another's: left as
  it is, the window showing the agent's.

**What it decides:** nothing new: the window's way holds, and a notice in Winlogon's older place counts as the
company's own.

**Not tried:** the window in a Remote Desktop session, with two employees signed in at once, at a high DPI; Windows
signing in by itself after an update's restart (ARSO: does the legal notice hold it, is its sign-in counted?); the
whole in the service with a signed state, left to the stage-8 test before 2.0.

## Trial 72: the sealing key in the TPM, as SYSTEM (v1.5, 45a-4)

On the test machine `pro` (Windows 11 Pro, Polish, swtpm), 2027-01-02, `TestSealKeyLive` of `agent/internal/winagent`
run as `SYSTEM` by a task, and as the elevated administrator over SSH:

- **Found and fixed: the TPM's usage.** A key made with "Key Usage" set to decryption alone (as trial 20's) read back
  `0x3` (decryption and signing) from the TPM's provider: it takes its own usage, `PCP_KEY_USAGE_POLICY`, and
  without it makes a key that does both. So the agent refused the key it made (`ErrSealKeyMadeWrong`), as it should.
  With `PCP_KEY_USAGE_POLICY` set to an encryption key (`NCRYPT_PCP_ENCRYPTION_KEY`) before it is finalized, the key
  reads back `0x1`, made and opened again.
- **Found and fixed: another kind of key.** The TPM's provider refuses an ECDSA key's export as RSA as not supported,
  where the software one says it is of a bad type: an ECDSA key of the name would have been kept and the error given
  at each start. The kind is now read first, as the key store names it (`Algorithm Group`).
- **Made as SYSTEM:** an RSA-2048 key in the TPM, its security `O:SYD:PAI(A;;FA;;;SY)`, not exportable, for
  decryption alone; the same opened again by `SealKey` and by the commands' `OpenSealKey`, decrypting what was sealed
  to it.
- **The elevated administrator:** refused the key (`NTE_PERM`), both by the commands' way and by the service's, which
  keeps it, deleting nothing.
- **After a restart, as SYSTEM:** the same key, not made again, opening what was sealed to it before.
- **The tests of the keys** (`TestKeyLifecycle`, `TestRSAKeyLifecycle`, `TestSealKey`, `TestKey`, as the
  administrator) in the TPM: all passing once the two were fixed (on CI, with no TPM, they run in the software store
  only).

**What it decides:** nothing new: the sealing key as designed holds in the TPM, SYSTEM's alone.

**Not tried:** `wmanager-agent seal` and `open` from a group's script of a signed state, between two computers:
left to the stage-8 test before 2.0 (the agent's tests run them with a server and states).

## Trial 73: the provider and the agent's pipe, at the sign-in (v1.5, 45b-1)

On the test machine `pro` (Windows 11 Pro, Polish), 2027-01-02: `wmanager-cp.dll` built from
`agent/internal/cpdll/src` (mingw-w64 13, as a developer's build; the release's is Debian's) and registered by hand,
its words in Polish in `HKLM\SOFTWARE\wmanager\SecondFactor`; the pipe served by `ServeSecondFactor` and
`secondfactor.Checker` as SYSTEM (`TestSecondFactorLive` of `agent/internal/winagent`, a task), `emp1` covered with a
TOTP secret in a folder of SYSTEM's and the administrators', `tester` not covered. The keys and clicks typed through
QEMU, the codes made on the host.

- **The build:** the same bytes from two folders; with `-Werror` no warning; the DLL imports only Windows' own DLLs;
  ASLR, high-entropy addresses and NX on.
- **Locking and unlocking `emp1`:** the tile with "Hasło" and "Kod" (the registry's word); a wrong code refused with
  the agent's message "Kod jest nieprawidłowy." (`wrong-code`), no code "Wpisz kod z aplikacji uwierzytelniającej."
  (`no-code`); the right code unlocked, asked by `S-1-5-18` (LogonUI) in the scenario `logon`, the account read from
  the serialization; the same code at the next lock refused, "Ten kod został już użyty: poczekaj na następny."
  (`used-before`).
- **`tester`, not covered,** refused at the sign-in screen before Windows checked its password (a wrong one typed):
  "To konto nie może się logować na tym komputerze." (`not-covered`).
- **The agent not serving:** a right code refused, "Agent wmanagera nie odpowiada: nie można sprawdzić logowania."
- **A program of `emp1`'s own** (a task in its session, .NET's pipe client at the identification level): the asker read
  as `emp1` from its token; its own account with no code and a wrong one refused, `tester` passed unchecked; making an
  instance of the pipe while the agent served refused ("access denied").
- **Found and fixed: the name taken.** With the agent not serving, `emp1`'s program made the pipe itself and
  answered "ok": the provider took no answer from it (its owner not SYSTEM) and refused the sign-in, as it should; but
  the agent, starting then, couldn't make the pipe, so no one would sign in while that program ran. The trial's fix,
  the agent ending the program holding the name unless SYSTEM's (tried: it ended `emp1`'s process and served, and
  `emp1` unlocked with the right code), was replaced after 45b-1's review, which found ways around it: the pipes'
  names are now under `ProtectedPrefix\Administrators`, where a signed-in account can't make a pipe ([trial
  73b](#trial-73b-the-pipes-under-the-administrators-prefix-v15-45b-1-after-its-review)).
- **Found and fixed: the code in clear.** The code field was a text field, the code shown as typed; now a password's
  (`CPFT_PASSWORD_TEXT`), shown as dots.
- **Fields and keys:** Tab from the password goes to its submit arrow, not to the code, so the trial clicked the code
  field; Enter in the code field submits.

**What it decides:** the provider of 45b-1 and the agent's pipe work at the sign-in and in a program's prompt, fail
closed, and keep another program from answering or holding the name.

**Not tried:** UAC's prompt (trial 58's provider showed `consent.exe` as SYSTEM), Remote Desktop, the "Other user"
tile with a UPN, a computer of a domain, the automatic sign-in (trial 58: refused, tried again every 30 seconds): the
provider registered by the agent itself and its words written by it (45b-4), the tries' limits (45b-2), the session
guard (45b-3).

## Trial 73b: the pipes under the administrators' prefix (v1.5, 45b-1 after its review)

On `pro` again, 2027-01-02, after 45b-1's review replaced the ending of a program holding the pipe's name (trial 73)
with two pipes whose names are under `ProtectedPrefix\Administrators`: the same setup as trial 73, the DLL and
`TestSecondFactorLive` of the reworked code, `ServeSecondFactor` as SYSTEM with the agent's own security descriptors.

- **A signed-in account can't take the names.** `emp1` (a standard user, in its session), with nothing served:
  making `ProtectedPrefix\Administrators\wmanager-2fa`, `…\wmanager-2fa-programs` or any other name there refused
  ("access denied to the path"); a name outside the prefix made. The same while the agent served.
- **The agent, as SYSTEM, made both** and served them.
- **The programs' pipe** asked by `emp1`'s program: its own account with no code `no-code`, with a wrong one
  `wrong-code`, `tester` passed unchecked, the asker read as `emp1`.
- **The sign-in's pipe** opened by `emp1`'s program: access denied (SYSTEM's alone).
- **The unlock** through the sign-in's pipe, asked by `S-1-5-18`: a wrong code refused with its message, the right
  code `checked` and the session unlocked.
- **Seen:** a right code with a mistyped password spends its step: the agent's `ok` comes before Windows checks the
  password, so the next try needs the next code (30 seconds). After a wrong password the tile shows "Reset password"
  and the code field moves down.

**What it decides:** the names under the prefix hold: no signed-in account answers for the agent or keeps a name from
it, with nothing ended; the sign-in's pipe is SYSTEM's alone.

**Not tried:** UAC's prompt through the sign-in's pipe (consent.exe runs as SYSTEM, trial 58), a program's
prompt with the provider inside it (`CredUIPromptForWindowsCredentials`), Remote Desktop.

