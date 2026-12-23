# v1.4's network trial

Trial 43 of [Trials](../../../docs/trials.md#trial-43-discovery-snmp-wake-on-lan-and-the-makers-catalogs-v14): a
test machine with a second network card, cabled to a network of its own, whose router is a container. The pieces:

| File | What it is |
| --- | --- |
| `Dockerfile`, `start.sh` | the router: a tap device carried over UDP to QEMU, DHCP and DNS, NAT, the devices |
| `snmpd.conf` | its SNMP agent: v2c and v3, only read, a printer's toner; the trial's throwaway secrets |
| `ssdp.py` | an SSDP device answering M-SEARCH, its description on port 8080 |
| `trialnet/` | discovery, SNMP and the magic packet in Go, as the agent does them (a module of its own) |
| `dellcat.ps1` | a model's BIOS updates in Dell's catalog (`CatalogPC.xml`) |

Run (the host's free memory checked first, as for every machine of `tests/vm/vm.sh`):

```bash
repo=$(git rev-parse --show-toplevel)
docker build -t wmanager-e2e-lan:trial tests/trials/v14-lan
docker run -d --name wmanager-e2e-lan --label com.docker.compose.project.working_dir="$repo" \
  --cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 wmanager-e2e-lan:trial 172.17.0.1 55446
lan=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' wmanager-e2e-lan)
smbios='type=0,vendor=LENOVO,version=GLET99WW (2.53 ),date=05/21/2019'
smbios+=';type=1,manufacturer=LENOVO,product=20AN00C1MS,version=ThinkPad T440p,family=ThinkPad T440p'
smbios+=',sku=LENOVO_MT_20AN_BU_Think_FM_ThinkPad T440p;type=2,manufacturer=LENOVO,product=20AN00C1MS'
WM_VM_LAN="172.17.0.1:55446=$lan:5555" WM_VM_SMBIOS="$smbios" tests/vm/vm.sh start pro
out=${TMPDIR:-/tmp}
(cd tests/trials/v14-lan/trialnet && GOOS=windows go build -o "$out/trialnet.exe" .)
tests/vm/vm.sh ssh pro 'New-Item -ItemType Directory -Force C:\wm-e2e | Out-Null'
tests/vm/vm.sh copy pro "$out/trialnet.exe" C:/wm-e2e/trialnet.exe
```

Then, on the machine, `trialnet.exe <its address on 192.168.77.0/24> wm-e2e-v2c wme2ev3 wm-e2e-auth-pass
wm-e2e-priv-pass <a MAC address to wake>` from a scheduled task as SYSTEM, its output sent to a file; `docker logs
wmanager-e2e-lan` shows what reached the router (the magic packets among it). Afterwards: `tests/vm/vm.sh stop pro`
and `docker rm -f wmanager-e2e-lan`.

Dell's catalog, for `dellcat.ps1` (on the machine, which reaches the internet through its first card):

```powershell
Invoke-WebRequest -UseBasicParsing https://downloads.dell.com/catalog/CatalogPC.cab -OutFile C:\wm-e2e\dell.cab
New-Item -ItemType Directory -Force C:\wm-e2e\dellx | Out-Null
expand.exe C:\wm-e2e\dell.cab -F:* C:\wm-e2e\dellx   # expand.exe names the file it unpacks after the CAB
Move-Item -Force C:\wm-e2e\dellx\dell.cab C:\wm-e2e\CatalogPC.xml
powershell -NoProfile -ExecutionPolicy Bypass -File C:\wm-e2e\dellcat.ps1 -Model 5490
```

The router's arguments after QEMU's address and port: what its log shows (tcpdump's filter; all but the cable's own
datagrams by default). Stage 8's full test runs it too (`TestFullOnWindowsVM`, as `wmanager-e2e-lan:e2e`), its log
without TCP.

The port 55446 is QEMU's end of the cable, on Docker's bridge (172.17.0.1). A datagram from the container reached
QEMU only after QEMU had sent one (seen in a test; likely the host's firewall), which Windows does as soon as the
card is up.
