# The identity trials' containers

The containers of the identity trials ([Identity](../../../docs/identity.md#the-trials-planned), their results in
[Trials](../../../docs/trials.md)). Each runs on trial 43's network only (its router `tests/trials/v14-lan`), where
the test machine reaches it through its second card (`WM_VM_LAN` of `tests/vm/vm.sh`); none puts a port on the host's
own network, which other projects share.

`dc/` is a domain controller: Samba's AD DC (Debian trixie-backports, 4.25 when tried), the realm `AD.E2E.TEST`,
with chrony beside it serving signed time (MS-SNTP through Samba's `ntp_signd`). It shares the router's network
(`--network container:`), so its address is given in the router. It needs `SYS_ADMIN` and nothing more: Samba keeps
the files' NT ACLs in `security.*` attributes, and provisioning fails without it; the same right lets `start.sh`
replace the `resolv.conf` and `hosts` Docker shares with the router by the DC's own (its DNS itself, its name its
address), leaving the router's untouched. Its administrator's password is a file of the trial's, generated for it,
set after provisioning through Samba's Python API, never on a command line:

```sh
repo=$(git rev-parse --show-toplevel) secret=$HOME/.cache/wmanager-identity-secret
docker build -q -t wmanager-e2e-dc:trial "$repo/tests/trials/identity/dc"
(umask 077; mkdir -p "$secret"
 python3 -c "import secrets; print('Wm1-' + secrets.token_urlsafe(18))" > "$secret/adminpass")
docker exec wmanager-e2e-lan ip addr replace 192.168.77.2/24 dev tap0
docker run -d --name wmanager-e2e-dc --label com.docker.compose.project.working_dir="$repo" \
    --network container:wmanager-e2e-lan --cap-add SYS_ADMIN -v "$secret:/dc/secret:ro" \
    wmanager-e2e-dc:trial 192.168.77.2 wmdc1
```

The DC forwards the names outside its domain to the router (192.168.77.1), whose dnsmasq asks Docker's. The machine
gets the router's DNS from DHCP, so its DNS is set to the DC by hand (`Set-DnsClientServerAddress`). An offline join's
blob is made in the DC with Samba's own tool, the password given through `PASSWD_FILE`:

```sh
docker exec -e PASSWD_FILE=/dc/secret/adminpass wmanager-e2e-dc net offlinejoin provision -U Administrator \
    domain=AD.E2E.TEST machine_name=WM-DOM1 savefile=/tmp/odj.txt
```

brought to the machine (`docker cp` out of the DC, then `vm.sh copy`), loaded there with `djoin /requestODJ /loadfile
<file> /windowspath %SystemRoot% /localos`, then a restart. The DC sets its administrator's password from the file at
each start, so a new file takes effect at the DC's next start.
