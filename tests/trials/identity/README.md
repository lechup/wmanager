# The identity trials' containers

The containers of the identity trials ([Identity](../../../docs/identity.md#the-trials-planned), their results in
[Trials](../../../docs/trials.md)). Each runs on trial 43's network only (its router `tests/trials/v14-lan`), where
the test machine reaches it through its second card (`WM_VM_LAN` of `tests/vm/vm.sh`); none puts a port on the host's
own network, which other projects share.

`dc/` is a domain controller: Samba's AD DC (Debian trixie-backports, 4.25 when tried), the realm `AD.E2E.TEST`,
with chrony beside it serving signed time (MS-SNTP through Samba's `ntp_signd`). It shares the router's network
(`--network container:`), so its address is given in the router; it needs `SYS_ADMIN` (Samba keeps the files' NT
ACLs in `security.*` attributes, and provisioning fails without it), nothing more. Its administrator's password is a
file of the trial's, generated for it and never on a command line:

```sh
repo=$(git rev-parse --show-toplevel) secret=$HOME/.cache/wmanager-identity-secret
umask 077
docker build -q -t wmanager-e2e-dc:trial tests/trials/identity/dc
mkdir -p "$secret" && python3 -c "import secrets; print('Wm1-' + secrets.token_urlsafe(18))" > "$secret/adminpass"
docker exec wmanager-e2e-lan ip addr add 192.168.77.2/24 dev tap0
docker run -d --name wmanager-e2e-dc --label com.docker.compose.project.working_dir="$repo" \
    --network container:wmanager-e2e-lan --cap-add SYS_ADMIN -v "$secret:/dc/secret:ro" \
    wmanager-e2e-dc:trial 192.168.77.2
```

The machine's DNS is then the DC (192.168.77.2), which forwards the rest to the router. An offline join's blob is
made in the DC with Samba's own `net offlinejoin provision` (the administrator's password given through
`PASSWD_FILE`), loaded on the machine with `djoin /requestODJ /loadfile <file> /windowspath %SystemRoot% /localos`.
