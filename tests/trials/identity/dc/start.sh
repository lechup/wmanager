#!/bin/sh
# The trials' DC: provisioned once, on the address it is given only, NetBIOS off, under a name of its own; chrony beside
# it signs the time it serves (MS-SNTP, through Samba's ntp_signd); then Samba in the foreground. Its administrator's
# password comes from /dc/secret/adminpass, a file of the trial's, set after provisioning through Samba's Python API:
# never on a command line.
set -eu
addr=${1:?usage: start.sh <address> [name] [forwarder]}
name=${2:-wmdc1}
forwarder=${3:-192.168.77.1}
# The address is the router's to give, this container having no NET_ADMIN:
#   docker exec <router> ip addr replace <addr>/24 dev tap0
ip addr show | grep -q "inet $addr/" || { echo "no $addr here: give it in the router first" >&2; exit 1; }
# Sharing the router's network, Docker gives this container the router's own resolv.conf and hosts: rewriting them
# would point the router's dnsmasq at this DC, which forwards back to it (a loop). This container's own instead
# (SYS_ADMIN lets it unmount Docker's), its DNS itself, its name its own address.
for f in /etc/resolv.conf /etc/hosts; do umount "$f" 2>/dev/null || true; done
# Still Docker's (the unmount refused: no SYS_ADMIN, another security profile): writing them would make the loop
for f in /etc/resolv.conf /etc/hosts; do
    if grep -q " $f " /proc/self/mountinfo; then
        echo "$f is still Docker's (shared with the router): stopping" >&2; exit 1
    fi
done
printf 'nameserver %s\nsearch ad.e2e.test\n' "$addr" > /etc/resolv.conf
printf '127.0.0.1 localhost\n%s %s.ad.e2e.test %s\n' "$addr" "$name" "$name" > /etc/hosts
if [ ! -f /var/lib/samba/private/sam.ldb ]; then
    rm -f /etc/samba/smb.conf
    # No --adminpass: Samba makes a random one (its lines naming a password kept out of the log), replaced below
    if ! samba-tool domain provision --realm=AD.E2E.TEST --domain=E2E --server-role=dc --dns-backend=SAMBA_INTERNAL \
        --host-name="$name" --host-ip="$addr" --option="netbios name = $(echo "$name" | tr '[:lower:]' '[:upper:]')" \
        --option="interfaces = $addr" --option="bind interfaces only = yes" --option="disable netbios = yes" \
        --option="dns forwarder = $forwarder" > /tmp/provision.log 2>&1; then
        grep -iv password /tmp/provision.log >&2; exit 1
    fi
    grep -iv password /tmp/provision.log || true; rm -f /tmp/provision.log
    cp /var/lib/samba/private/krb5.conf /etc/krb5.conf
fi
# At every start, so a start that failed here leaves no password nobody knows
python3 - <<'PY'
from samba.samdb import SamDB
from samba.auth import system_session
from samba.param import LoadParm
lp = LoadParm(); lp.load_default()
db = SamDB(url='/var/lib/samba/private/sam.ldb', session_info=system_session(), lp=lp)
db.setpassword('(sAMAccountName=Administrator)', open('/dc/secret/adminpass').read().strip(), False)
print("the administrator's password set from its file")
PY
# Samba makes ntp_signd only at its first start: made here first, for chrony's group to reach its socket
install -d -o root -g _chrony -m 750 /var/lib/samba/ntp_signd
cat > /etc/chrony/chrony.conf <<CONF
bindaddress $addr
allow 192.168.77.0/24
local stratum 10
ntpsigndsocket /var/lib/samba/ntp_signd
driftfile /var/lib/chrony/chrony.drift
CONF
# A container stopped and started keeps /run: the last run's pid file would stop chronyd if its number is taken now
rm -f /run/chrony/chronyd.pid
chronyd -x -f /etc/chrony/chrony.conf
echo "dc ready: $addr ($name)"
exec samba --foreground --no-process-group --debug-stdout
