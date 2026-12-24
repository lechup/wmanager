#!/bin/sh
# The trials' DC: provisioned once (its administrator's password from /dc/secret/adminpass, a file of the trial's,
# never on a command line of the host), on the address it is given only, NetBIOS off; chrony beside it signs the
# time it serves (MS-SNTP, through Samba's ntp_signd); then Samba in the foreground.
set -eu
addr=${1:?usage: start.sh <address> [forwarder]}
forwarder=${2:-192.168.77.1}
# The address is the router's to give, this container having no NET_ADMIN:
#   docker exec <router> ip addr add <addr>/24 dev tap0
ip addr show | grep -q "inet $addr/" || { echo "no $addr here: give it in the router first" >&2; exit 1; }
if [ ! -f /var/lib/samba/private/sam.ldb ]; then
    rm -f /etc/samba/smb.conf
    samba-tool domain provision --realm=AD.E2E.TEST --domain=E2E --server-role=dc --dns-backend=SAMBA_INTERNAL \
        --host-ip="$addr" --adminpass="$(cat /dc/secret/adminpass)" \
        --option="interfaces = $addr" --option="bind interfaces only = yes" --option="disable netbios = yes" \
        --option="dns forwarder = $forwarder"
    cp /var/lib/samba/private/krb5.conf /etc/krb5.conf
fi
# Its own tools find the domain through its own DNS (net offlinejoin provision needs it)
printf 'nameserver %s\nsearch ad.e2e.test\n' "$addr" > /etc/resolv.conf
chgrp _chrony /var/lib/samba/ntp_signd && chmod 750 /var/lib/samba/ntp_signd
cat > /etc/chrony/chrony.conf <<CONF
bindaddress $addr
allow 192.168.77.0/24
local stratum 10
ntpsigndsocket /var/lib/samba/ntp_signd
driftfile /var/lib/chrony/chrony.drift
CONF
chronyd -x -f /etc/chrony/chrony.conf
echo "dc ready: $addr"
exec samba --foreground --no-process-group --debug-stdout
