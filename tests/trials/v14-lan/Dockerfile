# The v1.4 trials' network (docs/trials.md): a router on a network of its own, which a test machine joins through
# QEMU's socket network (UDP), with the devices a discovery looks for. Built and run by README.md's commands.
FROM alpine:3.22.8@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache socat dnsmasq iptables iproute2 net-snmp tcpdump python3 avahi dbus samba-server
COPY start.sh ssdp.py snmpd.conf /lan/
RUN chmod +x /lan/start.sh
ENTRYPOINT ["/lan/start.sh"]
