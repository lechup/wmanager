#!/bin/sh
# The trials' router (docs/trials.md, v1.4): tap0 is the network's cable, its Ethernet frames carried to and from the
# test machine's second adapter as UDP datagrams (QEMU's -netdev socket,udp=), one frame each. On it: DHCP and DNS
# (dnsmasq), the way out (NAT through the container's own network), SNMP (snmpd: v2c and v3), mDNS (avahi), SSDP
# (ssdp.py), NetBIOS (nmbd) and a printer's port 9100. Its arguments: the address and port QEMU listens on, and what
# its log shows of the cable (tcpdump's filter: all but the cable's own datagrams when not given; stage 8's full test
# leaves TCP out, the machine's downloads may come through here).
set -eu
peer=${1:?usage: start.sh <qemu host> <qemu port> [tcpdump filter]}
port=${2:?usage: start.sh <qemu host> <qemu port> [tcpdump filter]}
shown=${3:-not port 5555}
gw=192.168.77.1

# The cable: a tap carried over UDP; its MAC address one of a maker's (not a locally administered one), as a router's
socat -d TUN:$gw/24,tun-type=tap,tun-name=tap0,iff-up,iff-no-pi UDP-DATAGRAM:$peer:$port,bind=:5555 &
for _ in $(seq 1 50); do ip link show tap0 >/dev/null 2>&1 && break; sleep 0.1; done
ip link set dev tap0 down
ip link set dev tap0 address 00:16:3e:77:00:01
ip link set dev tap0 up
ip addr replace $gw/24 dev tap0

# The way out: the machine's traffic NATed through the container's network
iptables -t nat -A POSTROUTING -s 192.168.77.0/24 -o eth0 -j MASQUERADE

dnsmasq --interface=tap0 --bind-interfaces --dhcp-range=192.168.77.100,192.168.77.150,12h \
    --dhcp-option=option:router,$gw --dhcp-option=option:dns-server,$gw --domain=lan.e2e.test \
    --log-dhcp --log-facility=- &

/usr/sbin/snmpd -f -Lo -C -c /lan/snmpd.conf udp:$gw:161 &

mkdir -p /run/dbus && dbus-daemon --system --fork
cat > /etc/avahi/services/ipp.service <<'EOF'
<?xml version="1.0" standalone='no'?>
<!DOCTYPE service-group SYSTEM "avahi-service.dtd">
<service-group><name>Printer E2E</name>
  <service><type>_ipp._tcp</type><port>631</port></service>
  <service><type>_pdl-datastream._tcp</type><port>9100</port></service>
</service-group>
EOF
sed -i 's/^#*host-name=.*/host-name=printer-e2e/; s/^#*allow-interfaces=.*/allow-interfaces=tap0/; s/^#*use-ipv6=.*/use-ipv6=no/' \
    /etc/avahi/avahi-daemon.conf
avahi-daemon --daemonize --no-drop-root

cat > /etc/samba/smb.conf <<'EOF'
[global]
netbios name = NAS-E2E
workgroup = WORKGROUP
interfaces = tap0
bind interfaces only = yes
EOF
nmbd --daemon --no-process-group

python3 /lan/ssdp.py $gw &

# A printer's raw port and its web page
socat TCP-LISTEN:9100,bind=$gw,fork,reuseaddr SYSTEM:true &
socat TCP-LISTEN:631,bind=$gw,fork,reuseaddr SYSTEM:true &

echo "lan ready: $gw on tap0, frames to $peer:$port"
# What crosses the cable, for the trial to read (docker logs)
exec tcpdump -n -l -i tap0 "$shown"
