#!/bin/bash
# Entry point of a trial client container: Xvfb, a session bus, RustDesk's config pointing only at
# the trial server, then the role. ROLE=controlled runs RustDesk's server (the side being
# controlled); ROLE=controller only prepares the display, the connection is started by docker exec.
set -u
export DISPLAY=:0
export HOME=/root
Xvfb :0 -screen 0 1280x800x24 -nolisten tcp >/var/log/xvfb.log 2>&1 &
for _ in $(seq 50); do xdpyinfo >/dev/null 2>&1 && break; sleep 0.1; done
eval "$(dbus-launch --sh-syntax)"
echo "export DBUS_SESSION_BUS_ADDRESS='$DBUS_SESSION_BUS_ADDRESS'" >/root/env.sh
echo "export DISPLAY=:0" >>/root/env.sh

CFG=/root/.config/rustdesk
mkdir -p "$CFG"
cat >"$CFG/RustDesk2.toml" <<EOF
rendezvous_server = ''
nat_type = 0
serial = 0

[options]
custom-rendezvous-server = '${RS_HOST}'
relay-server = '${RS_HOST}'
key = '${RS_KEY}'
enable-lan-discovery = 'N'
direct-server = 'N'
${EXTRA_OPTS:-}
EOF
cat >"$CFG/RustDesk_local.toml" <<EOF
[options]
enable-udp-punch = 'N'
enable-ipv6-punch = 'N'
enable-webrtc = 'N'
enable-tcp-punch = 'N'
EOF

if [ "${ROLE}" = controlled ]; then
  # Something recognisable to look for on the controller's screen.
  xsetroot -solid '#1f6f8b' 2>/dev/null || true
  xterm -geometry 60x12+80+80 -fa Monospace -fs 20 -bg '#ffd23f' -fg black \
    -e bash -c 'echo; echo "  CONTROLLED PEER"; echo "  relay trial"; echo; while true; do date "+  %H:%M:%S"; sleep 1; done' &
  xclock -geometry 300x300+800+300 -update 1 &
  rustdesk --server >/var/log/rustdesk-server.out 2>&1 &
  # A random permanent password, kept in a file and never printed.
  head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 14 >/root/pw
  chmod 600 /root/pw
  for _ in $(seq 60); do
    sleep 1
    out=$(rustdesk --password "$(cat /root/pw)" 2>&1) && echo "$out" | grep -q Done && break
  done
  echo "password set: ${out:-none}" >/var/log/password.out
fi
exec sleep infinity
