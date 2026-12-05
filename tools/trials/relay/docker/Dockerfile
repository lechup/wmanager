FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
COPY rustdesk-1.5.3-x86_64.deb /tmp/rustdesk.deb
RUN apt-get update \
 && apt-get install -y --no-install-recommends /tmp/rustdesk.deb \
      xvfb xdotool x11-apps x11-utils x11-xserver-utils imagemagick dbus-x11 xterm \
      procps iproute2 net-tools ca-certificates fonts-dejavu-core libgl1 libegl1 \
 && rm -rf /var/lib/apt/lists/* /tmp/rustdesk.deb
COPY entry.sh /entry.sh
RUN chmod +x /entry.sh
ENTRYPOINT ["/entry.sh"]
