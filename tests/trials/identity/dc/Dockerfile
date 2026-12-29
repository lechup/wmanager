# The identity trials' domain controller: Samba's AD DC from Debian trixie-backports, with chrony for signed NTP,
# provisioned at its first start (start.sh). Run on trial 43's network only, never with the host's ports:
# --network container:<the trial's router>, --cap-add SYS_ADMIN (Samba keeps NT ACLs in security.* attributes).
FROM debian:13.8@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c
RUN echo 'deb http://deb.debian.org/debian trixie-backports main' > /etc/apt/sources.list.d/backports.list \
 && apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends -t trixie-backports \
      samba samba-ad-dc samba-ad-provision winbind krb5-user smbclient ldb-tools python3-samba chrony iproute2 procps \
 && rm -rf /var/lib/apt/lists/*
COPY start.sh /dc/start.sh
ENTRYPOINT ["/bin/sh", "/dc/start.sh"]
