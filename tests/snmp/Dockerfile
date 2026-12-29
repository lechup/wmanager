# The SNMP tests' device (v1.4, part 38b): a printer's and a NAS's objects read by agent/internal/snmp's tests, over
# v2c and v3 (docs/agent.md "Its SNMP"). Built and run by README.md's commands, and by CI.
FROM alpine:3.22.8@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
# net-snmp-tools: snmpget, to know it answers before the tests start
RUN apk add --no-cache net-snmp net-snmp-tools
COPY snmpd.conf /etc/snmp/snmpd.conf
EXPOSE 161/udp
ENTRYPOINT ["snmpd", "-f", "-Lo", "-C", "-c", "/etc/snmp/snmpd.conf", "udp:161"]
