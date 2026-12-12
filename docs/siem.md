# The events in a SIEM

v1.3, requirement 21c ([its design](v1.3.md#21-export-to-a-siem-the-event-receivers)). A company's syslog receiver
([Event receivers](server.md#event-receivers)) gets its events ([The company's events](server.md#the-companys-events))
over TLS, one syslog message each, the event's JSON or a CEF line. This document is what a SIEM gets, and how
Elastic, Wazuh, Microsoft Sentinel and Splunk read it; trial 35 ([Trials](trials.md)) checked it against rsyslog,
Filebeat and Wazuh.

## The connection

- **Its address** is a host and a port (`siem.example.com:6514`), public unless `WMANAGER_PRIVATE_TARGETS=allow`, as
  the webhooks'. TLS 1.2 at least; the receiver's certificate is checked against the system's roots, or against the
  CA pasted on the page (PEM: one certificate or more).
- **A client certificate**, when the SIEM takes only the senders it knows: the server makes its key (P-256), which
  never leaves it, and a certificate signed by that key (`CN=wmanager`, `O=` the company's id, `OU=` the receiver's
  name, for client authentication), valid a year. The page shows the certificate, to put on the SIEM as one it
  trusts (rsyslog's CA file, Filebeat's `certificate_authorities`), and warns from 30 days before its end. "A new
  certificate" makes another at once, which the SIEM trusts from then on: the events refused meanwhile wait (tried
  again each minute, kept 7 days) and none is lost.
- **Each turn** (every 10 seconds, when there are events) is one connection: the events written one after another, at
  most 100, then the connection closed. A receiver refusing the client certificate often says so only after the
  handshake, or only closes the connection (rsyslog does): the server reads the connection a second before it
  writes, and its end or a TLS alert there is a refusal, shown on the page as the receiver's error. An event goes at
  least once: one sent again has the same `seq` (CEF's `externalId`).

## The messages

Framed as RFC 5425 says (the message's length in octets, a space, the message: rsyslog's `imtcp`, syslog-ng's
`syslog()` source and Filebeat's `framing: rfc6587` take it), each an RFC 5424 message:

```
<132>1 2026-12-12T09:30:00.000000Z wm.example.com wmanager - alert - CEF:0|wmanager|wmanager-server|1|...
```

- the facility `local0` (16), and a severity by the event (the table below);
- the event's time in UTC; `HOSTNAME` the host of `WMANAGER_PUBLIC_URL` (`-` without one); `APP-NAME` `wmanager`;
  no `PROCID`; `MSGID` the event's type; no structured data; the message, the event's JSON or its CEF line, in UTF-8.

| Event | syslog severity | CEF severity |
| --- | --- | --- |
| `alert` `started` | 4 warning | 6 |
| `alert` `ended` | 5 notice | 3 |
| `security` | 4 warning | 6 |
| `computer` `lost_step` | 4 warning | 7 |
| `computer` `enrolled`, `removed` | 5 notice | 3 |
| `run` `failed` or `refused` (its `status`) | 4 warning | 5 |
| `run` otherwise | 6 informational | 2 |
| `audit` | 6 informational | 3 |
| `gap` | 4 warning | 5 |
| `report`, `company`, `test` | 6 informational | 1 |

### JSON

The event as the webhooks get it, with its company:

```json
{"company": {"id": "...", "name": "Acme"}, "seq": 41, "at": "2026-12-12T09:30:00Z", "type": "alert",
 "kind": "started", "data": {"computer": "...", "computer_name": "OFFICE-01", "kind": "disk", ...}}
```

A `gap` has `from` and `to` (the numbers no longer kept) and no `seq`; the data of each type is in [The company's
events](server.md#the-companys-events). An audit entry's `entry` is exactly as hashed, so the JSON format is the one to
check the audit log's chain with off the server.

### CEF

`CEF:0|wmanager|wmanager-server|1|<type>.<kind>|<type> <kind>|<CEF severity>|<extensions>`. The device version, 1, is
the version of these fields (it changes when they do), not the server's. Each extension is one of CEF's own dictionary
(ArcSight's), so a SIEM maps it without being told: Microsoft Sentinel's `CommonSecurityLog` columns (a unit test holds
each key to Microsoft's mapping), and the ECS fields Filebeat's `decode_cef` gave in trial 35. A pipe and a backslash
are escaped in the header; an equals sign, a backslash and the line breaks in a value (`\=`, `\\`, `\n`, `\r`); a value
has 1023 characters at most.

| Key | Every event | Sentinel | Elastic |
| --- | --- | --- | --- |
| `rt` | the event's time (milliseconds) | `ReceiptTime` | `cef.extensions.deviceReceiptTime` |
| `cat` | its type | `DeviceEventCategory` | `cef.extensions.deviceEventCategory` |
| `act` | its kind | `DeviceAction` | `event.action` |
| `externalId` | its number, `seq` (none for a `gap`) | `ExternalID` | `cef.extensions.externalId` |
| `dvchost` | the server's host | `DeviceName` | `observer.hostname` |
| `cs1`, `cs1Label=companyId` | the company's id | `DeviceCustomString1` | `cef.extensions.deviceCustomString1` |
| `cs2`, `cs2Label=companyName` | the company's name | `DeviceCustomString2` | `cef.extensions.deviceCustomString2` |

| Type | Keys (the label of a `cs`/`cn` key in brackets) |
| --- | --- |
| `alert` | `dhost` the computer's name; `cs3` (computerId); `cs4` (alertKind); `msg` the subject and detail; `start`, `end` (milliseconds) |
| `audit` | `suser` the actor (`account:...`, `token:...`); `cn1` (auditSeq); `cs5` (entryHash); `msg` the entry's details (JSON) |
| `security` | `dhost`; `cs3` (computerId); `cs4` (log); `cn1` (eventId); `cn2` (record); `msg` the event's fields (JSON) |
| `computer` | `dhost`; `cs3` (computerId); a lost computer's `cs4` (step), `cs5` (mark), `msg` its detail |
| `run` | `cs3` (computerId); `cs4` (job) or `cs4` (action) and `cs5` (runId); `outcome` its status; `cn1` (exitCode); `cn2` (tookMs); `msg` its reason |
| `report` | `msg` the month |
| `gap` | `cn1` (from); `cn2` (to); `msg` |

Sentinel's columns for the rest: `dhost` `DestinationHostName`, `suser` `SourceUserName`, `outcome` `EventOutcome`,
`msg` `Message`, `start` `StartTime`, `end` `EndTime`, `cs3` to `cs5` `DeviceCustomString3` to `5`, `cn1` and `cn2`
`DeviceCustomNumber1` and `2`, each label in the column of its name and `Label`. Elastic's: `destination.domain`,
`source.user.name`, `event.outcome`, `event.start`, `event.end`, and `cef.extensions.*` by the keys' full names.

## Receiving them

### rsyslog

In front of a SIEM that reads files or takes plain syslog (Wazuh, Sentinel's forwarder, Splunk's), with the TLS of
trial 35 (8.2404, GnuTLS): the receiver's certificate signed by the CA pasted on the page, and the client certificate
wmanager shows in the CA file.

```
global(
  DefaultNetstreamDriver="gtls"
  DefaultNetstreamDriverCAFile="/etc/rsyslog.d/wmanager-trust.pem"   # the client certificate (and other CAs)
  DefaultNetstreamDriverCertFile="/etc/rsyslog.d/server.pem"
  DefaultNetstreamDriverKeyFile="/etc/rsyslog.d/server.key"
)
module(load="imtcp" StreamDriver.Name="gtls" StreamDriver.Mode="1" StreamDriver.AuthMode="x509/certvalid")
input(type="imtcp" port="6514" ruleset="wmanager")
ruleset(name="wmanager") {
  action(type="omfile" file="/var/log/wmanager.log" template="RSYSLOG_FileFormat")
}
```

### Elastic

Filebeat (or Elastic Agent's TCP input) takes them itself, as trial 35 ran it (8.15.3): the RFC 5424 header in
`log.syslog.*`, the CEF line in `cef.*` and ECS fields, the JSON in `wmanager.*`.

```yaml
filebeat.inputs:
  - type: tcp
    host: "0.0.0.0:6514"
    framing: rfc6587
    ssl:
      enabled: true
      certificate: /etc/filebeat/server.pem
      key: /etc/filebeat/server.key
      certificate_authorities: ["/etc/filebeat/wmanager-client.pem"]
      client_authentication: required
processors:
  - syslog:
      field: message
      format: rfc5424
  - decode_cef:
      field: message
      when.regexp.message: '^CEF:'
  - decode_json_fields:
      fields: [message]
      target: wmanager
      when.regexp.message: '^\{'
```

### Wazuh

Wazuh takes no syslog over TLS, and has no decoder of its own for CEF: rsyslog in front of it (above) writes the file
the manager reads (`<localfile>` with `<log_format>syslog</log_format>` and `/var/log/wmanager.log`), and
[siem/wazuh/wmanager_decoders.xml](siem/wazuh/wmanager_decoders.xml) (in `/var/ossec/etc/decoders/`) and
[siem/wazuh/wmanager_rules.xml](siem/wazuh/wmanager_rules.xml) (in `/var/ossec/etc/rules/`, ids 100900 to 100929)
decode both formats, as rsyslog's file has them or as RFC 5424 sends them. JSON gives every field (`type`, `kind`,
`company.name`, `data.*`); CEF its header (`class`, `cef_name`, `severity`) and each key, named as in the tables
(`company_id`, `company_name`, `external_id`, the rest by its key), its escapes kept. The rules give the alerts, the
security events, a failed or refused run and a gap level 8, a lost computer's step 10, the rest 3 to 5.

### Microsoft Sentinel

Through a Linux forwarder with the Azure Monitor Agent and the data connector "Common Event Format (CEF) via AMA":
its rsyslog takes the events over TLS (as above) and passes them on, the CEF lines to `CommonSecurityLog`, with the
columns of the tables above. Not run in the trial (a cloud service): its mapping is held by the unit test.

### Splunk

The JSON format is the simplest: a forwarder's file from rsyslog (above), or Splunk Connect for Syslog, then a
sourcetype that drops the syslog header and reads the rest as JSON (`KV_MODE = json`), the fields as their JSON paths
(`company.name`, `data.computer_name`). Not run in the trial (its size and licence): the CEF line is read by a CEF
add-on with ArcSight's dictionary, as the tables name it.
