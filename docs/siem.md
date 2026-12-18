# The events in a SIEM

v1.3, requirements 21c and 21d ([their design](v1.3.md#21-export-to-a-siem-the-event-receivers)). A company's syslog
receiver ([Event receivers](server.md#event-receivers)) gets its events ([The company's
events](server.md#the-companys-events)) over TLS, one syslog message each, the event's JSON or a CEF line; an
OpenTelemetry receiver gets them as OTLP logs ([OpenTelemetry](#opentelemetry)). This document is what a SIEM gets,
and how Elastic, Wazuh, Splunk, Microsoft Sentinel and OpenTelemetry's own read it; trials 35 to 37
([Trials](trials.md)) checked it against rsyslog, Filebeat, Wazuh, Splunk, OpenTelemetry's Collector and Loki.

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
  most 100, then the connection closed. A receiver refusing the client certificate says so within the handshake (TLS
  1.2), just after it (TLS 1.3), or only closes the connection (rsyslog does): the server reads the connection a
  moment before it writes (as long as the connection and its handshake took, and 0.1 s more, a second at most), and
  its end or a TLS alert about a certificate is a refusal, shown on the page as its own error. An event goes at least
  once: one sent again has the same `seq` (CEF's `externalId`).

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
| `alert` | `dhost` the computer's name; `cs3` (computerId); `cs4` (alertKind); `msg` the subject and detail; `start`, `end` (milliseconds). A network's (v1.4): `dhost` its device's name (or the network's), `cs5` (networkId), `msg` the network's name, a colon, the subject and detail |
| `audit` | `suser` the actor (`account:...`, `token:...`); `cn1` (auditSeq); `cs5` (entryHash); `msg` the entry's details (JSON) |
| `security` | `dhost`; `cs3` (computerId); `cs4` (log); `cn1` (eventId); `cn2` (record); `msg` the event's fields (JSON) |
| `computer` | `dhost`; `cs3` (computerId); a lost computer's `cs4` (step), `cs5` (mark), `msg` its detail |
| `run` | `cs3` (computerId); `cs4` (job) or `cs4` (action) and `cs5` (runId); `outcome` its status; `cn1` (exitCode); `cn2` (tookMs); `msg` its reason |
| `report` | `msg` the month |
| `company` | `cs4` (closeOn) the closing date planned; `start` the announcement's time, or the closing's (milliseconds); `end`, when closed, the time after which it is deleted |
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
  maxMessageSize="256k"   # before the inputs: an event's JSON can be longer than the default 8k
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

Splunk's own TCP input splits a stream by a pattern, not by RFC 5425's lengths (a message ending in digits would be
cut wrong), so rsyslog (above) or Splunk Connect for Syslog takes the messages and writes them to a file a forwarder
reads, a sourcetype for each receiver's format: `wmanager:json` or `wmanager:cef`. The add-on
[siem/splunk/TA-wmanager](siem/splunk/TA-wmanager) (copied to `$SPLUNK_HOME/etc/apps/` where the data is parsed, the
indexers or a heavy forwarder, and on the search heads) cuts the syslog header off (its time taken first, either as
rsyslog's file has it or as RFC 5424 sends it) and gives the fields, as trial 36 ran it (Splunk Enterprise 9.3.2):

- `wmanager:json`: every field by its JSON path (`type`, `kind`, `company.name`, `data.status`);
- `wmanager:cef`: the header (`signature_id` the class, `signature`, `severity_id`) and each key of the tables, its
  value whole (spaces too; CEF's escapes kept), Splunk's own pairs off (they cut a value at its first space);
- both: the CIM's `vendor_product` (wmanager), `dest` (the computer's name), `signature`, and `company_id`,
  `company_name`, `computer_id`; CEF's `dvc` (the server's host) and `user` (an audit entry's actor).

```
# inputs.conf of the forwarder reading rsyslog's file of a CEF receiver
[monitor:///var/log/wmanager-cef.log]
sourcetype = wmanager:cef
```

## OpenTelemetry

An OpenTelemetry receiver (v1.3, requirement 21d) gets the events as OTLP logs over HTTP, in OTLP's JSON encoding
(`Content-Type: application/json`), a POST of at most 100 records at each turn (about 1 MB at most, counted as OTLP's
records, a few times their data), to its https:// address: `/v1/logs` is added to its path unless it ends so, as
`OTEL_EXPORTER_OTLP_ENDPOINT` takes a base (Grafana Cloud's `.../otlp` and Dynatrace's `.../api/v2/otlp` become
their `/v1/logs`; Loki's `/otlp/v1/logs` is taken as it is). TLS is as a syslog receiver's ([The
connection](#the-connection)): the system's roots or its own CA, and a client certificate the server makes when the
receiver wants one. Its headers (`Authorization`, an API key's) are set by its administrators, at most 10, and
replaced when a key changes (the receiver going on from its last event); their values are kept by the server and never
shown again (the page and the audit log name them only). The headers the server sets itself, or that name another
tenant, organization or method to what is in front, are refused: `Host`, `Connection`, `Content-*`, `Proxy-*`,
`X-Forwarded-*`, `X-Scope-OrgID`, `X-Grafana-Org-Id`, `X-Http-Method-Override` and the like, a name compared in any
case and with underscores as dashes.

- **The resource** (one a request, its company's): `service.name` `wmanager-server`, `host.name` the host of
  `WMANAGER_PUBLIC_URL`, `wmanager.company.id`, `wmanager.company.name`; the scope `wmanager`, version 1 (of these
  fields: it changes when they do).
- **Each record:** `timeUnixNano` the event's time, `observedTimeUnixNano` the sending's; the severity of the syslog
  table above, as OTLP's: warning `WARN` (13), notice `INFO2` (10), informational `INFO` (9); the body the event's data
  as OTLP's values, read from its JSON's text (an object a key-value list, its null members left out; an array an
  array, a null in it an empty value; an integer of 64 bits an int; another number a double, or its text when a double
  can't hold it); the attributes `event.name` (`wmanager.<type>.<kind>`), `wmanager.event.type`,
  `wmanager.event.kind`, `wmanager.event.seq` (the number, by which a record sent again is told), and a `gap`'s
  `wmanager.gap.from` and `wmanager.gap.to`.
- **The answer:** a 2xx is taken; records refused in part (OTLP's `partialSuccess`), and its warnings, are named in the
  server's log and not sent again, as OTLP says. A 400 isn't sent again either (OTLP says so too; Loki keeps the
  records it could take): those events are passed over, the refusal shown on the page as the receiver's error. Any
  other answer is the receiver's error, and the same events are tried again a minute on (a key refused, 401 or 403,
  waits for its new headers).

As trial 37 ran them: OpenTelemetry's Collector (0.115.1, its `otlp` receiver over TLS with `client_ca_file`) took
every record with its fields as above; Loki (3.3.2, `/otlp/v1/logs`) keeps the body as the line (JSON, so `| json`
reads it), `service_name` as the stream's label and the rest as structured metadata (`wmanager_event_type="gap"`).
Not run in the trial: a hosted service (Grafana Cloud's OTLP gateway, with `Authorization: Basic` of its instance's
id and a token, as its page says).
