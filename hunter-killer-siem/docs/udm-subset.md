# UDM subset supported by Hunter-Killer

Owner: `udm-yaral-expert`. Status: **agreed 2026-12-05; revised the same day after the completeness check.**

Field names and values follow real Google SecOps UDM, so every query learned here works (or nearly works) in SecOps.
Every fixed value below was checked against Google's UDM field list page on 2026-12-05.
Three different things, kept separate:

- **UDM** is the schema: the shape of every normalized event.
- **UDM Search** is the query syntax for hunting.
- **YARA-L 2.0** is SecOps's rule language for detections. This SIEM does not run rules (Don, 2026-12-11).

## Event types (`metadata.event_type`)

| Event type | Meaning | First source |
|------------|---------|--------------|
| `USER_LOGIN` | Someone logged in (or tried) | `NIX_SYSTEM` sshd, CloudTrail `ConsoleLogin` |
| `USER_LOGOUT` | Session ended | `NIX_SYSTEM` |
| `USER_RESOURCE_ACCESS` | A user used a cloud resource or API | CloudTrail |
| `USER_RESOURCE_CREATION` | A user created a cloud resource | CloudTrail `Create*` calls |
| `USER_RESOURCE_DELETION` | A user deleted a cloud resource | CloudTrail `Delete*` calls |
| `USER_RESOURCE_UPDATE_PERMISSIONS` | Permissions changed | CloudTrail IAM calls |
| `NETWORK_CONNECTION` | A network flow | VPC Flow Logs (settled in Block 7.0, 2026-12-11: Google's parser uses it; `NETWORK_FLOW` is also real UDM but not used) |
| `STATUS_UPDATE` | Health or status message | `NIX_SYSTEM` |
| `GENERIC_EVENT` | Parsed, but no better type fits | any. A syslog line whose header parses but whose message is unknown lands here; a header that cannot be parsed is a `ParseError` |
| `PROCESS_LAUNCH` | A program started | `WINEVTLOG` 4688 (Phase 7); `AUDITD` (later) |
| `USER_CREATION` | A user account was created | `WINEVTLOG` 4720 (Phase 7, 2026-12-12) |
| `USER_DELETION` | A user account was deleted | `WINEVTLOG` 4726 |
| `GROUP_MODIFICATION` | A group's members changed | `WINEVTLOG` 4728, 4732, 4756 |
| `SYSTEM_AUDIT_LOG_WIPE` | An audit log was cleared | `WINEVTLOG` 1102 |
| `SERVICE_CREATION` | A service was installed | `WINEVTLOG` 7045 |
| `NETWORK_DNS` | A DNS lookup | Sysmon 22 (Phase 10); `AWS_ROUTE_53` Resolver query logs (Phase 11); Suricata `dns` (Phase 12) |
| `NETWORK_HTTP` | A web request | Suricata `http` (Phase 12) |
| `PROCESS_TERMINATION` | A program ended | Sysmon 5, Security 4689 (Phase 10, 2026-12-13) |
| `PROCESS_MODULE_LOAD` | A program loaded a library or a driver was loaded | Sysmon 6, 7 |
| `PROCESS_INJECTION` | A thread was started inside another process | Sysmon 8 |
| `PROCESS_OPEN` | A process opened another one (credential dumping reads `lsass.exe` this way) | Sysmon 10 |
| `PROCESS_UNCATEGORIZED` | Something a process did that no other type names | PowerShell 4103, 4104, 800; Sysmon 17, 18, 25 |
| `FILE_CREATION` | A file was made | Sysmon 11, 15; Wazuh file integrity |
| `FILE_MODIFICATION` | A file was changed (Sysmon 2: its creation time was changed) | Sysmon 2; Wazuh |
| `FILE_DELETION` | A file was deleted | Sysmon 23, 26; Wazuh |
| `REGISTRY_CREATION` | A registry key was made | Sysmon 12 |
| `REGISTRY_MODIFICATION` | A registry value was set, or a key renamed | Sysmon 13, 14 |
| `REGISTRY_DELETION` | A registry key or value was deleted | Sysmon 12 |
| `SCHEDULED_TASK_CREATION` | A scheduled task was made | Task Scheduler 106, Security 4698 |
| `SCHEDULED_TASK_MODIFICATION` | A scheduled task was changed | Task Scheduler 140, Security 4702 |
| `SCHEDULED_TASK_DELETION` | A scheduled task was deleted | Task Scheduler 141, Security 4699 |
| `SCHEDULED_TASK_ENABLE` | A scheduled task was turned on | Security 4700 |
| `SCHEDULED_TASK_DISABLE` | A scheduled task was turned off | Task Scheduler 142, Security 4701 |
| `SCHEDULED_TASK_UNCATEGORIZED` | A scheduled task ran, or another task event | Task Scheduler 100, 102, 200, 201 ... |
| `SERVICE_START` | A service started | System 7036, systemd, auditd |
| `SERVICE_STOP` | A service stopped | System 7036, systemd, auditd |
| `SERVICE_MODIFICATION` | A service's settings changed | System 7040 |
| `SERVICE_UNSPECIFIED` | Another service event | System 7034, 7026 |
| `SCAN_FILE` | An antivirus finding about a file | Defender 1116, 1117 |
| `SCAN_HOST` | A scan of a whole machine | Defender 1000, 1001, 1002 |
| `SETTING_MODIFICATION` | A setting changed | Defender 5007, Sysmon 16, Security 4719, auditd `CONFIG_CHANGE` |
| `STATUS_STARTUP` | A machine or program started | EventLog 6005, Security 4608, PowerShell 400 |
| `STATUS_SHUTDOWN` | A machine or program stopped | EventLog 6006, 6008, PowerShell 403 |
| `STATUS_HEARTBEAT` | A program said it is alive | Defender 1150, 1151, 1152 |
| `USER_UNCATEGORIZED` | Another account event | Security 4672, RDP session events |
| `USER_CHANGE_PASSWORD` | A password was set or changed | Security 4723, 4724; Linux `passwd` |
| `USER_CHANGE_PERMISSIONS` | An account was enabled, disabled, locked or changed | Security 4722, 4725, 4738, 4740 |
| `GROUP_CREATION` | A group was made | Linux `groupadd`, auditd `ADD_GROUP` |
| `GROUP_DELETION` | A group was deleted | Linux `groupdel`, auditd `DEL_GROUP` |
| `SETTING_CREATION` | A setting or rule was added | Windows Firewall 2004, 2071, 2097 (a firewall rule) |
| `SETTING_DELETION` | A setting or rule was removed | Windows Firewall 2006, 2052, 2033, 2059 |
| `NETWORK_UNCATEGORIZED` | A network event that is not a connection | Security 5154, 5155, 5158, 5159 (a program listened on or bound to a port) |

These 52 values are the whole allowed list (five added for `WINEVTLOG`, 2026-12-12; 32 for Phase 10, 2026-12-13,
checked against SecOps' `EventType` reference; four for Phase 12, 2026-12-13). Add a value only when a parser needs it.

**Classic pitfall:** in `PROCESS_LAUNCH`, `principal.process` is the *parent* and `target.process` is the *new* program.

## Fields and their types

Five kinds of type. The pydantic model in `udm/models.py` follows this table exactly.

- **text**: any string.
- **number**: a whole number. Only number fields accept `<`, `<=`, `>`, `>=` in search. Strict: text such as `"10"`,
  a decimal such as `10.0`, and `True` are all rejected, so parsers convert text to a number themselves.
- **timestamp**: a date and time that must carry a timezone; stored in UTC. Given as a Python `datetime` or as ISO
  text (`2026-12-05T14:00:00Z`). Unix numbers such as `1700000000`, and text of digits only, are refused (Block
  P1-fix). It must stay within the years 1 to 9999 once moved to UTC.
- **list**: holds zero or more values (UDM calls this "repeated"). A search matches if **any** value matches.
- **fixed list**: only the values written in the next section are allowed. Anything else is rejected.

**Every event (`metadata`):**

| Field | Type | Notes |
|-------|------|-------|
| `metadata.id` | text, **required** | Built by the SIEM. See "Event ID" below. Must be exactly 64 characters of `0-9` and `a-f` (what `make_event_id` returns), so a UUID such as CloudTrail's `eventID` is rejected here |
| `metadata.product_log_id` | text | The source's own ID, such as CloudTrail `eventID` |
| `metadata.event_type` | fixed list, required | See the table above |
| `metadata.event_timestamp` | timestamp, required | When it happened |
| `metadata.ingested_timestamp` | timestamp | When the SIEM read it |
| `metadata.log_type` | fixed list, required | Which parser made it |
| `metadata.vendor_name`, `metadata.product_name`, `metadata.product_event_type`, `metadata.description` | text | |

**Nouns.** `principal` is who or what did it, `target` is what it was done to, `src` is the source when it differs
from principal, `intermediary` is a hop in between such as a NAT (Phase 12, VPC Flow `pkt-srcaddr`/`pkt-dstaddr`), and
`observer` is the sensor that saw it. Each noun can have:

| Field (under a noun) | Type |
|----------------------|------|
| `hostname`, `application` (such as `sshd`, or a CloudTrail `eventSource`) | text |
| `ip` | list of IP addresses (each one must be a valid IPv4 or IPv6 address; a scoped IPv6 such as `fe80::1%eth0` is refused, Don, 2026-12-11; the parsers split the zone off first, P3-fix) |
| `port` | number, 0 to 65535 |
| `mac` | list of text |
| `user.userid` | text |
| `user.email_addresses` | list of text |
| `administrative_domain` | text: the Windows domain or workgroup (Phase 10) |
| `user.windows_sid` | text: the account's SID, such as `S-1-5-18` (Phase 10) |
| `url` | text: a web address, such as the host and path of a request Suricata saw (Phase 12) |
| `process.pid` | **text** (UDM stores it as a string, so do we) |
| `process.command_line`, `process.file.full_path`, `process.file.sha256` | text |
| `process.file.md5`, `process.file.sha1` | text (Phase 10, from Sysmon's `Hashes`) |
| `process.product_specific_process_id` | text: a product's own process key, Sysmon's `ProcessGuid` as `SYSMON:{guid}` (Phase 10) |
| `process.parent_process.pid`, `.command_line`, `.product_specific_process_id`, `.file.full_path`, `.file.md5`, `.file.sha1`, `.file.sha256` | text: the parent of the noun's process, one level only (Phase 10) |
| `file.full_path`, `file.md5`, `file.sha1`, `file.sha256` | text: a file the event is about, not a running program (Phase 10) |
| `registry.registry_key`, `registry.registry_value_name`, `registry.registry_value_data` | text: a registry key, a value under it, and the value's data (Phase 10) |
| `resource.name` | text |
| `resource.resource_type` | fixed list (replaces the deprecated `resource.type`) |
| `location.name` | text (for example, an AWS Region such as `us-east-2`) |
| `ip_geo_artifact` | **list**, filled only by GeoIP enrichment (Phase 8, Block 8.1): one entry per public address of the same noun |
| `ip_geo_artifact.ip` | IP address: the address that was looked up, written as in the noun's `ip` list |
| `ip_geo_artifact.location.country_or_region`, `.location.state`, `.location.city` | text, English names |
| `ip_geo_artifact.network.asn` | **text** of digits, such as `"64500"` (UDM stores the ASN as a string) |
| `ip_geo_artifact.network.organization_name` | text: who holds the address block |
| `asset.hostname`, `asset.asset_id`, `asset.category` | text, filled only by the asset CSV (Phase 8, Block 8.2); `category` is the CSV's role |
| `asset.attribute.labels` | **list** of `key` (text, required, not empty) and `value` (text); the CSV adds `owner` and `criticality`. Search one label as `asset.attribute.labels["key"]`, or the parts as `asset.attribute.labels.key` and `.value` |

Both `location` and `ip_geo_artifact[].location` use UDM's one `Location` shape, so each accepts `name`,
`country_or_region`, `state` and `city`. Parsers fill only `location.name`; GeoIP fills the rest. `ip_geo_artifact`
has UDM's `network.asn` and `network.organization_name`, and only those two: the rest of UDM's `Network` shape
never describes a looked-up address, so it is left out (the top-level `network` below is unchanged). The asset owner is never written to `user`: who owns a machine is not who acted on it.

**Login details** (UDM expects these on `USER_LOGIN`):

| Field | Type |
|-------|------|
| `extensions.auth.type` | fixed list (one value) |
| `extensions.auth.mechanism` | **list** of fixed-list values (UDM allows several) |

**Network:**

| Field | Type |
|-------|------|
| `network.ip_protocol` | fixed list (parsers turn protocol numbers into names: 6 = `TCP`, 17 = `UDP`, 1 = `ICMP`, 58 = `ICMP6`, 47 = `GRE`, 50 = `ESP`; any other number = `UNKNOWN_IP_PROTOCOL`) |
| `network.application_protocol` | fixed list |
| `network.direction` | fixed list |
| `network.sent_bytes`, `network.received_bytes`, `network.sent_packets`, `network.received_packets` | number, 0 to 9,223,372,036,854,775,807 (DuckDB's `BIGINT`, the limit search compares in; P7-fix; `received_packets` Phase 12) |
| `network.session_id` | text: the sensor's own ID for one connection, such as Suricata's `flow_id`; every event of that flow shares it (Phase 12) |
| `network.community_id` | text: the [Community ID](https://github.com/corelight/community-id-spec) hash of the connection's addresses, ports and protocol, such as `1:LQU9qZlK+B5F3KDmev6m5PMibrg=`; the same in every sensor that saw it (Phase 12) |
| `network.http.user_agent` | text |
| `network.http.method`, `network.http.referral_url` | text: `GET`, `POST`...; the page the request came from (Phase 12) |
| `network.http.response_code` | number, 0 to 999: the HTTP status, such as 200 or 404 (Phase 12) |
| `network.tls.version` | text, such as `TLS 1.3` (Phase 12) |
| `network.tls.client.server_name` | text: the name the client asked for (SNI), sent before encryption starts (Phase 12) |
| `network.tls.client.ja3`, `network.tls.server.ja3s` | text: MD5 fingerprints of the client's and server's hello messages; a tool such as a C2 implant keeps the same JA3 wherever it runs (Phase 12) |
| `network.tls.server.certificate.subject`, `network.tls.server.certificate.issuer` | text: who the server's certificate names, and who signed it (Phase 12) |
| `network.dns.questions.name` | text, but `network.dns.questions` is a **list** |
| `network.dns.answers.data` | text, but `network.dns.answers` is a **list** (Phase 10, Sysmon 22) |
| `network.dns.response_code` | number, 0 to 65535 (Phase 10; 0 is "no error"; Route 53's words by the table below) |
| `network.dns.questions.type`, `network.dns.answers.type` | number, 0 to 65535 (Phase 11): the record type, by the table below |

**DNS numbers (Phase 11, Route 53):** UDM stores a record type and a response code as numbers, as DNS itself does.
Record types: `A` 1, `NS` 2, `CNAME` 5, `SOA` 6, `PTR` 12, `MX` 15, `TXT` 16, `AAAA` 28, `SRV` 33, `NAPTR` 35,
`DS` 43, `RRSIG` 46, `DNSKEY` 48, `SVCB` 64, `HTTPS` 65, `ANY` 255, `CAA` 257, and `TYPE<n>` is `n`. Response codes:
`NOERROR` 0, `FORMERR` 1, `SERVFAIL` 2, `NXDOMAIN` 3, `NOTIMP` 4, `REFUSED` 5, `YXDOMAIN` 6, `YXRRSET` 7, `NXRRSET` 8,
`NOTAUTH` 9, `NOTZONE` 10. A word not in a table gets no number; the parser keeps it in `additional`.

**Result:**

| Field | Type |
|-------|------|
| `security_result` | **list**, as in UDM. Parsers produce one entry |
| `security_result.action` | **list** of fixed-list values, as in UDM |
| `security_result.severity` | fixed list |
| `security_result.summary` | text |
| `security_result.description` | text (Phase 10) |
| `security_result.rule_name`, `security_result.rule_id` | text: the detection rule that matched (Sysmon `RuleName`, a Wazuh rule; Phase 10) |
| `security_result.category_details` | **list** of text (Wazuh rule groups, a Defender category; Phase 10) |
| `security_result.threat_name` | text: a malware name from antivirus (Phase 10) |

**Overflow:** `additional` holds key/value pairs that fit nowhere else. Search it as `additional.fields["key"]`.
Simplification: in v1 every value is **text**. Real UDM allows numbers, lists and nested objects here.

## Allowed values for every fixed list

| Field | Allowed values |
|-------|----------------|
| `metadata.event_type` | The 52 values in the event type table above |
| `metadata.log_type` | `AWS_CLOUDTRAIL`, `NIX_SYSTEM`, `AWS_VPC_FLOW`, `WINEVTLOG`, `AUDITD`, `AWS_ROUTE_53`, `WAZUH` (Phase 10), `WINDOWS_FIREWALL`, `SURICATA_EVE`, `BRO_JSON`, `VELOCIRAPTOR` (Phase 12), `GUARDDUTY` (Phase 13) (the labels in `docs/log-sources.md`) |
| `security_result.action` | `UNKNOWN_ACTION`, `ALLOW`, `BLOCK`, `ALLOW_WITH_MODIFICATION`, `QUARANTINE`, `FAIL`, `CHALLENGE`. Our parsers use `ALLOW`, `BLOCK` (denied by policy) and, for CloudTrail only, `FAIL` (tried and failed for another reason; Don, 2026-12-10) |
| `security_result.severity` | `UNKNOWN_SEVERITY`, `INFORMATIONAL`, `ERROR`, `NONE`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `extensions.auth.type` | `AUTHTYPE_UNSPECIFIED`, `MACHINE`, `SSO`, `VPN`, `PHYSICAL`, `TACACS` |
| `extensions.auth.mechanism` | `MECHANISM_UNSPECIFIED`, `USERNAME_PASSWORD`, `OTP`, `HARDWARE_KEY`, `LOCAL`, `REMOTE`, `REMOTE_INTERACTIVE`, `MECHANISM_OTHER`, `BADGE_READER`, `NETWORK`, `BATCH`, `SERVICE`, `UNLOCK`, `NETWORK_CLEAR_TEXT`, `NEW_CREDENTIALS`, `INTERACTIVE`, `CACHED_INTERACTIVE`, `CACHED_REMOTE_INTERACTIVE`, `CACHED_UNLOCK`, `BIOMETRIC`, `WEARABLE` |
| `network.ip_protocol` | `UNKNOWN_IP_PROTOCOL`, `ICMP`, `IGMP`, `TCP`, `UDP`, `IP6IN4`, `GRE`, `ESP`, `ICMP6`, `EIGRP`, `ETHERIP`, `PIM`, `VRRP`, `SCTP` |
| `network.direction` | `UNKNOWN_DIRECTION`, `INBOUND`, `OUTBOUND`, `BROADCAST` |
| `network.application_protocol` | v1 subset of UDM's long list: `UNKNOWN_APPLICATION_PROTOCOL`, `DNS`, `HTTP`, `HTTPS`, `SSH`, `FTP`, `SFTP`, `TELNET`, `SMB`, `RDP`, `NTP`, `LDAP`, `KRB5`, `SMTP`, `IMAP`, `POP3`, `DHCP`, `QUIC` |
| `resource.resource_type` | v1 subset of UDM's list: `UNSPECIFIED`, `STORAGE_BUCKET`, `STORAGE_OBJECT`, `VIRTUAL_MACHINE`, `ACCESS_POLICY`, `SERVICE_ACCOUNT`, `CREDENTIAL`, `USER`, `DATABASE`, `TABLE`, `VPC_NETWORK`, `SUBNET`, `FIREWALL_RULE`, `FUNCTION`, `CLOUD_PROJECT`, `SETTING`, `IMAGE`, `SNAPSHOT`, `VOLUME`, `LOAD_BALANCER` |

For the two subsets, add more values only from Google's UDM field list, never made-up ones.

### `extensions.auth` values (settled 2026-12-05)

| Login | `type` | `mechanism` |
|-------|--------|-------------|
| sshd password (`Failed password`, `Accepted password`) | `AUTHTYPE_UNSPECIFIED` | `[USERNAME_PASSWORD]` |
| sshd public key (`Accepted publickey`) | `AUTHTYPE_UNSPECIFIED` | `[MECHANISM_OTHER]` |
| sshd `Invalid user` (the line names no method) | `AUTHTYPE_UNSPECIFIED` | `[MECHANISM_UNSPECIFIED]` |
| CloudTrail `ConsoleLogin`, password | `AUTHTYPE_UNSPECIFIED` | `[USERNAME_PASSWORD]` |
| CloudTrail `ConsoleLogin`, federated (SAML or IAM Identity Center) | `AUTHTYPE_UNSPECIFIED` | `[MECHANISM_OTHER]` |
| Windows 4624, 4625, 4634, 4648 (Phase 7) | `AUTHTYPE_UNSPECIFIED` | from `LogonType`: 2 `INTERACTIVE`, 3 `NETWORK`, 10 `REMOTE_INTERACTIVE` ... (the table in `log-sources.md`); the number also in `additional["LogonType"]` |

Why these values, checked against Google's default parsers:

- **`type`** matches Google exactly. The `NIX_SYSTEM` parser sets `AUTHTYPE_UNSPECIFIED` for auth.log lines
  (`MACHINE` only for auditd login events). The `AWS_CLOUDTRAIL` parser does not set `type`, which reads as
  `AUTHTYPE_UNSPECIFIED`.
- **`mechanism`** is our own, more accurate choice. Google's `NIX_SYSTEM` parser sets `USERNAME_PASSWORD` on every
  auth.log line, even key logins, and the `AWS_CLOUDTRAIL` parser sets none. We keep the real method so a rule about
  password logins does not fire on key logins. Recorded in `docs/secops-differences.md`.

`docs/log-sources.md` says exactly which raw lines get which row.

## Event ID (`metadata.id`)

`metadata.id` is **required**. The model has no random default. Parsers call `udm.make_event_id(log_type, raw, occurrence)`, which returns
the SHA-256 hex digest of `log_type + "\x1f" + canonical raw + "\x1f" + occurrence`.

- **Canonical raw:** for a CloudTrail record, `json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`,
  built by `udm.canonical_json(record)`. Ingest calls it when splitting a CloudTrail file and puts the result in the
  `RawLog` text. For a syslog line, the line without its newline. `make_event_id` takes this text as given.
- **Occurrence** is 1 the first time that exact raw record appears in the file, 2 the second time, and so on.
  Two identical syslog lines in the same second are both kept, and reading the file again gives the same IDs.

## UDM Search grammar this SIEM implements

Settled in Phase 4, Block 4.0 (2026-12-10). Lines marked *(SecOps)* copy Google SecOps; the rest are our own
choices where SecOps could not be confirmed, picked so a mistake is loud rather than silent.

- **Strings** use double quotes only. Inside them, `\"` writes a quote and `\\` a backslash; no other escapes.
  An unquoted word, or a single quote, is an error.
- `field = "value"` is an exact match and **case-sensitive** *(SecOps)*. `!=` means "not equal".
- **Numbers** are written bare: `target.port = 22`. `target.port = "22"` is an error ("port is a number, write 22").
  Only number fields take `<`, `<=`, `>` and `>=`; on a text field they are an error.
- **Regex:** `field = /pattern/` or `field != /pattern/`. RE2 syntax (DuckDB `regexp_matches`), unanchored: it matches
  if the pattern is found anywhere in the value (use `^` and `$` to pin it). Write `\/` for a slash inside the
  pattern. `nocase` goes **only after a regex**: `/admin/ nocase`; `= "admin" nocase` is an error. (Our stricter
  choice: sources disagree on whether SecOps also accepts `= "x" nocase`; easy to relax later.)
  Fixed-list fields (such as `metadata.event_type`) refuse regex *(SecOps)*: write the values out with `OR`.
  A regex can't be empty, and `nocase`, like the keywords, may be written in any case.
  A pattern RE2 can't run is refused before the search starts, with RE2's reason: RE2 has no lookarounds (`(?=`)
  and no back-references (`\1`), and caps repeats at 1,000 (Block 4.6).
- **Numbers** in a query are whole and not negative (`-1` is an error). A list of numbers (Phase 11:
  `network.dns.questions.type`) takes `=`, `!=`, `<`, `<=`, `>`, `>=`, and matches if **any** value does.
- **Combine** with `AND`, `OR` and `NOT`, upper or lower case. Mixing `AND` and
  `OR` without parentheses is an error that asks for brackets, so nobody has to remember an order.
- **Unknown field, or a fixed-list value that doesn't exist** (`"USER_LOGON"`): an error naming the closest valid
  one, never zero results.
- **List fields** (such as `principal.ip`) *(SecOps)*: each comparison is tried on every value and matches if **any**
  value matches. So `principal.ip = "x"` means "some IP is x", and `principal.ip != "x"` means "some IP is not x":
  an event with IPs x and y still matches. To mean "no IP is x", write `NOT principal.ip = "x"`.
- **Missing fields:** a missing field never equals anything and is never "not equal" to anything either: both
  `field = "x"` and `field != "x"` skip it. `NOT field = "x"` matches events without the field. So `!=` and `NOT ... =`
  differ: `!=` needs the field to be there.
- **Time:** the time range is given separately, as in SecOps. A timestamp can also be compared as whole seconds since
  1970 *(SecOps)*: `metadata.event_timestamp.seconds >= 1704067200`. The bare timestamp can't be compared.
- **Map fields:** `additional.fields["key"]` reads one key of `additional` *(SecOps map syntax)*; the key is a
  double-quoted string of 1 to 128 characters, any but `"`, `\` and control characters (P11-fix, 2026-12-13: before
  it, only letters, digits and `_ . : - @`, which left Defender's `Threat Name` and every `NAME#2` clash value
  unhuntable). The label keys below keep the old rule. `<noun>.asset.attribute.labels["key"]` (Phase 8) reads the value of every label with that
  key, a list: it matches if any of them matches *(YARA-L's map syntax for labels; not confirmed for UDM Search)*.
- **Values must fit the field** (checked before any SQL, Block 4.3): fixed-list fields take one of their listed
  values (case-sensitive, with a hint for a case typo) and no regex; IP fields take one real address, written in any
  valid form, but not a scoped IPv6 such as `fe80::1%eth0` (CIDR ranges such as `10.0.0.0/8` are refused for now); ports are 0 to 65535 and other numbers at most
  2^63-1; `<` `<=` `>` `>=` work on numbers only; a regex works with `=` and `!=` only; `["key"]` goes only on
  `additional.fields` and `<noun>.asset.attribute.labels`, which need one.
- **Limits** (Don, 2026-12-11): at most 10,000 characters, 32 levels of nesting (AND, OR, NOT) and 20 regexes per
  query (the regex limit is P4-fix: our own choice, not SecOps's). A character that isn't valid text (a lone
  surrogate, from a terminal that isn't UTF-8) is refused with its line and column.
- **A bare word** (`mimikatz`) is not a search here: compare a field with a value, `principal.hostname = "mimikatz"`.
  (Searching raw log text for a word is SecOps's separate raw-log search, which we don't build.)
- **Results** come newest first and are capped at `HK_MAX_SEARCH_RESULTS` (10,000 by default, at most 100,000); the
  result says when there were more (Don, 2026-12-11), and lists any stored row this version can't read (P4-fix).

## Example UDM Search queries this SIEM must support

```
metadata.event_type = "USER_LOGIN" AND security_result.action = "BLOCK"
principal.ip = "203.0.113.5" AND target.application = "sshd"
metadata.event_type = "USER_RESOURCE_UPDATE_PERMISSIONS" AND principal.user.userid = /admin/ nocase
metadata.product_event_type = "ConsoleLogin" AND NOT principal.ip_geo_artifact.location.country_or_region = "United States"
principal.ip = "10.0.1.15" AND target.port = 22
```

- Queries 1 to 3 are tested in Phase 4 with Phase 3 data (CloudTrail and sshd): `tests/test_phase4_closing.py`.
- Query 4 needs enrichment (Phase 8). Its Phase 4 test uses events with the country already filled in.
  Check the exact value form ("United States" or "US") in SecOps.
- Query 5 is tested in **Phase 7** with VPC Flow data (`tests/samples/AWS_VPC_FLOW/default_v2.log`). No Phase 3
  source sets `target.port`. Only the request record of a flow matches: on the reply record, port 22 is
  `principal.port`.

## YARA-L rules this SIEM runs (Phase 5, restored by Don 2026-12-12)

Phase 5 was removed on 2026-12-11 and restored on 2026-12-12. Rules live in `HK_RULES_DIR` (default `rules/`), one
rule per `.yaral` file. The plan and the reasons are in `build-plan.md`, Phase 5.

**What a rule looks like.** A rule is a name and up to five sections, always in this order:

```
rule ssh_bruteforce_then_success {     // lowercase letters, digits and _ only
  meta:                                 // key = "text" lines: who wrote it, what it finds, how bad
    author = "don"
    description = "5 or more failed SSH logins, then a success, for one user within 15 minutes"
    severity = "HIGH"
  events:                               // what each event must look like, and how events join
    $fail.metadata.event_type = "USER_LOGIN"
    $fail.security_result.action = "BLOCK"
    $fail.target.user.userid = $user    // $user is a placeholder: it joins $fail and $ok
    $ok.metadata.event_type = "USER_LOGIN"
    $ok.security_result.action = "ALLOW"
    $ok.target.user.userid = $user
    $fail.metadata.event_timestamp.seconds < $ok.metadata.event_timestamp.seconds
  match:                                // group by these placeholders, in windows this long
    $user over 15m
  outcome:                              // values computed for the alert
    $risk_score = 80
    $failures = count($fail.metadata.id)
  condition:                            // what must be true for a detection
    #fail >= 5 and $ok
}
```

**Supported:**
- `meta`: `key = "text"` lines. `author`, `description` and `severity` are required; `severity` is one of `INFORMATIONAL`,
  `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` (the UDM `security_result.severity` values). SecOps requires none of them.
- `events`: event variables (`$e`) followed by a UDM path from the search field map, so `additional.fields["key"]`,
  `<noun>.asset.attribute.labels["key"]` and `.seconds` work as in search. Three kinds of line:
  1. a **filter** on one event variable: any UDM Search expression with every path written `$e.path`, including `and`,
     `or`, `not`, brackets, `/regex/` and `nocase`. It is checked by the search checker, so it means exactly what the
     same text means in a hunt;
  2. a **binding** `$e.path = $placeholder` (or `$placeholder = $e.path`);
  3. a **comparison of two event variables** `$a.path OP $b.path`, with `=`, `!=`, `<`, `<=`, `>`, `>=`.
- `match`: `$p1, $p2 over N` with `N` in `m`, `h` or `d`, from 1 minute to 48 hours. Hop windows (Don, 2026-12-10).
- `outcome`: `$name = ` a whole number, a "text", or (with `match`) `count`, `count_distinct`, `sum`, `min`, `max`,
  `array`, `array_distinct` of one `$e.path`; without `match`, a plain `$e.path`. `$risk_score` must be a whole number.
- `condition`: `$e` (at least one), `#e OP N` (how many), joined with `and`; `or` only when the rule has one event
  variable (as in SecOps).
- `//` comments to the end of a line.

**What placeholders mean:**
- A list field (`$e.principal.ip = $ip`) binds each of its values separately, so one event can be in two groups.
- An empty or missing value binds nothing (YARA-L's zero-value rule): the event drops out of that rule.
- A placeholder used by two event variables joins them: their values must be equal.
- A rule with two or more event variables must have `match` (as in SecOps).

**Refused with "not supported in this engine"** (real YARA-L has them): sliding windows (`before`, `after`),
`tumbling`, `!$e` and `not` in `condition`, outcome variables in `condition`, the `options:` section, functions
(`re.regex`, `strings.lower`, `net.ip_in_range_cidr` and the rest), `if()` and arithmetic in `outcome`, reference
lists (`%name`), `graph.` entity joins, and composite rules built on detections.

**Limits:** a file of at most 64 KiB; at most 10 event variables, 50 lines in `events` and 20 outcome variables. Each
filter has the search limits (10,000 characters, 32 levels, 20 regexes).

## Settle before building

Answer these at the start of the phase, then move each answer into the sections above.

**Phase 4 (search):** all settled in Block 4.0 (2026-12-10); see "UDM Search grammar this SIEM implements".

**Phase 5 (rules):** all settled in Block 5.0 (2026-12-12); see "YARA-L rules this SIEM runs" and `build-plan.md`.
