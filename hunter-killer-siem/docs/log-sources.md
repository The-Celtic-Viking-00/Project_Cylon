# Log sources

Owner: `secops-engineer`. Status: **agreed 2026-12-05; revised the same day after the completeness check.**

**Scope:** we only write the SIEM. This file lists the log formats the SIEM must *read*, not how the lab produces them.
Everything is built and tested with sample log files dropped in `data/inbox/<LOG_TYPE>/`.

A **log type** is the label that tells the SIEM which parser to use. The labels below are real Google SecOps names.
To check one, search the SecOps "Supported log types and default parsers" page.
A **parser** turns one raw record into a list of UDM events: 0 or 1 in Phase 3, more allowed for later sources
(Don, 2026-12-08). How Google SecOps differs is in `docs/secops-differences.md`.

| Order | Log type | What it records | Built in |
|-------|----------|-----------------|----------|
| 1 | `AWS_CLOUDTRAIL` | AWS API calls and console logins | Phase 3 |
| 2 | `NIX_SYSTEM` | Linux syslog files: `sshd` logins, `sudo`, other system messages | Phase 3 |
| 3 | `AWS_VPC_FLOW` | Network flows in and out of a VPC | Phase 7 (2026-12-12) |
| 4 | `WINEVTLOG` | Windows event logs (NXLog JSON lines): logons, processes, accounts, groups, log clears, services | Phase 7 (Don, 2026-12-12) |
| 5 | `AUDITD` | Linux audit records (`audit.log` lines in `inbox/AUDITD/`; over syslog they stay `NIX_SYSTEM`) | Phase 10 (Don, 2026-12-13) |
| 6 | `WAZUH` | Wazuh alerts (`alerts.json` lines in `inbox/WAZUH/`; over syslog they stay `NIX_SYSTEM`) | Phase 10 (Don, 2026-12-13) |
| 7 | `AWS_ROUTE_53` | DNS lookups in the lab VPC (Resolver query logs, gzipped JSON lines in `inbox/AWS_ROUTE_53/`) | Phase 11 (Don, 2026-12-13) |
| 8 | `WINDOWS_FIREWALL` | Packets the Windows firewall dropped or allowed (`pfirewall.log`, W3C text in `inbox/WINDOWS_FIREWALL/`) | Phase 12 (Don, 2026-12-13) |
| 9 | `SURICATA_EVE` | Suricata network sensor records: alerts, flows, DNS, HTTP, TLS (`eve.json` lines in `inbox/SURICATA_EVE/`; over syslog they stay `NIX_SYSTEM`) | Phase 12 (Don, 2026-12-13) |
| 10 | `BRO_JSON` | Zeek network logs: connections, DNS, HTTP, TLS, SSH, notices (JSON lines in `inbox/BRO_JSON/`; over syslog they stay `NIX_SYSTEM`). Not installed in the lab yet | Phase 12 (Don, 2026-12-13) |
| 11 | `VELOCIRAPTOR` | Velociraptor endpoint rows: process and socket lists, any artifact (JSON lines in `inbox/VELOCIRAPTOR/`; over syslog they stay `NIX_SYSTEM`). No clients in the lab yet | Phase 12 (Don, 2026-12-13) |
| 12 | `GUARDDUTY` | AWS GuardDuty findings: AWS's own detector for the lab account, its instances, DNS and S3 (gzipped JSON lines exported to S3, one finding per line, in `inbox/GUARDDUTY/`) | Phase 13 (Don, 2026-12-14) |

Syslog also comes in over the network in Phase 7: the **listener** (UDP and TCP, this machine only) writes what it
hears into inbox files, so one file pipeline reads everything.

## Rules for every parser

- `metadata.id` is set by the SIEM, not the parser's source: SHA-256 of log type + raw record + occurrence counter
  (see `docs/architecture.md`). The source's own ID goes in `metadata.product_log_id`.
- `security_result` is a list; parsers emit **one** entry. `action` inside it is also a list (for example `["BLOCK"]`).
- **Header parses but the message is unknown → `GENERIC_EVENT`. Header (or record) cannot be read → `ParseError`.**
  A parse error never stops the rest of the file.
- `metadata.id`, `metadata.log_type` and `metadata.ingested_timestamp` are never looked up in the raw log. One shared
  parser helper fills all three from the `RawLog` (Don, 2026-12-08; see `docs/architecture.md`).
- Keys in `additional` use the raw field's own path (for example `userIdentity.accountId`). Values are text.
- `extensions.auth.mechanism` is a list in UDM. Where this doc names one mechanism, the parser stores it as a
  one-item list (for example `["USERNAME_PASSWORD"]`).

## AWS_CLOUDTRAIL

**Format:** an S3-delivered file, usually gzipped (`.json.gz`), shaped as `{"Records": [ {...}, {...} ]}`.
**Ingest splits the `Records` array into one raw record per entry** (the record's position is its "line number";
see `docs/architecture.md`). So a file can partly succeed: one bad record is one parse error, the rest are stored.
Other delivery routes are not supported in v1: CloudWatch Logs sends one event per message, and EventBridge wraps the
event in `detail`. Skip digest files (`CloudTrail-Digest` anywhere in the path below the inbox's log-type folder).
JSON is read strictly (Don, 2026-12-08): duplicate keys or `NaN`/`Infinity` make the whole file one parse error at
record index 0, like any other unreadable file (details in `docs/architecture.md`). A number too large to read (over
4,300 digits, or past a float's range such as `1e400`) is a parse error for its own record only (P3-fix, 2026-12-11).

**Fixed values:** `metadata.vendor_name` = `AMAZON`, `metadata.product_name` = `AWS CloudTrail`
(the names Google's parser uses; confirmed in Google's CloudTrail field map, 2026-12-08).

| Raw field | UDM field |
|-----------|-----------|
| `eventID` | `metadata.product_log_id` |
| `eventTime` | `metadata.event_timestamp` (missing → `ParseError`) |
| `eventName` | `metadata.product_event_type`, and `metadata.event_type` (rules below); missing or not text → `ParseError` (Don, 2026-12-10) |
| `eventSource` | `target.application` |
| `userIdentity` | user fields (table below) |
| `sourceIPAddress` | an IP address (v4 or v6) → `principal.ip` (a link-local IPv6 zone such as `%eth0` is split off into `additional["principal_ip_zone"]`, P3-fix); a service name such as `s3.amazonaws.com` → `principal.hostname`; the literal `AWS Internal` → `additional["sourceIPAddress"]` only |
| `userAgent` | `network.http.user_agent` |
| `awsRegion` | `target.location.name` |
| `requestParameters` | `target.resource.name` and `target.resource.resource_type` (rules below); compact JSON, first 1,024 characters → `additional["requestParameters"]` |
| `errorCode`, or `responseElements.ConsoleLogin` = `"Failure"` | `security_result.action` (Don, 2026-12-10): a denial → `["BLOCK"]` (a failed `ConsoleLogin`, or an `errorCode` containing `AccessDenied`, `Unauthorized` or `Forbidden`, any case, such as `AccessDenied`, `Client.UnauthorizedOperation`); any other `errorCode` (throttling, `NoSuchEntity`, a bad parameter) → `["FAIL"]`; no `errorCode` → `["ALLOW"]` |
| `errorMessage` (or `errorCode` if there is no message) | `security_result.summary` |
| `userIdentity.accountId`, `userIdentity.accessKeyId`, `recipientAccountId`, `readOnly`, `eventType`, `errorCode`, `additionalEventData.MFAUsed` | `additional` |

**Event type** (first match wins):
1. `ConsoleLogin` → `USER_LOGIN`.
2. `eventSource` = `iam.amazonaws.com` **and** `eventName` is `Attach*`, `Detach*`, `Put*Policy`, `Delete*Policy`,
   `CreateAccessKey`, `CreatePolicyVersion`, `SetDefaultPolicyVersion`, `UpdateAssumeRolePolicy`, `AddUserToGroup`
   or `RemoveUserFromGroup` → `USER_RESOURCE_UPDATE_PERMISSIONS`. S3's `PutBucketPolicy` must **not** match.
3. `Create*` or `RunInstances` → `USER_RESOURCE_CREATION`.
4. `Delete*` or `TerminateInstances` → `USER_RESOURCE_DELETION`.
5. Anything else → `USER_RESOURCE_ACCESS`.

**Who did it**, by `userIdentity.type`. The user goes to `principal.user.userid`, except for `ConsoleLogin`,
where it goes to `target.user.userid` (the account being logged into). `userIdentity.arn` → `additional` in every case.

| `userIdentity.type` | User ID comes from |
|---------------------|--------------------|
| `IAMUser` | `userName` |
| `Root` | `arn` (there is no `userName`; using `root` would clash with Linux `root`) |
| `AssumedRole`, `FederatedUser` | `sessionContext.sessionIssuer.userName` (the role); the session name (end of `arn`) → `additional["session_name"]` |
| `AWSService` | no user; `invokedBy` (such as `ec2.amazonaws.com`) → `principal.application` |
| anything else | `userName`, else `arn`, else `principalId` |

Gaps settled by Don (2026-12-10): no `userIdentity` → the event is stored with no user fields; a `userIdentity` (or a
part of it that should be an object, such as `sessionContext`) that is not a JSON object, or a user value that is not
text → `ParseError`. An `AssumedRole` or `FederatedUser` with no role name falls back to the "anything else" chain.

On a failed `ConsoleLogin` for a user that does not exist, AWS writes `userName` = `HIDDEN_DUE_TO_SECURITY_REASONS`.
Keep it as the user ID: it is what AWS logged, and it groups unknown-user attempts together (useful for spotting password spraying).

**Login details for `ConsoleLogin`:** `extensions.auth.type` = `AUTHTYPE_UNSPECIFIED` for every console login.
`mechanism`: password login → `USERNAME_PASSWORD`; federated login (`additionalEventData.SamlProviderArn` present,
or `userIdentity.type` is `AssumedRole` or `IdentityCenterUser`) → `MECHANISM_OTHER`.
(Google's parser sets no `mechanism` here; see `docs/secops-differences.md`.)

**Resource** (from `requestParameters`; first key found wins). Separately, an IAM `userName` key always goes to `target.user.userid`.

| Key | `resource_type` |
|-----|-----------------|
| `bucketName` with `key` (name = `bucket/key`) | `STORAGE_OBJECT` |
| `bucketName` | `STORAGE_BUCKET` |
| `roleName` | `SERVICE_ACCOUNT` (our choice: Google sets no resource type for a role; see `docs/secops-differences.md`) |
| `policyArn`, then `policyName` | `ACCESS_POLICY` |
| `instanceId`, or the first `instancesSet.items[].instanceId` | `VIRTUAL_MACHINE` |
| `functionName` | `FUNCTION` |
| `dBInstanceIdentifier` | `DATABASE` |
| `groupId` (security group) | `FIREWALL_RULE` |
| `vpcId` | `VPC_NETWORK` |
| none of these | no resource |

Gaps settled by Don (2026-12-10, Block 7c.2): `additional` values that are not text are written the JSON way (`true`,
`false`, `5`); empty and `null` values are skipped; the `userName` → `target.user.userid` rule applies only when
`eventSource` is `iam.amazonaws.com`; a `requestParameters` (or `instancesSet`, `items`) of the wrong JSON type, or a
resource value that is not text → `ParseError`. `requestParameters` text uses sorted keys, like `canonical_json`.

**Edge cases:**
- `{"Records": []}` stores nothing and is not an error. A file that is not JSON, or has no `Records`, is one `ParseError`.
- `requestParameters` and `responseElements` are often `null`; that is normal.
- A record over 256 KiB is a `ParseError` for that record only.
- AWS can deliver the same record twice. Same bytes → same `metadata.id` → stored once.
- Records arrive up to about 15 minutes late: a hunt over the last few minutes can miss events still on their way.
- `AwsServiceEvent` records usually have `userIdentity.type` = `AWSService` and no real source IP.

**Sample files to create in Phase 3** (`tests/samples/AWS_CLOUDTRAIL/`):

| File | Covers |
|------|--------|
| `console_login_success.json` | IAM user, MFA used, `ALLOW` |
| `console_login_failed.json` | `Failure`, `BLOCK`, summary from `errorMessage` |
| `console_login_unknown_user.json` | `HIDDEN_DUE_TO_SECURITY_REASONS` |
| `console_login_root.json` | `Root`, user ID from `arn` |
| `console_login_sso.json` | federated login, `MECHANISM_OTHER` |
| `assumed_role_describe.json` | `AssumedRole`, `USER_RESOURCE_ACCESS` |
| `access_denied.json` | `errorCode` = `AccessDenied`, `BLOCK` |
| `throttled_call.json` | `errorCode` = `Client.RequestLimitExceeded` (EC2 throttling), `FAIL` (Don, 2026-12-10) |
| `iam_attach_user_policy.json` | permissions change; `target.user` and `ACCESS_POLICY` |
| `s3_put_bucket_policy.json` | must be `USER_RESOURCE_ACCESS`, not a permissions change |
| `s3_create_bucket.json` | `USER_RESOURCE_CREATION`, `STORAGE_BUCKET` |
| `lambda_delete_function.json` | `USER_RESOURCE_DELETION`, `FUNCTION` |
| `aws_service_event.json` | `AWSService`, `invokedBy`, service-name source |
| `aws_internal_source.json` | `sourceIPAddress` = `AWS Internal` |
| `ipv6_source.json` | IPv6 `principal.ip` |
| `mixed_file.json.gz` | gzipped, 3 records, one missing `eventTime`: 2 events + 1 parse error |
| `empty_records.json` | no events, no errors |
| `not_json.json` | 1 file-level parse error |
| `CloudTrail-Digest/digest.json.gz` | skipped: no events, no errors |

**Check query:** `metadata.log_type = "AWS_CLOUDTRAIL" AND metadata.product_event_type = "ConsoleLogin"`

## NIX_SYSTEM (Linux syslog files)

**Formats the file reader accepts:**
- Classic file line, with no year and no timezone:
  `Dec  5 08:49:01 web1 sshd[1234]: Failed password for root from 203.0.113.5 port 52144 ssh2`
- ISO-timestamp line (rsyslog's `RSYSLOG_FileFormat`, the Debian default since bookworm):
  `2026-12-05T08:49:01.123456+00:00 web1 sshd[1234]: ...`
  The fraction is optional and 1 to 6 digits long (a line relayed from another machine keeps that machine's
  precision). The offset is `+HH:MM`, `-HH:MM` or `Z`. Checked against the rsyslog source, 2026-12-08.
- Wire format with a `<PRI>` header (RFC 3164 or RFC 5424), from the Phase 7 listener: see "Over the network" below.

**Over the network (Phase 7, the listener).** The listener writes each message it receives as one line of a spool
file in `data/inbox/NIX_SYSTEM/` (see `docs/architecture.md`, "The syslog listener"), so the same parser reads it.
Messages on the wire start with a **`<PRI>`**: `<` 1 to 3 digits `>`, a number from 0 to 191 that packs the
*facility* (what kind of program: `PRI // 8`) and the *severity* (how urgent: `PRI % 8`). Three shapes are read:

- **RFC 3164 (traditional):** `<PRI>` followed by a classic line: `<38>Dec  5 08:49:01 web1 sshd[1234]: ...`
  (rsyslog's `RSYSLOG_TraditionalForwardFormat`, its default for forwarding). The year and zone rules of classic
  lines apply.
- **`<PRI>` with an ISO time:** `<38>2026-12-05T08:49:01.123+00:00 web1 sshd[1234]: ...` (rsyslog's
  `RSYSLOG_ForwardFormat`).
- **RFC 5424:** `<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA [MSG]`, for example
  `<38>1 2026-12-05T08:49:01.123Z web1 sshd 1234 - - Failed password for root from 203.0.113.5 port 52144 ssh2`
  (util-linux `logger` sends this to a network target). Any header field can be `-`, which means "none".
- **A tag cut at 32 characters (Block 7.10).** rsyslog's forward templates write only the first 32 characters of
  the tag (`program[pid]:`), so a long name loses its colon:
  `<30>2026-12-13T02:27:23.97+00:00 lnx01 amazon-ssm-agent.amazon-ssm-agen 2026-12-13 02:27:23 INFO ...`.
  A tag of exactly 32 characters with no colon, then a space, is read as cut: the program is what's left (a cut
  pid is dropped) and `additional["syslog_tag_cut"]` is `"true"`.
  - TIMESTAMP is the ISO form above (fraction 1 to 6 digits). A `-` time is a `ParseError` (`no time in the RFC
    5424 header`): an event needs its time.
  - HOSTNAME, APP-NAME, PROCID go where the classic host, program and pid go. APP-NAME is the program the message
    rules use (so `sshd` lines become logins). PROCID is text and goes to `process.pid` as it is.
  - MSGID → `additional["syslog_msgid"]`; STRUCTURED-DATA (one or more `[id name="value" ...]`, values may escape
    `"`, `\` and `]` with a backslash) → `additional["syslog_structured_data"]`, as written.
  - A UTF-8 BOM at the start of MSG is dropped. A missing MSG is an empty message (a `generic` event).
  - VERSION must be `1`; a field longer than RFC 5424 allows (HOSTNAME 255, APP-NAME 48, PROCID 128, MSGID 32
    characters) or broken structured data is a `ParseError`.
- **Every `<PRI>` line:** facility and severity names go to `additional["syslog_facility"]` and
  `additional["syslog_severity"]` (not to `security_result.severity`, which is a security verdict, not a message
  priority). Facilities: `kern`, `user`, `mail`, `daemon`, `auth`, `syslog`, `lpr`, `news`, `uucp`, `cron`,
  `authpriv`, `ftp`, `ntp`, `security`, `console`, `solaris-cron`, `local0` to `local7`. Severities: `emerg`,
  `alert`, `crit`, `err`, `warning`, `notice`, `info`, `debug`. A PRI over 191 is a `ParseError`.
- `metadata.description` stays the whole line as stored, `<PRI>` included.

The **header** is the time, host and `program[pid]:` (the pid is optional, as in `kernel:`). Missing year or timezone:
see `docs/architecture.md` (`HK_SYSLOG_TZ`, default UTC).
Header regexes are matched against the whole line with `fullmatch` and the ASCII flag: `\d` is only 0-9, and a line
end can't slip past the end (Block 8a). Month names are capitalised (`Dec`), and a one-digit day is padded with a
space (`Dec  5`). A pid must be digits. A line without a readable header gives the `ParseError`
`no syslog header (time, host, program:) at the start of the line`, never quoting the line.

**Fixed values:** `metadata.vendor_name` = `Linux`, `metadata.product_name` = the program (`sshd`, `sudo`, …).
`metadata.product_event_type` = the label in the table below (our own labels). `metadata.description` = the whole line.

**Where the header goes:** for `USER_LOGIN` and `USER_LOGOUT`, the host is the machine being logged into, so host,
program and pid go to `target.hostname`, `target.application`, `target.process.pid`. For every other event they go to
`principal.hostname`, `principal.application`, `principal.process.pid` (the machine that did it).

| Message (examples shortened) | Label | Event type and fields |
|------------------------------|-------|-----------------------|
| `Failed password for <user> from <ip> port <n> ssh2` | `sshd_failed_password` | `USER_LOGIN`, `BLOCK` |
| `Failed password for invalid user <user> from …` | `sshd_failed_password` | same, plus `additional["invalid_user"]` = `true` |
| `Failed publickey for <user> from …` | `sshd_failed_publickey` | `USER_LOGIN`, `BLOCK` |
| `Invalid user <user> from <ip> port <n>` | `sshd_invalid_user` | `USER_LOGIN`, `BLOCK`, mechanism `MECHANISM_UNSPECIFIED` |
| `Accepted password\|publickey\|keyboard-interactive/pam for <user> from …` | `sshd_accepted` | `USER_LOGIN`, `ALLOW` |
| `pam_unix(<svc>:session): session opened for user <user>(uid=<n>) by …` | `pam_session_opened` | `GENERIC_EVENT`, `target.user.userid`, `additional["uid"]` |
| `pam_unix(<svc>:session): session closed for user <user>` | `pam_session_closed` | `USER_LOGOUT` |
| `sudo: <user> : TTY=… ; PWD=… ; USER=<runas> ; COMMAND=<cmd>` | `sudo_command` | `PROCESS_LAUNCH`, `ALLOW` |
| `sudo: <user> : N incorrect password attempts ; …` or `user NOT in sudoers ; …` | `sudo_denied` | `PROCESS_LAUNCH`, `BLOCK` |
| `message repeated N times: [ <message> ]` (N is 1 to 10 digits) | label of the inner message | parse the inner message; `additional["repeat_count"]` = N |
| anything else | `generic` | `GENERIC_EVENT` |

- In sshd lines: `<user>` → `target.user.userid`; `from <ip> port <n>` → `principal.ip`, `principal.port`.
  The IP can be IPv4 or IPv6 (`2001:db8::5`); the pattern must accept both. A link-local IPv6 source carries its
  zone, the network card it came in on (`fe80::5054:ff:fe12:3456%eth0`): the address goes to `principal.ip` and the
  zone (`eth0`) to `additional["principal_ip_zone"]` (P3-fix, Don 2026-12-11, choice B). The UDM model refuses a
  scoped address, so before this fix such a login was only a parse error, hidden from login hunts.
- **Login details:** sshd `extensions.auth.type` = `AUTHTYPE_UNSPECIFIED` for every sshd login line, as in Google's
  parser. `mechanism`: password and keyboard-interactive → `USERNAME_PASSWORD`, publickey → `MECHANISM_OTHER`,
  `Invalid user` (no method named) → `MECHANISM_UNSPECIFIED`; the method word → `additional["auth_method"]`.
  (Google's parser sets `USERNAME_PASSWORD` on every line; see `docs/secops-differences.md`.)
- **sudo:** `<user>` → `principal.user.userid`; `USER=<runas>` → `target.user.userid`;
  `COMMAND` → `target.process.command_line`, its first word → `target.process.file.full_path`.
  sudo is the parent, so its pid stays in `principal.process.pid` (the classic `PROCESS_LAUNCH` pitfall).
- Phase 3 produces no `STATUS_UPDATE`; unknown messages are `GENERIC_EVENT`.

sshd lines don't include the server's own port. **Never invent `target.port = 22`.**

**sshd reading rules (Don, 2026-12-10, Block 8b):**
1. The user name is read greedily up to the **last** ` from `. A user name typed by an attacker, such as
   `x from 198.51.100.9 port 22`, can't fake the source address. The pattern stays linear (a test checks it).
2. If sshd logs a host name instead of an IP (sshd's `UseDNS yes`), it goes to `principal.hostname`, not
   `principal.ip`. The line is still a login, not a `ParseError`.
3. ` port <n>` is optional (older OpenSSH leaves it out); anything after `ssh2` (such as `: RSA SHA256:...` on
   publickey lines) is ignored. `Failed keyboard-interactive/pam` is not in the table and stays `generic` for now.
   `invalid user` is accepted in both `Failed` rows. sshd lines that match no row stay `generic`, header in `principal`.
4. The sshd rows also apply to programs `sshd-session` (OpenSSH 9.8+) and `sshd-auth` (OpenSSH 10), which write the
   login lines on newer servers (Don, 2026-12-10; to build in 8c).

**pam, sudo and repeat reading rules (Don, 2026-12-10, Block 8c):**
1. pam session lines match whatever the program is (`sshd`, `sudo`, `CRON`, `systemd-logind`...); they are tried first.
2. sudo (program `sudo` only): the part after `<user> : ` is split on ` ; ` in plain Python. `COMMAND` is always last:
   everything after `COMMAND=` is the command, even if it holds ` ; ` itself. A first part of `N incorrect password
   attempts` or `user NOT in sudoers` is `sudo_denied`, and that text also goes to `security_result.summary`.
   A line whose first part is `TTY=...`, or `PWD=...` (a command with no terminal, Block 10.9), is `sudo_command`.
   Any other sudo line, or one with no `USER=` or
   `COMMAND=`, stays `generic`.
3. `message repeated N times: [ <message>]` is unwrapped one level: the inner message goes through the same rules,
   and a second `message repeated` inside it stays `generic`. N must be 1 to 10 digits (P3-fix, Don 2026-12-11,
   choice A): a longer count is not unwrapped, so the line stays a `generic` event with its full text. Before, a
   count over 4,300 digits crashed the parser, and any user who can write to syslog could hide a whole file.

**Edge cases:**
- OpenSSH writes `Invalid user X` and then `Failed password for invalid user X` for one attempt: two `BLOCK` events.
  Hunts that count failures must allow for this (add `AND NOT metadata.product_event_type = "sshd_invalid_user"`).
- `message repeated N times` gives **one** event with `repeat_count`, not N. sshd lines rarely repeat exactly (the
  source port changes), so brute-force counts are barely affected.
- Identical lines in one file are all kept (the occurrence counter gives each its own ID).
- Blank lines (empty, or only spaces and tabs) are skipped and counted; a BOM at the start of a file is dropped
  (see `docs/architecture.md`). `-- MARK --` and other lines with no `program:` part are a `ParseError`.
- Program names can contain `-`, `/` or uppercase (`systemd-logind`, `CRON`, `/usr/sbin/cron`).
- A line over 256 KiB is a `ParseError`.

**Sample files** (`tests/samples/NIX_SYSTEM/`; Phase 3, plus the two wire samples of Phase 7):

| File | Covers |
|------|--------|
| `sshd_failed_password.log` | `BLOCK`, password mechanism (done 8b) |
| `sshd_invalid_user.log` | `Invalid user` + `Failed password for invalid user` (done 8b) |
| `sshd_accepted_password.log`, `sshd_accepted_publickey.log` | `ALLOW`, both mechanisms (done 8b) |
| `sshd_session.log` | session opened (`GENERIC_EVENT`) and closed (`USER_LOGOUT`) (done 8c) |
| `sshd_ipv6.log` | IPv6 source address (done 8b) |
| `sudo.log` | command allowed, wrong password, not in sudoers (done 8c) |
| `message_repeated.log` | `repeat_count` (done 8c) |
| `sshd_session_program.log` | `sshd-session` program (OpenSSH 9.8+): login and pam line (done 8c) |
| `iso_timestamp.log` | ISO header: 6-digit fraction with offset, no fraction, a 3-digit fraction, and `Z` (done 8a) |
| `other_programs.log` | `CRON`, `systemd-logind`, `kernel:` → `GENERIC_EVENT` (done 8a) |
| `bad_lines.log` | blank line, `-- MARK --`, garbage → skips and parse errors (done 8a) |
| `duplicate_lines.log` | two identical lines → two events, two IDs (done 8a) |
| `year_rollover.log` | read at Dec 10 04:00: `Dec 11 04:00` stays this year, `Dec 11 05:00` and `Dec 31` go to last year (done 8a) |
| `brute_force_then_success.log` | 6 failures then a success, same user and IP, within 15 minutes (a brute-force hunt sample) (done 8b) |
| `wire_rfc3164.log` | `<PRI>` before a classic and an ISO line, facility and severity names, a PRI over 191 (Phase 7) |
| `wire_rfc5424.log` | RFC 5424: every field, `-` fields, structured data with an escaped `]`, a BOM, an sshd login, a `-` time (Phase 7) |

**Check query:** `metadata.log_type = "NIX_SYSTEM" AND metadata.event_type = "USER_LOGIN" AND security_result.action = "BLOCK"`

## AWS_VPC_FLOW (VPC Flow Logs, Phase 7)

**Format:** S3-delivered text files, usually gzipped (`.log.gz`). The **first line is a header** naming the fields,
space-separated; every other line is one flow record with one value per field, space-separated. A flow log can pick
its own fields and order (a *custom format*), so **columns are read by the header's names, never by position**. The
default (version 2) format has 14 fields:
`version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status`.
Versions 3 to 5 add fields such as `vpc-id`, `subnet-id`, `instance-id`, `tcp-flags`, `type`, `pkt-srcaddr`,
`pkt-dstaddr`, `region`, `az-id`, `flow-direction` and `traffic-path`. A value that doesn't apply is written as `-`.
Parquet delivery is not supported (a file starting with `PAR1` is one parse error at record 0: switch the flow log
to the text format).

**Splitting** (ingest, `split_vpc_flow`): the header must be one or more unique names made of `a` to `z`, `0` to `9`
and `-`, else the whole file is one parse error at record 0. Each row must have as many values as the header has
names, else that row is a parse error. Blank lines are skipped and counted. Each record's text is
`canonical_json({name: value, ...})`, the same canonical JSON as CloudTrail, so a record's event ID doesn't depend on
the column order. Rows whose `log-status` is `NODATA` (no traffic in the window) or `SKIPDATA` (AWS dropped records)
hold no flow: they are skipped and counted with the blank lines, and `SKIPDATA` also logs a warning, because it means
data was lost before it reached us.

**Fixed values:** `metadata.vendor_name` = `AMAZON`, `metadata.product_name` = `AWS VPC Flow` (our choice: Google's
mapping page could not be read on 2026-12-11; `AMAZON` is the vendor Google's CloudTrail parser uses).
`metadata.product_event_type` is not set.

**Event type:** `NETWORK_CONNECTION`. If both `srcaddr` and `dstaddr` are missing (`-` or no column), the record is a
`GENERIC_EVENT` (as Google's parser does, per its change log). `NETWORK_FLOW` is also a real UDM type, but Google's
parser doesn't use it.

| Raw field | UDM field |
|-----------|-----------|
| `start` (whole seconds since 1970) | `metadata.event_timestamp`. Missing, `-`, not 1 to 11 digits, or past year 9999 → `ParseError` |
| `srcaddr`, `srcport` | `principal.ip`, `principal.port` |
| `dstaddr`, `dstport` | `target.ip`, `target.port` |
| `protocol` (a number) | `network.ip_protocol`, by the number table in `docs/udm-subset.md` (1 `ICMP`, 6 `TCP`, 17 `UDP`, 47 `GRE`, 50 `ESP`, 58 `ICMP6`, any other `UNKNOWN_IP_PROTOCOL`). For `ICMP` and `ICMP6` the ports are left out (AWS writes 0) |
| `bytes`, `packets` | `network.sent_bytes`, `network.sent_packets`: each record is one direction, sent by its source |
| `action` | `security_result.action`: `ACCEPT` → `["ALLOW"]`, `REJECT` → `["BLOCK"]`; `-` → no `security_result`; any other value → `ParseError` |
| `flow-direction` | `network.direction`: `ingress` → `INBOUND`, `egress` → `OUTBOUND`; any other value is kept in `additional` (a new AWS value must not cost the record) |
| `pkt-srcaddr`, `pkt-dstaddr` (Phase 12) | `intermediary.ip`, each only when it differs from `srcaddr` / `dstaddr` (the other side of a NAT hop, as Google maps them); an equal one adds nothing. A bad address is a `ParseError` |
| `instance-id` (Phase 12) | The instance whose interface logged the flow: `principal.resource` on `egress`, `target.resource` on `ingress`, `resource_type` `VIRTUAL_MACHINE`; with no known `flow-direction` it stays in `additional` |
| every other field with a value (`version`, `account-id`, `interface-id`, `end`, `log-status`, `vpc-id`, `subnet-id`, `tcp-flags`, `type`, `traffic-path`, `pkt-src-aws-service`, `pkt-dst-aws-service`, `reject-reason`, ...) | `additional`, under its own name |

- `-` is a missing value, never 0 or an empty text. A value of the wrong kind (a port that isn't a number, a bad IP,
  a number over 19 digits, or a `bytes`/`packets` count over 9,223,372,036,854,775,807, the largest whole number
  search can compare: P7-fix) is a `ParseError` for that record. Numbers are plain digits (`-5`, `+5` or `5.0` are
  errors). A `protocol` number not in the table (any whole number, even over 255) is `UNKNOWN_IP_PROTOCOL`, and the
  number itself is kept in `additional["protocol"]` so it can still be hunted.
- The record text is the splitter's JSON object; anything else (a hand-made archive file) is a `ParseError`.
- `pkt-srcaddr`/`pkt-dstaddr` (the address in the packet, behind NAT) go to `intermediary`, as Google maps them
  (Phase 12, Block 12.3; before that they stayed in `additional`). **Hunt with it:** the public end of a flow that
  went through the NAT gateway, `metadata.log_type = "AWS_VPC_FLOW" AND intermediary.ip = "203.0.113.9"`; every flow
  logged on one instance's interface, `principal.resource.name = "i-0abc" OR target.resource.name = "i-0abc"`.

**Sample files** (`tests/samples/AWS_VPC_FLOW/`):

| File | Covers |
|------|--------|
| `default_v2.log` | default fields: SSH from 10.0.1.15 (example query 5), a rejected RDP probe, DNS over UDP, an ICMP ping, a `NODATA` and a `SKIPDATA` row |
| `custom_order.log` | version 5 fields in a custom order: `flow-direction`, `pkt-srcaddr`, `vpc-id`, `instance-id`, `tcp-flags`, `-` values |
| `ipv6.log` | IPv6 addresses |
| `gzipped.log.gz` | gzip, read like the others |
| `bad_rows.log` | a short row, a `start` that isn't a number, a bad IP, port 70000, an unknown action, an unknown protocol number (stored as `UNKNOWN_IP_PROTOCOL`), both addresses missing (`GENERIC_EVENT`) |
| `no_header.log` | first line is a record, not a header: 1 file-level parse error |
| `header_only.log` | no records: nothing stored, no errors |
| `flows.parquet` | Parquet: 1 file-level parse error |

**Check queries:** `metadata.log_type = "AWS_VPC_FLOW" AND security_result.action = "BLOCK"`, and example query 5,
`principal.ip = "10.0.1.15" AND target.port = 22`.

## WINEVTLOG (Windows event logs, Phase 7, Don 2026-12-12)

**Format:** **JSON lines** as NXLog writes them (`im_msvistalog` with `to_json()`): one JSON object per line, the
event's fields at the top level. This is the JSON shape in Google's WINEVTLOG documentation (`EventTime`,
`Hostname`, `EventID`, `SourceName`, `Channel`, `Message`, then the event's own data such as `TargetUserName` and
`IpAddress`). **Also Windows event XML** (Don chose "Both" on the format card, 2026-12-12): the native `<Event>`
XML that `wevtutil qe /f:xml`, `Get-WinEvent ... ToXml()` and Bindplane `raw: true` write (see "Event XML" below).
Both forms go in the one folder, `inbox/WINEVTLOG/`; a file whose first character (after a BOM and spaces) is `<` is
read as XML, any other as JSON lines. Winlogbeat's JSON is not read.

**Splitting** (ingest, `split_json_lines`): like `split_lines`, one record per line (line number = record index;
blank lines skipped; a line over `HK_MAX_RECORD_BYTES` is an error). Each line must be **strict JSON** (the same
reader as CloudTrail: a duplicate key, `NaN`/`Infinity`, nesting Python can't follow, or a number Python can't keep
is an error for that line) and a JSON **object**, else an error for that line. The record text is
`canonical_json(object)`, so the event ID doesn't depend on key order or spacing.

**Event XML** (`split_event_xml`, Phase 7, Blocks 7.7 to 7.8b and P7X-fix):

- **Reading.** `defusedxml` with DTDs forbidden, so entity bombs ("billion laughs") and external entities are refused
  before anything is expanded. A UTF-16 file (BOM `FF FE` or `FE FF`, as PowerShell's `Out-File` writes) is decoded
  as UTF-16; any other as UTF-8 with bad bytes replaced, as for every source. One XML declaration at the start of a
  record or file is dropped. The parser underneath is expat, which ships inside Python: keep Python up to date
  (`python -c "import pyexpat; print(pyexpat.EXPAT_VERSION)"` shows it). The expat fixes since 2.9.0 cover entity
  expansion (refused here before it starts) and APIs this reader doesn't use (review note N-X1).
- **Splitting.** *One event per line* (Bindplane, `ToXml()` per line): when the first line that is not blank starts
  with `<Event`, ends with `</Event>` and holds one event, every line is its own record (record index = line number,
  blank lines skipped, a line over the record cap or one that is not one well-formed `Event` element is an error for
  that line). *A whole document* otherwise (`wevtutil` writes events one after another with no outer element): the
  text is read as the children of an `<Events>` element (added when the file has none); each `Event` child is a
  record (index = its position from 1). An XML error in a document is one error for the whole file (record 0, the
  reason names the line and column), as for a CloudTrail file whose outer shape is broken; the events before the
  break are kept. An element under the root that is not an `Event`, or an event over the record cap (measured as
  UTF-8), is an error for that position.
- **Fields.** Each event becomes the same flat object as an NXLog JSON line, so `parse_winevtlog` reads both. Element
  names are matched without their namespace. From `System`: `Provider@Name` → `SourceName`, `Provider@Guid` →
  `ProviderGuid`, `EventID` → `EventID`, `Version`, `Level`, `Task`, `Opcode`, `Keywords` (text as written),
  `TimeCreated@SystemTime` → `EventTime`, `EventRecordID` → `RecordNumber`, `Correlation@ActivityID` → `ActivityID`,
  `Execution@ProcessID` / `@ThreadID` → `ProcessID` / `ThreadID`, `Channel`, `Computer` → `Hostname`,
  `Security@UserID` → `UserID` (Sysmon for Linux spells it `UserId`: read the same way, Block 10.3). `EventData/Data Name="X"` → `X` (an empty element is empty text, so no value).
  `Data` without a name → the list `Data`, in order. `EventData/Binary` → `Binary`. `UserData`: the children of its
  one element (`LogFileCleared` for 1102) → their names. `RenderingInfo/Message` (`/f:RenderedXml`) → `Message`.
  Values are text; an attribute or element that is missing is left out.
- **Nothing is dropped (P7X-fix).** A value nested deeper (`EventData/ComplexData`, a `UserData` child with
  children of its own, or a part of the event this list doesn't name, such as `ProcessingErrorData`) is kept under
  a dotted name built from its path, each step named by its `Name` attribute or else its element name:
  `<ComplexData Name="y"><Data Name="a">` → `y.a`, `UserData/H/Outer/Inner` → `Outer.Inner`,
  `ProcessingErrorData/ErrorCode` → `ProcessingErrorData.ErrorCode`. Attributes of those elements are kept as
  `path@attribute` (`Outer@Attr`, searchable as `additional.fields["Outer@Attr"]` from Block 8.0). A value nested more than 8 levels below its part is an error for that event
  (the reason says so). Only `System` children this list doesn't name (schema details such as `EventID@Qualifiers`)
  and `RenderingInfo` display strings other than `Message` are left out.
- **Names that clash (P7X-fix).** The `System` fields and `Message` are read first, whatever order the XML uses,
  and keep their names. A data value named like one of them is kept as `EventData.<Name>` (or `UserData.<Name>`):
  firewall events 5156 and 5157 have `<Data Name="ProcessID">` (the application's process) beside
  `Execution@ProcessID` (the kernel's, 4), so the event holds `ProcessID` = 4 and `EventData.ProcessID` = 4556.
  (NXLog keeps only the `System` value; this keeps both.) Any other name given twice (two `System` `EventID`s, two
  `Data` with the same `Name`) is an error for that event, as a duplicate JSON key is, so a second value can't hide
  the first. The record text is the object's `canonical_json`.

**Fixed values:** `metadata.vendor_name` = `Microsoft`; `metadata.product_name` = `SourceName` (or `ProviderName`
when there is no `SourceName`; otherwise an event's own `ProviderName` data, such as 5058's key storage provider,
stays in `additional`: Block 10.5), such as `Microsoft-Windows-Security-Auditing`; `metadata.product_event_type` = the event ID as text (`"4624"`);
`metadata.product_log_id` = `RecordNumber` as text; `metadata.description` = `Message`.

**Every record:**

| Raw field | UDM field |
|-----------|-----------|
| `EventID` | Required: a whole number 0 to 65535 (JSON number, or digits as text); else `ParseError` |
| `EventTime` | `metadata.event_timestamp`. ISO 8601 with a zone (`2026-12-10T04:00:00Z`, `...+01:00`) or NXLog's default `2026-12-10 04:00:00`, which has no zone and is read in `HK_SYSLOG_TZ` (the lab's log time zone, as for classic syslog). Missing or another form → `ParseError` |
| `Hostname` | the machine that wrote the event: `target.hostname` for logins and logouts (the machine logged into, as for sshd), `principal.hostname` for every other event |
| every other field with a value, not used below | `additional`, under its own name (numbers and true/false as text; `-` and empty text are no value; a nested value as its canonical JSON) |

`-` is Windows' "no value" in event data: it is never written to a UDM field. A value of the wrong kind (an
`IpAddress` that is not an IP address, an `IpPort` over 65535, a process ID that isn't `0x` and hex digits) is a
`ParseError` for that record, as for the other sources.

**Event types** (`Channel` `Security`, except 7045 in `System`; any other event ID or channel is a `GENERIC_EVENT`
with `principal.hostname` and the fields in `additional`):

| Event ID | Meaning | `metadata.event_type` | `security_result.action` |
|----------|---------|-----------------------|--------------------------|
| 4624 | an account logged on | `USER_LOGIN` | `ALLOW` |
| 4625 | an account failed to log on | `USER_LOGIN` | `BLOCK` |
| 4634, 4647 | logged off (4647: the user asked) | `USER_LOGOUT` | |
| 4648 | a logon with explicit credentials (runas, `net use /user:`) | `USER_LOGIN` | `ALLOW` |
| 4688 | a process was created | `PROCESS_LAUNCH` | |
| 4720 | a user account was created | `USER_CREATION` | |
| 4726 | a user account was deleted | `USER_DELETION` | |
| 4728, 4732, 4756 | a member was added to a global, local or universal security group | `GROUP_MODIFICATION` | |
| 1102 | the Security log was cleared | `SYSTEM_AUDIT_LOG_WIPE` | |
| 7045 | a service was installed (`System` channel) | `SERVICE_CREATION` | |

**Logins and logouts** (4624, 4625, 4634, 4647, 4648):

| Raw field | UDM field |
|-----------|-----------|
| `TargetUserName` | `target.user.userid` |
| `IpAddress`, `IpPort` | `principal.ip`, `principal.port` (`-`, and port `0`, are no value). A scoped IPv6 address keeps its zone in `additional["principal_ip_zone"]`, as for sshd. An IPv4-mapped address (`::ffff:203.0.113.50`, how Windows writes an IPv4 client on a dual-stack port) is stored as its IPv4 address (`203.0.113.50`), so one hunt finds it in every source (P7W-fix) |
| `WorkstationName` | `principal.hostname` |
| `SubjectUserName` | 4648: `principal.user.userid` (who used the other credentials); other IDs: `additional` (Windows' own service account, mostly `HOST$` or `-`) |
| `TargetServerName` | 4648: `target.hostname` (where the credentials were used), instead of `Hostname` |
| `LogonType` | `extensions.auth.mechanism`: 2 `INTERACTIVE`, 3 `NETWORK`, 4 `BATCH`, 5 `SERVICE`, 7 `UNLOCK`, 8 `NETWORK_CLEAR_TEXT`, 9 `NEW_CREDENTIALS`, 10 `REMOTE_INTERACTIVE` (RDP), 11 `CACHED_INTERACTIVE`, 12 `CACHED_REMOTE_INTERACTIVE`, 13 `CACHED_UNLOCK`, any other number `MECHANISM_OTHER`, none `MECHANISM_UNSPECIFIED`. The number also stays in `additional["LogonType"]`. `extensions.auth.type` = `AUTHTYPE_UNSPECIFIED` |

**Processes** (4688): `principal.user.userid` = `SubjectUserName`; `principal.process.pid` = `ProcessId` and
`principal.process.file.full_path` = `ParentProcessName` (the parent); `target.process.pid` = `NewProcessId`,
`target.process.file.full_path` = `NewProcessName`, `target.process.command_line` = `CommandLine` (the new program).
Windows writes process IDs in hex (`0x1a4`); they are stored as decimal text (`"420"`), the form UDM uses.

**Accounts** (4720, 4726): `principal.user.userid` = `SubjectUserName` (who did it); `target.user.userid` =
`TargetUserName` (the account). **Groups** (4728, 4732, 4756): `principal.user.userid` = `SubjectUserName`;
`target.user.userid` = `MemberName`, or `MemberSid` when the name is `-` (local accounts); the group's name
(`TargetUserName` in these events) goes to `additional["group_name"]`. **Log cleared** (1102):
`principal.user.userid` = `SubjectUserName`. **Service installed** (7045): `target.application` = `ServiceName`,
`target.process.file.full_path` = `ImagePath`.

**Samples** (`tests/samples/WINEVTLOG/`, every name and address from documentation ranges):

| File | What it covers |
|------|----------------|
| `logons.log` | an RDP brute force from `203.0.113.50`: 4625 three times, then 4624 type 10; a network logon; 4634 and 4647; a 4648 |
| `processes.log` | 4688: `powershell.exe -enc ...` started by `cmd.exe`, and a plain `whoami` |
| `accounts.log` | 4720 a new user, 4732 added to Administrators (`MemberSid` only), 4726, 1102 |
| `services.log` | 7045 a service from a temp folder |
| `other_events.log` | 4672 and an Application event: `GENERIC_EVENT` |
| `zone_times.log` | NXLog's zone-less `EventTime` and ISO times with offsets |
| `bad_lines.log` | not JSON, a JSON list, a duplicate key, `NaN`, no `EventID`, a bad time, a bad IP, a bad process ID: one error each, the good line kept |
| `xml_wevtutil.xml` | `wevtutil` output, events one after another (pretty-printed, namespaced): a 4625 and 4624 from `198.51.100.44`, a 4688, a 1102 (`UserData`), a 7045 (`System`), an Application event with unnamed `Data` |
| `xml_lines.xml` | one event per line (Bindplane): a 4624 with `RenderingInfo`, a 4720, a 4732; then a broken line, a DTD (refused), a `Data` name given twice: one error each |
| `xml_utf16.xml` | a UTF-16 document with an XML declaration and an `<Events>` root, as PowerShell writes it: one 4648 |
| `xml_broken.xml` | a document cut off in the middle: the first event kept, one error for the file (record 0) |

**Check queries:** `metadata.log_type = "WINEVTLOG" AND extensions.auth.mechanism = "REMOTE_INTERACTIVE"` (RDP
logons), `principal.ip = "203.0.113.50" AND metadata.event_type = "USER_LOGIN"` (the brute force, success last), and
`target.process.command_line = /\s-enc(odedcommand)?\s/ nocase` (encoded PowerShell).

## Sysmon, Windows and Linux (Phase 10, Blocks 10.2 and 10.3, Don 2026-12-13)

Sysmon writes the same event IDs and field names on Windows (channel `Microsoft-Windows-Sysmon/Operational`, in
`WINEVTLOG`) and on Linux (channel `Linux-Sysmon/Operational`, inside a `NIX_SYSTEM` line from the program
`sysmon`). Both are read by `parsers/sysmon.py` from the same flat field object event XML becomes (see "Event XML"
above). Everything in "Every record" above still holds (time, host, metadata, `additional`); this section says what
Sysmon adds.

**On Linux** (Block 10.3) a line from the program `sysmon` whose message starts with `<Event` (after spaces) holds
one event element. It is read with the same `defusedxml` reader as Windows event XML (`eventxml.read_event`: DTDs
refused, the same nesting limit, the same flat field object); a message that is not one well-formed `Event` is a
`ParseError`. Any other `sysmon` message (plain text) stays a generic syslog line. From the flat object on, the event is
read exactly as a Windows event is (`parse_winevtlog`'s rules, so "Every record" above holds), routed here by its
channel. So:

- The event's own time (`TimeCreated`) is the event time. The syslog header's time goes to
  `additional["syslog_time"]` (ISO 8601), its pid (if any) to `additional["syslog_pid"]`, and its facility, severity,
  MSGID, structured data and cut-tag mark to `additional` as for any line.
- `Computer` is the host (the header's host when `Computer` is missing). The header's host is also always kept in
  `additional["syslog_host"]` (P10-fix): `Computer` is text any program can write, while the header's host names the
  machine that sent the line, so a forged event still shows where it came from.
- On all three routes that read a record out of a syslog message (Sysmon for Linux, auditd, Wazuh), the `syslog_*`
  names in `additional` belong to the header: a value the record itself gives under one of them is kept as `NAME#2`.
- `metadata.log_type` stays `NIX_SYSTEM`; `metadata.vendor_name` is `Microsoft` (Sysmon for Linux is Microsoft's),
  `metadata.product_name` the provider, `Linux-Sysmon`; `metadata.description` is the whole line, as for any syslog
  line.
- `Security@UserId` (Linux's spelling; the uid Sysmon runs as, `0`) is read as `UserID`, so it is kept too.

**Every Sysmon event:**

| Raw field | UDM field |
|-----------|-----------|
| `Hostname` (`Computer`) | `principal.hostname` |
| `User`, `SourceUser` (`DOMAIN\name`) | `principal.user.userid` = name, `principal.administrative_domain` = DOMAIN, split at the last `\` (no `\`: all of it is the name). Linux writes a plain name (`root`) |
| `Image`, `ProcessId`, `ProcessGuid` | the acting process: `principal.process.file.full_path`, `.pid`, `.product_specific_process_id` = `SYSMON:` + the GUID (SecOps' form) |
| `RuleName` | `security_result.rule_name` (the config's tag, such as `technique_id=T1059.001` or `T1183,IFEO`); `-` is no value |
| `Hashes` (`MD5=..,SHA1=..,SHA256=..,IMPHASH=..`), or `Hash` (event 15) | the event's file (below): `md5`, `sha1`, `sha256`, in lower case. `IMPHASH` → `additional["IMPHASH"]`; any other name → `additional` under that name |
| `TargetUser` (8, 10) | `target.user.userid` and `target.administrative_domain`, split the same way |
| `SourceProcessGuid`, `TargetProcessGuid` | also read when spelled `...GUID` (Sysmon writes event 10's that way) |
| `ProcessGuid` (any prefix) of all zeros, `{00000000-0000-0000-0000-000000000000}` | Sysmon's "unknown process" (Linux writes it for a parent it never saw): no value, like `-` |
| `UtcTime`, `UserID` (the Sysmon service's own account, always `S-1-5-18`), `ParentUser`, `SourceHostname`, `EventType`, and every other field | `additional` |

`Hashes` is read only when every comma-separated piece is `NAME=value` (letters and digits, then a value) and no
name comes twice; otherwise it stays whole in `additional["Hashes"]`, so nothing is lost. A value these tables don't
map (a `Protocol` other than `tcp` or `udp`, an `Initiated` other than `true` or `false`, a `QueryStatus` that is not
a whole number 0 to 65535) also stays in `additional` under its own name.

A process ID must be 1 to 10 plain digits, a port a whole number 0 to 65535, an address a real IP address
(IPv4-mapped IPv6 stored as IPv4, as for logons); otherwise the record is a `ParseError` naming the field.

**By event ID** (any other ID: `GENERIC_EVENT`, still with the acting process when it has one):

| ID | Meaning | `metadata.event_type` | Also |
|----|---------|-----------------------|------|
| 1 | process created | `PROCESS_LAUNCH` | the **parent** is `principal.process` (`ParentImage`, `ParentProcessId`, `ParentProcessGuid`, `ParentCommandLine`); the **new** program is `target.process` (`Image`, `ProcessId`, `ProcessGuid`, `CommandLine`, `Hashes` → `target.process.file`); `User` is `principal.user` (the account the new program runs as) |
| 2 | a file's creation time changed (timestomping) | `FILE_MODIFICATION` | `TargetFilename` → `target.file.full_path` |
| 3 | network connection | `NETWORK_CONNECTION` | `SourceIp`/`SourcePort` → `principal.ip`/`port`; `DestinationIp`/`DestinationPort`/`DestinationHostname` → `target.ip`/`port`/`hostname`; `Protocol` → `network.ip_protocol` (`tcp` `TCP`, `udp` `UDP`, in any case); `Initiated` `true` → `network.direction` `OUTBOUND`, `false` → `INBOUND` |
| 4 | Sysmon started or stopped | `STATUS_UPDATE` | |
| 5 | process ended | `PROCESS_TERMINATION` | the ended process (`Image`, `ProcessId`, `ProcessGuid`) is `target.process` |
| 6 | driver loaded | `PROCESS_MODULE_LOAD` | `ImageLoaded`, `Hashes` → `target.file` |
| 7 | image (DLL) loaded | `PROCESS_MODULE_LOAD` | `ImageLoaded`, `Hashes` → `target.file` |
| 8 | remote thread created (injection) | `PROCESS_INJECTION` | `SourceImage`/`SourceProcessId`/`SourceProcessGuid` → `principal.process`; `Target...` → `target.process`; `TargetUser` → `target.user` |
| 10 | process opened (such as reading `lsass.exe`) | `PROCESS_OPEN` | as 8; `GrantedAccess` stays in `additional` |
| 11 | file created | `FILE_CREATION` | `TargetFilename` → `target.file.full_path` |
| 12 | registry key or value created or deleted | `REGISTRY_CREATION` (`EventType` `CreateKey`), `REGISTRY_DELETION` (`DeleteKey`, `DeleteValue`), else `REGISTRY_MODIFICATION` | `TargetObject` → `target.registry.registry_key` |
| 13 | registry value set | `REGISTRY_MODIFICATION` | `TargetObject` up to its last `\` → `registry_key`, after it → `registry_value_name`; `Details` → `registry_value_data` |
| 14 | registry key or value renamed | `REGISTRY_MODIFICATION` | `TargetObject` → `registry_key`; `NewName` stays in `additional` |
| 15 | alternate data stream created | `FILE_CREATION` | `TargetFilename`, `Hash` → `target.file` |
| 16 | Sysmon's configuration changed | `SETTING_MODIFICATION` | |
| 17, 18 | named pipe created, connected | `PROCESS_UNCATEGORIZED` | `PipeName` stays in `additional` |
| 22 | DNS query | `NETWORK_DNS` | `QueryName` → `network.dns.questions.name`; `QueryStatus` → `network.dns.response_code` (a whole number 0 to 65535; another value stays in `additional`); `QueryResults` split at `;` into `network.dns.answers.data` (empty pieces skipped), each without a leading `type:  N ` and with an IPv4-mapped address as IPv4; `network.application_protocol` = `DNS` |
| 23, 26 | file deleted (23 archived a copy) | `FILE_DELETION` | `TargetFilename`, `Hashes` → `target.file` |
| 24, 25 | clipboard changed; process tampering | `PROCESS_UNCATEGORIZED` | |
| 27, 28 | executable or shredding blocked | `FILE_CREATION`, `FILE_DELETION` | `security_result.action` = `BLOCK` |
| 29 | executable file detected | `FILE_CREATION` | |

**Hunt with it:** `metadata.product_name = "Microsoft-Windows-Sysmon" AND metadata.event_type = "PROCESS_OPEN"
AND target.process.file.full_path = /lsass\.exe$/ nocase` (credential dumping),
`target.registry.registry_key = /\\CurrentVersion\\Run/ nocase` (Run-key persistence), and
`target.process.file.sha256 = "<hash>"` (one file everywhere it ran).

## PowerShell (Phase 10, Block 10.4, Don 2026-12-13)

Two channels in `WINEVTLOG`, read by `parsers/powershell.py`: `Microsoft-Windows-PowerShell/Operational` (provider
`Microsoft-Windows-PowerShell`) and the classic `Windows PowerShell` (provider `PowerShell`). Everything in "Every
record" above still holds; every field not named here stays in `additional` (the whole `ContextInfo`, `Payload`,
`ScriptBlockText`, and the classic events' unnamed `Data` list, so nothing is lost).

| ID | Channel | Meaning | `metadata.event_type` |
|----|---------|---------|-----------------------|
| 4103 | Operational | a command ran (module logging) | `PROCESS_UNCATEGORIZED` |
| 4104 | Operational | a script block was compiled (script block logging) | `PROCESS_UNCATEGORIZED` |
| 4105, 4106 | Operational | a script block started, stopped | `PROCESS_UNCATEGORIZED` |
| 4100 | Operational | an error | `PROCESS_UNCATEGORIZED`, `security_result.severity` = `ERROR` |
| 400 | Windows PowerShell | the engine started | `STATUS_STARTUP` |
| 403 | Windows PowerShell | the engine stopped | `STATUS_SHUTDOWN` |
| 600 | Windows PowerShell | a provider (Registry, FileSystem ...) started | `STATUS_UPDATE` |
| 800 | Windows PowerShell | a pipeline ran | `PROCESS_UNCATEGORIZED` |
| any other | either | | `GENERIC_EVENT` (the rows below still apply) |

**Every PowerShell event:**

| Raw field | UDM field |
|-----------|-----------|
| `Hostname` | `principal.hostname` |
| `UserID` (the SID the session runs as) | `principal.user.windows_sid`, and kept in `additional` |
| the host application: `Host Application` in `ContextInfo` (4103, 4100), or `HostApplication` in the classic events' `key=value` text | `principal.process.command_line` |
| the user: `User` in `ContextInfo`, or `UserId` in the `key=value` text (`DOMAIN\name`) | `principal.user.userid` and `principal.administrative_domain`, split at the last `\` as for Sysmon |
| `Path` (4104, the script's file) | `target.file.full_path` |

**Reading the two texts.** `ContextInfo` is lines of `Name = value` (spaces around the name are dropped, the
value is everything after the first ` = `). The classic events' text is the item of the unnamed `Data` list at the
place Microsoft's template puts it: the third for 400, 403 and 600, the second for 800 (whose first item is the
command itself, which anyone can fill with fake `Name=value` lines, so it is never read); other classic IDs have none
read. Its lines are `Name=value`, each with a leading tab, which arrives as
`#011` when the event came through the syslog relay (rsyslog writes control characters that way): spaces, a tab
and one `#011` are dropped from the start of a line. **The first line with a name wins**: a later line of the same
name (a command line that itself holds `HostApplication=...`, as an attacker's script can) can't replace it. An
empty value is no value.

**Cylon's own forwarder is labeled, not dropped (build-plan decision 10.4).** When the host application contains
`C:\ProgramData\Cylon\forward.ps1` (any case), or 4104's `Path` is that file, the event gets
`additional["cylon_forwarder"] = "true"`. A hunt skips the noise with `NOT additional.fields["cylon_forwarder"] =
"true"`. It only labels: an attacker who runs a script by that name hides nothing, because the event is still stored
and still found.

**Hunt with it:** `metadata.product_name = "Microsoft-Windows-PowerShell" AND metadata.product_event_type = "4104"
AND additional.fields["ScriptBlockText"] = /IEX|Invoke-Expression|FromBase64String/ nocase`, and
`principal.process.command_line = /-enc(odedcommand)?\s/ nocase`.

## Security, more event IDs (Phase 10, Block 10.5, Don 2026-12-13)

`Channel` `Security` events beyond the ten in "WINEVTLOG" above, read by `parsers/security.py`. Everything in
"Every record" still holds; every field not named here stays in `additional`.

**Who, in every Security event (old and new IDs).** A SID and a domain belong to the user they sit beside, so they go
where that user's name goes, and nowhere when the name has no UDM field in that event (they then stay in
`additional`):

| When the event maps ... | ... these go with it |
|-------------------------|----------------------|
| `SubjectUserName` → `principal.user.userid` | `SubjectUserSid` → `principal.user.windows_sid`, `SubjectDomainName` → `principal.administrative_domain` |
| `TargetUserName` → `target.user.userid` | `TargetUserSid` or `TargetSid` → `target.user.windows_sid`, `TargetDomainName` → `target.administrative_domain` (except 4740, where `TargetDomainName` is the caller's computer: it stays in `additional`) |
| `MemberName`/`MemberSid` → `target.user.userid` (4728 ...) | `MemberSid` → `target.user.windows_sid` |

So a 4624 logon now has `target.user.windows_sid` and `target.administrative_domain`, and 4688 has
`principal.user.windows_sid`; its `SubjectUserName` for logons still stays in `additional`, so its SID does too.

**New IDs.** "Subject" means `principal.user` from `SubjectUserName` (with its SID and domain); "Target user" means
`target.user` from `TargetUserName` (with its SID and domain). A hex process ID (`0x28c`) is stored as decimal text,
as for 4688; `ClientProcessId` is already decimal.

| ID | Meaning | `metadata.event_type` | Mapping |
|----|---------|-----------------------|---------|
| 4672 | special privileges given to a new logon | `USER_UNCATEGORIZED` | Subject; `PrivilegeList` stays in `additional` |
| 4768 | Kerberos TGT requested | `USER_LOGIN` | Target user; `ServiceName` → `target.application`; `IpAddress`, `IpPort` → `principal.ip`, `principal.port` (as for logons: `::ffff:` mapped, zone kept, port 0 no value); `Hostname` → `target.hostname` (the domain controller); `Status` → `security_result.action` (below); `TicketEncryptionType` stays in `additional` (`0x17` RC4 is the Kerberoasting tell) |
| 4769 | Kerberos service ticket requested | `USER_LOGIN` | as 4768 |
| 4771 | Kerberos pre-authentication failed | `USER_LOGIN` | as 4768 |
| 4776 | NTLM credentials validated | `USER_LOGIN` | `TargetUserName` → `target.user.userid`; `Workstation` → `principal.hostname`; `Hostname` → `target.hostname`; `Status` → action |
| 4798, 4799 | a user's local groups, a group's members were listed | `USER_RESOURCE_ACCESS` | Subject; `CallerProcessId` (hex), `CallerProcessName` → `principal.process`; 4798: Target user; 4799: the group, `TargetUserName`, → `additional["group_name"]` (as for 4728) |
| 4662 | an operation on a directory object | `USER_RESOURCE_ACCESS` | Subject; `ObjectName` → `target.resource.name` |
| 5379 | Credential Manager credentials were read | `USER_RESOURCE_ACCESS` | Subject; `TargetName` → `target.resource.name`; `ClientProcessId` → `principal.process.pid` |
| 5058, 5059, 5061 | a key file operation, a key migration, a cryptographic operation | `USER_RESOURCE_ACCESS` | Subject; `KeyName` → `target.resource.name`; `ClientProcessId` → `principal.process.pid` |
| 5140, 5145 | a network share was accessed, checked | `USER_RESOURCE_ACCESS` | Subject; `IpAddress`, `IpPort` → `principal.ip`, `principal.port`; `ShareName` → `target.resource.name`; 5145: `RelativeTargetName` → `target.file.full_path` |
| 4689 | a process ended | `PROCESS_TERMINATION` | Subject; `ProcessId` (hex), `ProcessName` → `target.process` |
| 4696 | a primary token was given to a process | `PROCESS_UNCATEGORIZED` | Subject; `ProcessId` (hex), `ProcessName` → `principal.process`; `TargetProcessId` (hex), `TargetProcessName` → `target.process`; Target user |
| 4697 | a service was installed | `SERVICE_CREATION` | Subject; `ServiceName` → `target.application`; `ServiceFileName` → `target.process.file.full_path` |
| 4698, 4699, 4700, 4701, 4702 | a scheduled task was created, deleted, enabled, disabled, updated | `SCHEDULED_TASK_CREATION`, `_DELETION`, `_ENABLE`, `_DISABLE`, `_MODIFICATION` | Subject; `TaskName` → `target.resource.name`; `TaskContent` (the task's XML) stays in `additional` |
| 4719 | the audit policy was changed | `SETTING_MODIFICATION` | Subject |
| 4722, 4725, 4738, 4740, 4767 | an account was enabled, disabled, changed, locked out, unlocked | `USER_CHANGE_PERMISSIONS` | Subject; Target user |
| 4723, 4724 | a password change, a password reset | `USER_CHANGE_PASSWORD` | Subject; Target user |
| 4729, 4733, 4757 | a member was removed from a global, local, universal group | `GROUP_MODIFICATION` | as 4728 (the ID says added or removed) |
| 5156, 5157 | the firewall allowed, blocked a connection | `NETWORK_CONNECTION` | `SourceAddress`, `SourcePort` → `principal.ip`, `principal.port`; `DestAddress`, `DestPort` → `target.ip`, `target.port`; `Protocol` 6 → `TCP`, 17 → `UDP`, 1 → `ICMP` (another number stays in `additional`); `Direction` `%%14592` or `Inbound` → `INBOUND`, `%%14593` or `Outbound` → `OUTBOUND`; `Application` → `principal.process.file.full_path`; the application's process ID (`EventData.ProcessID` in event XML, decimal) → `principal.process.pid`; 5156 `ALLOW`, 5157 `BLOCK` |
| 5152, 5153 (Phase 12) | the firewall dropped a packet; a stricter filter dropped it | `NETWORK_CONNECTION` | as 5156/5157; the process ID is `ProcessId` (decimal); `BLOCK`. `FilterRTID`, `LayerName`, `LayerRTID` stay in `additional` |
| 5154, 5155, 5158, 5159 (Phase 12) | a program was allowed / not allowed to listen on a port; to bind a local port | `NETWORK_UNCATEGORIZED` | `SourceAddress`, `SourcePort` (the local end) → `principal.ip`, `principal.port`; `Protocol` as above; `Application`, `ProcessId` → `principal.process`; 5154, 5158 `ALLOW`, 5155, 5159 `BLOCK` |
| 4608 | Windows is starting up | `STATUS_STARTUP` | |
| 4826, 4902, 5024, 5033, 6417 | boot settings loaded, the per-user audit table made, the firewall service started, its driver started, the FIPS self-tests passed | `STATUS_UPDATE` | Subject where the event names one; 6417: `ProcessId` (hex), `ProcessName` → `principal.process` |

**More IDs (Phase 13, Block 13.11, 2026-12-14),** brought by the domain audit GPO (13.3) and mapped from the lab's
real lines (`tests/samples/WINEVTLOG/gpo_audit_real.xml`):

| ID | Meaning | `metadata.event_type` | Mapping |
|----|---------|-----------------------|---------|
| 1100 | the event log service shut down (logging stops: an attacker may do this) | `STATUS_SHUTDOWN` | |
| 4616 | the system time was changed | `SETTING_MODIFICATION` | Subject; `ProcessId` (hex), `ProcessName` → `principal.process`; `PreviousTime`, `NewTime` stay in `additional` |
| 4739 | the domain's password or lockout policy was changed | `SETTING_MODIFICATION` | Subject; `DomainPolicyChanged` (`Password Policy`, `Lockout Policy`) → `target.resource.name`; the new values stay in `additional` |
| 4946, 4947, 4948 | a firewall rule was added, changed, deleted | `SETTING_CREATION`, `SETTING_MODIFICATION`, `SETTING_DELETION` | `RuleName` → `target.resource.name` with `resource_type` `FIREWALL_RULE` (as the Firewall channel); `RuleId` stays in `additional` |
| 4950 | a firewall setting was changed | `SETTING_MODIFICATION` | |
| 4944, 4945, 4953, 4954, 4956, 4957 | the firewall's policy at startup, a rule listed at startup, a rule ignored, its Group Policy applied, the active profile changed, a rule not applied | `STATUS_UPDATE` | 4945, 4953, 4957: `RuleName` as 4946 |
| 5142, 5143, 5144 | a network share was added, changed, deleted | `USER_RESOURCE_CREATION`, `USER_RESOURCE_UPDATE_PERMISSIONS`, `USER_RESOURCE_DELETION` | Subject; `ShareName` → `target.resource.name`; `ShareLocalPath` → `target.file.full_path` |

**Two more IDs (Phase 13, Block 13.15, 2026-12-14),** the events the 13.5 lab weaknesses raise. We saw both land
as `GENERIC_EVENT` in the proof run, so Cylon could not hunt them; these two rows give them a type. Mapped from the
lab's real lines (`tests/samples/WINEVTLOG/gpo_weakness_real.xml`):

| ID | Meaning | `metadata.event_type` | Mapping |
|----|---------|-----------------------|---------|
| 4742 | a computer account was changed (e.g. a delegation flag was turned on) | `USER_CHANGE_PERMISSIONS` | Subject (who did it); the **computer account** named in `TargetUserName` (`FS01$`) → `target.user` with its SID and `TargetDomainName`, exactly like 4738's target user; `OldUacValue`, `NewUacValue` and the decoded `UserAccountControl` flags stay in `additional`, raw, because they carry the actual change (e.g. `0x2080` = `TRUSTED_FOR_DELEGATION`) |
| 5136 | a directory object was changed (a group member, an SPN, an ACL, a description…) | `SETTING_MODIFICATION` | Subject (often `SYSTEM`, because the DC writes the change); the object's full distinguished name `ObjectDN` → `target.resource.name`; `ObjectClass`, `AttributeLDAPDisplayName` (which attribute), `AttributeValue` (its new value), `OperationType` (`%%14674` = value added, `%%14675` = value deleted) and the rest stay in `additional`, so a hunt can tell a member-add from any other change |

Why `target.user` for 4742 but `target.resource` for 5136: 4742 is about an *account* (a computer is a security
principal in Active Directory, so it has a user noun), while 5136 is about an *object in the directory tree*, which
has no user of its own — only a name (its DN) and the attribute that changed. Keeping the UAC and attribute details
in `additional` rather than inventing UDM fields follows the "map, never invent" rule: the raw codes are enough for
a hunt, and no field is forced onto a value that doesn't fit it.

They stay `GENERIC_EVENT` (boot-time notices with nothing to hunt on): 4610, 4611, 4614, 4622 (security packages
loaded), 4793 (the password policy checking API was called); PowerShell 40961, 40962, 53504 (a console started); and
Sysmon 255 (Sysmon's own error).

**Kerberos and NTLM logins** (4768, 4769, 4771, 4776) also get `extensions.auth.type` = `AUTHTYPE_UNSPECIFIED` and
`extensions.auth.mechanism` = `NETWORK` (a ticket or a credential check over the network), so a hunt on the logon
mechanism finds them beside 4624.

**Kerberos and NTLM `Status`:** `0x0` → `ALLOW`; any other `0x` and 1 to 8 hex digits (`0x18`, a wrong password;
`0x6`, an unknown user) → `BLOCK`; no `Status`, or text of another form, sets no action. The code itself always
stays in `additional["Status"]`, because it says why.

**Hunt with it:** `metadata.product_event_type = "4769" AND additional.fields["TicketEncryptionType"] = "0x17"`
(Kerberoasting), `metadata.event_type = "SCHEDULED_TASK_CREATION"` (persistence),
`metadata.product_event_type = "4740"` (lockouts: password spraying),
`metadata.product_event_type = "4742" AND additional.fields["NewUacValue"] = "0x2080"` (a computer account that just
gained unconstrained delegation), and
`metadata.product_event_type = "5136" AND target.resource.name = /Domain Admins/ AND additional.fields["OperationType"] = "%%14674"`
(someone added to Domain Admins).

## Scheduled tasks, services, boot (Phase 10, Block 10.6, Don 2026-12-13)

Two more kinds of Windows event in `WINEVTLOG`, read by `parsers/system_events.py`. Scheduled tasks and services are
the two most common ways an attacker makes a foothold survive a reboot ("persistence"), and boot and shutdown
events say when a machine was up. Everything in "Every record" still holds; every field not named here stays in
`additional`.

**Task Scheduler** (`Channel` `Microsoft-Windows-TaskScheduler/Operational`):

| ID | Meaning | `metadata.event_type` |
|----|---------|-----------------------|
| 106 | a task was registered (created) | `SCHEDULED_TASK_CREATION` |
| 140 | a task was updated | `SCHEDULED_TASK_MODIFICATION` |
| 141 | a task was deleted | `SCHEDULED_TASK_DELETION` |
| 142 | a task was disabled | `SCHEDULED_TASK_DISABLE` |
| 129 | the task's process was created | `PROCESS_LAUNCH`: `Path` → `target.process.file.full_path`, the process ID (`EventData.ProcessID` in event XML, decimal) → `target.process.pid` |
| any other | started (100), failed to start (101), finished (102), failed (103), triggered (107, 118), action started, done, failed (200, 201, 202) ... | `SCHEDULED_TASK_UNCATEGORIZED` |

Every Task Scheduler event: `Hostname` → `principal.hostname`; `TaskName` → `target.resource.name`; `UserContext`
or `UserName` (`DOMAIN\name`) → `principal.user.userid` and `principal.administrative_domain`, split at the last `\`
as for Sysmon. `ResultCode`, a whole number in digits other than `0` (`2147943568` is `0x80070490`, "not found")
→ `security_result.action` = `FAIL`; `0`, or text of another form, sets no action, and the code always stays in
`additional["ResultCode"]`. `UserID` (the SID in the event's header) stays in `additional` only: it is the Task
Scheduler service's own account (`S-1-5-18`), not the task's user.

**Services and boot** (`Channel` `System`; the provider, `SourceName`, picks the row with the ID, because the same
ID means other things from other providers):

| Provider | ID | Meaning | `metadata.event_type` |
|----------|----|---------|-----------------------|
| `Service Control Manager` | 7036 | a service entered a state | `param2` (the state, any case) `running` → `SERVICE_START`, `stopped` → `SERVICE_STOP`, any other (`paused`) or none → `SERVICE_UNSPECIFIED` |
| `Service Control Manager` | 7040 | a service's start type was changed | `SERVICE_MODIFICATION` |
| `Service Control Manager` | 7034 | a service ended unexpectedly | `SERVICE_UNSPECIFIED` |
| `Service Control Manager` | 7026 | boot drivers failed to load | `SERVICE_UNSPECIFIED` |
| `EventLog` | 6005 | the event log service started (the machine booted) | `STATUS_STARTUP` |
| `EventLog` | 6006 | the event log service stopped (a clean shutdown) | `STATUS_SHUTDOWN` |
| `EventLog` | 6008 | the last shutdown was unexpected | `STATUS_SHUTDOWN` |
| `User32` | 1074 | a program or user asked for a shutdown or restart | `STATUS_SHUTDOWN` |
| `Microsoft-Windows-Kernel-General` | 12 | the operating system started | `STATUS_STARTUP` |
| `Microsoft-Windows-Kernel-General` | 13 | the operating system is shutting down | `STATUS_SHUTDOWN` |

Every one: `Hostname` → `principal.hostname`. The four service events: `param1` (the service's name as Windows
shows it, `Microsoft Edge Update Service (edgeupdate)`; for 7026 the drivers' names, one per line) →
`target.application`, with spaces and line ends at either end dropped. The state word (`param2`), 7040's old and new
start types and every other value stay in `additional`. 7045 (a service was installed) is unchanged, in
"WINEVTLOG" above. Any other System event stays a `GENERIC_EVENT`.

**Hunt with it:** `metadata.event_type = "SCHEDULED_TASK_CREATION"` (new tasks, from both 106 here and 4698 in
Security), `metadata.event_type = "SERVICE_STOP" AND target.application = /defender|sense|sysmon/ nocase` (security
tools stopped), and `metadata.event_type = "STATUS_STARTUP"` (when each machine booted).

## Microsoft Defender Antivirus (Phase 10, Block 10.7, Don 2026-12-13)

`Channel` `Microsoft-Windows-Windows Defender/Operational` in `WINEVTLOG`, read by `parsers/defender.py`. Defender is
the lab's only antivirus, so its detections are the one place another tool already said "this is malware".
Defender names its data with spaces (`Threat Name`, `Product Version`): those names stay exactly as they are in
`additional`. Everything in "Every record" still holds; every field not named here stays in `additional`.

| ID | Meaning | `metadata.event_type` |
|----|---------|-----------------------|
| 1116 | malware or unwanted software was found | `SCAN_FILE` |
| 1117 | Defender acted on it | `SCAN_FILE`, with `security_result.action` (below) |
| 1000, 1001, 1002 | a scan started, finished, was stopped | `SCAN_HOST` |
| 1150, 1151, 1152 | the service is healthy, its health report, it started | `STATUS_HEARTBEAT` |
| 2000, 2002, 2010, 5017 | security intelligence, engine, cloud intelligence updated; a configuration problem | `STATUS_UPDATE` |
| 5001, 5004, 5007, 5010, 5012 | real-time protection off, its settings changed, a setting changed, spyware scanning off, virus scanning off | `SETTING_MODIFICATION` (`Old Value`, `New Value` stay in `additional`: turning protection off is the tell) |
| any other | | `GENERIC_EVENT` |

**Every Defender event:** `Hostname` → `principal.hostname`.

**A detection (1116, 1117):**

| Raw field | UDM field |
|-----------|-----------|
| `Threat Name` (`HackTool:Win32/Mimikatz.D`) | `security_result.threat_name` |
| `Category Name` (`Trojan`, `Tool`) | `security_result.category_details` (a list of one) |
| `Severity Name`: `Low`, `Moderate`, `High`, `Severe` (any case) | `security_result.severity`: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`; another word sets none |
| `Action Name` (1117 only): `Quarantine`; `Remove`, `Clean`, `Block`; `Allow` (any case) | `security_result.action`: `QUARANTINE`; `BLOCK`; `ALLOW`. Another word (`No action`, `User defined`) sets none |
| `Path`: resources such as `file:_C:\Users\Public\m.exe`, several joined by `; ` | the first `file:_` resource's path → `target.file.full_path` |
| `Process Name` (the program that touched the file) | `principal.process.file.full_path`, except `Unknown` (any case), which is no value and stays in `additional` |
| `Detection User` (`DOMAIN\name`) | `principal.user.userid` and `principal.administrative_domain`, split at the last `\` as for Sysmon |

`Threat Name`, `Category Name`, `Severity Name`, `Action Name` and `Path` are also kept in `additional`: the IDs
beside them (`Threat ID`, `Severity ID` ...) stay there too, and `Path` can name more than one resource.

**A scan (1000, 1001, 1002):** `User` → `principal.user.userid`, `Domain` → `principal.administrative_domain`,
`SID` → `principal.user.windows_sid` (all three only when `User` is there, as for Security's subject).

**Hunt with it:** `metadata.product_name = "Microsoft-Windows-Windows Defender" AND metadata.event_type =
"SCAN_FILE"` (every detection), `security_result.threat_name = /mimikatz|cobalt/ nocase`, and
`metadata.product_event_type = "5001"` (real-time protection turned off).

## Windows Defender Firewall (Phase 12, Block 12.1, Don 2026-12-13)

`Channel` `Microsoft-Windows-Windows Firewall With Advanced Security/Firewall` in `WINEVTLOG`, read by
`parsers/firewall.py`: who added, changed or deleted a firewall rule or setting. (Packets and connections the
firewall stopped are Security 5152 to 5159 above, and `pfirewall.log` is `WINDOWS_FIREWALL`.) Windows 10 and Server
2019 write 2004/2005/2006; Windows 11 and Server 2022 write other numbers for the same things, so both are listed.

| Event ID | What happened | `metadata.event_type` |
| --- | --- | --- |
| 2004, 2071, 2097 | a rule was added | `SETTING_CREATION` |
| 2005, 2073, 2099 | a rule was changed | `SETTING_MODIFICATION` |
| 2006, 2052 | a rule was deleted | `SETTING_DELETION` |
| 2033, 2059 | every rule was deleted | `SETTING_DELETION` |
| 2002, 2003, 2082, 2083 | a firewall or profile setting changed | `SETTING_MODIFICATION` |
| 2010 | an interface's network profile changed | `STATUS_UPDATE` |
| any other | | `GENERIC_EVENT` |

| Field | UDM | Rule |
| --- | --- | --- |
| `Hostname` | `principal.hostname` | |
| `ModifyingUser` | `principal.user.windows_sid` | Only when it starts `S-` (a SID); anything else stays in `additional` |
| `ModifyingApplication` | `principal.process.file.full_path` | `netsh.exe`, `mmc.exe`, `svchost.exe`... |
| `RuleName` | `target.resource.name`, `resource_type` `FIREWALL_RULE` | |
| `RuleId`, `Action` (2 block, 3 allow), `Direction` (1 in, 2 out), `Protocol`, `LocalPorts`, `RemotePorts`, `LocalAddresses`, `RemoteAddresses`, `ApplicationPath`, `ServiceName`, `Profiles`, `Active`, `Origin`... | `additional` | They describe the rule, not what happened: an `Action` of 3 is the rule's verdict for future traffic, not an event that was allowed |

**Hunt with it:** a rule added from the command line that lets traffic in, `metadata.event_type = "SETTING_CREATION"
AND target.resource.resource_type = "FIREWALL_RULE" AND principal.process.file.full_path = /netsh\.exe$/ nocase AND
additional.fields["Action"] = "3"`; a whole rule set wiped, `metadata.event_type = "SETTING_DELETION" AND
metadata.product_event_type = /^(2033|2059)$/`.

## Remote Desktop, DNS client, and every other Windows event (Phase 10, Block 10.8, Don 2026-12-13)

Read by `parsers/rdp.py` (Remote Desktop) and `parsers/system_events.py` (the DNS client). Remote Desktop (RDP) is how
an attacker with a password moves from machine to machine, so its logons are hunted like 4624's. Everything in
"Every record" still holds; every field not named here stays in `additional`.

**Remote Desktop sessions** (`Channel` `Microsoft-Windows-TerminalServices-LocalSessionManager/Operational`). The
event's data sits in `UserData` (`<User>`, `<SessionID>`, `<Address>`), which the event XML reader flattens to those
names.

| ID | Meaning | `metadata.event_type` |
|----|---------|-----------------------|
| 21 | a session logon succeeded | `USER_LOGIN`, `ALLOW` |
| 25 | a session reconnected | `USER_LOGIN`, `ALLOW` |
| 23 | a session logged off | `USER_LOGOUT` |
| 24 | a session was disconnected | `USER_LOGOUT` |
| 22, 32, 39, 40, 41 | the shell started, a session message, disconnected by another session, a disconnect reason, session arbitration began | `USER_UNCATEGORIZED` |
| any other | | `GENERIC_EVENT` ("Every other Windows event" below) |

**Remote Desktop authentication** (`Channel` `Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational`):
1149, a user passed network authentication → `USER_LOGIN`, `ALLOW`; any other ID → `GENERIC_EVENT`. Its data is
`Param1` (the user), `Param2` (the domain), `Param3` (the address it came from).

The mapped IDs of both channels have the login shape of 4624: the machine logged into is the target, the source is the principal.

| Raw field | UDM field |
|-----------|-----------|
| `Hostname` | `target.hostname` |
| `User` (`DOMAIN\name`) | `target.user.userid` and `target.administrative_domain`, split at the last `\` as for Sysmon |
| `Param1`, `Param2` (1149) | `target.user.userid`, `target.administrative_domain` |
| `Address`, `Param3` (1149) | `principal.ip` when it is an IP address (`::ffff:` mapped, as for logons); `LOCAL` (the console) or any other text stays in `additional` |

The logins (21, 25, 1149) also get `extensions.auth.type` = `AUTHTYPE_UNSPECIFIED` and `extensions.auth.mechanism` =
`REMOTE_INTERACTIVE`, the same mechanism as a 4624 of logon type 10. `SessionID` and the rest stay in `additional`.

**DNS client** (`Channel` `System`, provider `Microsoft-Windows-DNS-Client`): 1014, a name lookup timed out →
`NETWORK_DNS`; `QueryName` → `network.dns.questions[0].name`, written as Windows wrote it (often with a final `.`);
`Hostname` → `principal.hostname`. There is no answer. Its `Address` is the DNS server as hex bytes and stays in
`additional`.

**Every other Windows event** that ends up a `GENERIC_EVENT` (any channel, any provider, also an unmapped ID inside
Sysmon, PowerShell or Defender) now gets `principal.user.windows_sid` from the event's `UserID` (the SID in its
header), unless it already has one. `UserID` stays in `additional` too. So `principal.user.windows_sid =
"S-1-5-20"` finds every generic event logged as NETWORK SERVICE. The same IDs in another channel are not these
events: Application's EventSystem 4625 is not a failed logon, and stays generic.

**Hunt with it:** `metadata.product_name = "Microsoft-Windows-TerminalServices-LocalSessionManager" AND
metadata.event_type = "USER_LOGIN"` (RDP logons and where from), `extensions.auth.mechanism = "REMOTE_INTERACTIVE"`
(RDP from both 4624 and here), and `network.dns.questions.name = /_ldap\._tcp/` (domain controller lookups).

## More Windows channels: DNS Client, NTLM, WMI, BITS (Phase 12, Block 12.5, Don 2026-12-13)

In Phase 12 the lab's `forward.ps1` began sending nine more channels. Read by `parsers/windows_channels.py`; everything
in "Every record" still holds, and every field not named here stays in `additional`. The field names are Microsoft's
(the providers' manifests, as documented by Microsoft and the detection references); the samples are hand-written
until real lines replace them (Block 12.6). A value that does not read cleanly (a process ID that is not digits, an
address that is not an address) is never an error here: it stays in `additional` and the event is kept.

**DNS Client** (`Microsoft-Windows-DNS-Client/Operational`): every lookup this machine makes, not only the failed
ones (System 1014). 3006 (a lookup started) and 3008 (it finished) → `NETWORK_DNS`, read exactly as Sysmon 22:
`QueryName` → `network.dns.questions[0].name`, `QueryStatus` → `response_code`, `QueryResults` → `answers`;
`Hostname` → `principal.hostname`. 3006's `QueryType` (a number) → `questions[0].type`. `ServerList`,
`QueryOptions`, `InterfaceIndex`... stay in `additional`.

**NTLM** (`Microsoft-Windows-NTLM/Operational`). NTLM is the old Windows login protocol that pass-the-hash and relay
attacks abuse, so who still uses it, and from where, is worth hunting. The audits (8001-8004, 4020, 4021) say NTLM
was used, not whether it worked → `USER_UNCATEGORIZED`; 4022/4023 carry the result → `USER_LOGIN`.

| ID | Meaning | Mapping |
|----|---------|---------|
| 8001 | this machine sent NTLM to a server (`TargetName`, the SPN, stays in `additional`) | `Hostname` → `principal.hostname`; `CallerPID`, `ProcessName` → `principal.process.pid`, `.file.full_path`; `ClientUserName`, `ClientDomainName` → `principal.user.userid`, `principal.administrative_domain`; `UserName`, `DomainName` (the account sent) → `target.user.userid`, `target.administrative_domain` |
| 8002 | this server got NTLM | `Hostname` → `target.hostname`; `CallerPID`, `ProcessName` → `target.process`; `ClientUserName`, `ClientDomainName` → `principal.user`, `principal.administrative_domain` |
| 8003 | this server checked an account with NTLM | `Hostname` → `target.hostname`; `CallerPID`, `ProcessName` → `target.process`; `UserName`, `DomainName` → `target.user`; `Workstation` → `principal.hostname` |
| 8004 | a domain controller checked an account | `Hostname` (the DC) → `observer.hostname`; `UserName`, `DomainName` → `target.user`; `WorkstationName` → `principal.hostname`; `SChannelName` (or `SecureChannelName`: Microsoft's pages name it both ways) → `target.hostname`, the server the user reached |
| 4020, 4021 | this machine reached out with NTLM | `Hostname` → `principal.hostname`; `ProcessPID`, `ProcessName` → `principal.process`; `Username`, `DomainName` → `target.user`; `TargetMachine` → `target.hostname`; `TargetIP` → `target.ip` |
| 4022, 4023 | an NTLM logon came in | `Hostname` → `target.hostname`; `ProcessPID`, `ProcessName` → `target.process`; `Username`, `DomainName` → `target.user`; `RemoteClientMachine` → `principal.hostname`; `ClientIP` → `principal.ip` (a zone, `fe80::1%eth0`, goes to `additional["principal_ip_zone"]` as for logons; a `TargetIP` with a zone stays in `additional`); `Status` `0x0` → `security_result.action` `ALLOW`, any other `0x...` → `BLOCK` (the code stays in `additional`); `extensions.auth` type `AUTHTYPE_UNSPECIFIED`, mechanism `NETWORK` |

`NtlmVersion` (`1` is the weak NTLMv1 the lab's DC01 still accepts), `MechanismOID` and the flags stay in `additional`.

**WMI** (`Microsoft-Windows-WMI-Activity/Operational`). WMI runs commands on remote machines and can keep a payload
alive across reboots (a permanent event subscription), so both are hunted. The fields sit in `UserData`, which the
event XML reader flattens to their names. A `ProcessID` inside `UserData` clashes with the header's and is read as
`UserData.ProcessID`.

| ID | Meaning | `metadata.event_type` | Mapping |
|----|---------|-----------------------|---------|
| 5857 | a WMI provider (a DLL) was loaded into a host process | `PROCESS_MODULE_LOAD` | `Hostname` → `principal.hostname`; `UserData.ProcessID`, `HostProcess` → `principal.process.pid`, `.file.full_path`; `ProviderPath` → `target.file.full_path` |
| 5858 | a client's WMI call failed | `PROCESS_UNCATEGORIZED` | `Hostname` → `target.hostname`; `ClientMachine` → `principal.hostname`; `User` (`DOMAIN\name`) → `principal.user.userid`, `principal.administrative_domain`; `ClientProcessId` → `principal.process.pid`; `security_result.action` `FAIL`; `Operation`, `ResultCode` stay in `additional` |
| 5860 | a temporary event subscription started | `PROCESS_UNCATEGORIZED` | as 5858, with `Processid` for the process; no action; `Query` and `NamespaceName` stay in `additional` |
| 5861 | a permanent event consumer was bound to a filter | `SETTING_CREATION` | `Hostname` → `principal.hostname`; `CONSUMER` → `target.resource.name`; `ESS` (the filter), `Namespace`, `PossibleCause` (the consumer's command or script) stay in `additional` |

**BITS** (`Microsoft-Windows-Bits-Client/Operational`). The Background Intelligent Transfer Service downloads files
for Windows Update, and for attackers (`bitsadmin /transfer`). `Hostname` → `principal.hostname` for all three.

| ID | Meaning | `metadata.event_type` | Mapping |
|----|---------|-----------------------|---------|
| 3 | a job was created | `PROCESS_UNCATEGORIZED` | `processPath`, `processId` → `principal.process.file.full_path`, `.pid`; `jobOwner` (`DOMAIN\name`) → `principal.user.userid`, `principal.administrative_domain`; `jobTitle`, `jobId` stay in `additional` |
| 59, 60 | a transfer started, stopped | `NETWORK_HTTP` | `url` → `target.url`; `network.application_protocol` `HTTP` or `HTTPS` by the URL's scheme (another scheme, such as a file share path, gives none); `name`, `id`, `bytesTotal`, `hr`... stay in `additional` |

**Kept generic until a real line shows their fields:** every other ID of these four channels, and the other
channels the lab now sends: SMB client and server security (`Microsoft-Windows-SmbClient/Security`,
`Microsoft-Windows-SMBServer/Security`), WinRM (`Microsoft-Windows-WinRM/Operational`) and the DNS Server audit log
(`Microsoft-Windows-DNSServer/Audit`). As every generic Windows event, they get `principal.user.windows_sid` from the
header (Block 10.8). Remote Desktop's RemoteConnectionManager channel was already read (Block 10.8).

**Hunt with it:** `metadata.product_name = "Microsoft-Windows-NTLM" AND additional.fields["NtlmVersion"] = "1"` (NTLMv1
still in use), `metadata.product_event_type = "5861"` (WMI persistence), `metadata.product_name =
"Microsoft-Windows-Bits-Client" AND target.url = /^http:/` (BITS downloads over plain HTTP).

## Linux programs (Phase 10, Block 10.9, Don 2026-12-13)

More `NIX_SYSTEM` rules, read by `parsers/linux_programs.py`. Each rule reads the message of one program (the syslog
tag, or RFC 5424's APP-NAME, matched exactly) and the whole message must fit (`fullmatch`), as for sshd. A line no
rule fits stays `generic`, as before. The header goes where "NIX_SYSTEM" says: to `target` for logins and logouts,
to `principal` for the rest, and to `observer` for the firewall lines (the machine whose kernel saw the packet).
`metadata.product_event_type` is the rule's label.

**Fix found on the way (every NIX_SYSTEM rule, sshd and sudo included):** the rules read the message without its
leading spaces. rsyslog's RFC 5424 output (the lab relay's format since Block 7.10) keeps the space that followed
the program's tag, so a line arrives as `<38>1 ... sshd 845 - -  Failed password for ...` with two spaces, and no
rule matched it: every login from the relay was stored as a generic event. The stored line is unchanged.
A second one: a sudo command run with no terminal (from SSM, cron or a script) has no `TTY=` and its list starts
at `PWD=`; the sudo rule (8c) now reads a list that starts with either, so those commands are `PROCESS_LAUNCH` too.

| Program | Message | `metadata.event_type` | Label | Mapping |
|---------|---------|-----------------------|-------|---------|
| `CRON`, `cron`, `crond`, `/usr/sbin/cron` | `(USER) CMD (COMMAND)` | `PROCESS_LAUNCH` | `cron_command` | `USER` → `target.user.userid`; `COMMAND` (up to the last `)`) → `target.process.command_line`. cron is the parent, in `principal` |
| `systemd-logind` | `New session ID of user USER.` (newer systemd quotes them: `'ID'`, `'USER'`, then ` with class ...`) | `USER_LOGIN`, `ALLOW` | `logind_new_session` | `USER` → `target.user.userid`; `ID` → `additional["session_id"]` |
| `systemd-logind` | `Removed session ID.` | `USER_LOGOUT` | `logind_removed_session` | `ID` → `additional["session_id"]` |
| `systemd` | `Started UNIT.`, `Stopped UNIT.` | `SERVICE_START`, `SERVICE_STOP` | `systemd_started`, `systemd_stopped` | `UNIT` (its description, without the final `.`) → `target.application`. `Starting ...`, `Finished ...` stay generic |
| `su` | `(to TARGET) USER on TTY`, `FAILED SU (to TARGET) USER on TTY` | `USER_LOGIN`, `ALLOW` or `BLOCK` | `su`, `su_failed` | `USER` → `principal.user.userid`; `TARGET` → `target.user.userid`; `TTY` → `additional["tty"]`; `extensions.auth.mechanism` `LOCAL` |
| `useradd` | `new user: name=N, UID=..., GID=..., home=..., shell=..., from=...` | `USER_CREATION` | `useradd_new_user` | `N` → `target.user.userid`; the others → `additional` as `uid`, `gid`, `home`, `shell`, `from` |
| `useradd`, `groupadd` | `new group: name=G, GID=...` | `GROUP_CREATION` | `new_group` | `G` → `additional["group_name"]` (as for Windows 4728), `GID` → `gid` |
| `groupadd` | `group added to FILE: name=G[, GID=...]` | `GROUP_CREATION` | `group_added` | `G` → `group_name`; `FILE` → `additional["group_file"]` |
| `userdel` | `delete user 'N'` | `USER_DELETION` | `userdel_delete_user` | `N` → `target.user.userid` |
| `userdel` | `removed group 'G' owned by 'N'` (also `shadow group`) | `GROUP_DELETION` | `userdel_removed_group` | `G` → `group_name`; `N` → `additional["group_owner"]` |
| `groupdel` | `group 'G' removed[ from FILE]` | `GROUP_DELETION` | `groupdel_removed` | `G` → `group_name`; `FILE` → `group_file` |
| `usermod` | `add 'N' to group 'G'`, `delete 'N' from group 'G'` (also `shadow group`) | `GROUP_MODIFICATION` | `usermod_add_to_group`, `usermod_delete_from_group` | `N` → `target.user.userid`; `G` → `group_name` |
| any program (`passwd`, `chpasswd` ...) | `pam_unix(SERVICE:chauthtok): password changed for USER` | `USER_CHANGE_PASSWORD` | `pam_password_changed` | `USER` → `target.user.userid` |
| `kernel` | a firewall log line (below) | `NETWORK_CONNECTION` | `kernel_firewall` | below |

The account lines are Debian's shadow-utils wording (the lab runs Ubuntu, Kali and Amazon Linux, which write the
same lines). A name inside quotes may hold any character but `'`.

**Firewall lines** (UFW and any iptables or nftables `LOG` rule). The kernel writes an optional prefix chosen by the
rule (`[UFW BLOCK]`), then `KEY=value` words and bare flags (`DF`, `SYN`): `IN=eth0 OUT= MAC=... SRC=203.0.113.9
DST=10.0.2.30 LEN=60 ... PROTO=TCP SPT=51234 DPT=22 ...`. A kernel time in brackets before it (`[ 1234.567890]`) is
skipped. The line is read only when it has `SRC` and `DST` that are IP addresses and a `PROTO`; the prefix is the
text before the first word that starts with `IN=`.

| Raw | UDM |
|-----|-----|
| `SRC`, `SPT` | `principal.ip`, `principal.port` |
| `DST`, `DPT` | `target.ip`, `target.port` (a port is 1 to 5 digits, at most 65535, else left out) |
| `PROTO` `TCP`, `UDP`, `ICMP` | `network.ip_protocol`; another word → `additional["protocol"]` |
| `IN` set and `OUT` empty; `OUT` set and `IN` empty | `network.direction` `INBOUND`; `OUTBOUND` (both set: forwarded, no direction) |
| `IN`, `OUT` | `additional["in_interface"]`, `["out_interface"]` |
| the prefix `[UFW BLOCK]` or `[UFW LIMIT BLOCK]`; `[UFW ALLOW]` | `security_result.action` `BLOCK`; `ALLOW`. Any other prefix sets none. The prefix → `additional["log_prefix"]` |

**Programs with structured messages** stay `GENERIC_EVENT` (label `generic`), but their parts go to `additional`
so they can be hunted: `log_time` (their own time, as written), `log_level`, `log_component`, `log_message`.

| Program | Message |
|---------|---------|
| `velociraptor` | `[LEVEL] TIME TEXT` |
| `amazon-ssm-agent`, `amazon-ssm-agent.amazon-ssm-agent` (the snap) | `YYYY-MM-DD HH:MM:SS.ffff LEVEL [COMPONENT] TEXT` (the component is optional) |
| `dockerd`, `containerd` | logfmt: `time="..." level=info msg="..." more=...` (`time`, `level`, `msg` read; quoted values may escape `"` and `\`) |
| `opensearch-dashboards` | one JSON object: `message` → `log_message`, `@timestamp` → `log_time`, `tags` (text) → `additional["log_tags"]` joined by `,` |

The SSM agent's session lines are not mapped to logins yet (Don's card, 2026-12-13): the lab archive has none, and
SSM sessions already show as `ssm-user` logind and pam lines.

**Hunt with it:** `metadata.product_event_type = "kernel_firewall" AND security_result.action = "BLOCK"` (what the
firewall stopped), `metadata.event_type = "USER_CREATION" AND metadata.vendor_name = "Linux"` (new accounts),
`metadata.product_event_type = "usermod_add_to_group" AND additional.fields["group_name"] = "sudo"` (a new admin),
and `metadata.product_event_type = "cron_command" AND target.process.command_line = /curl|wget|nc / nocase`.

## auditd, the Linux audit system (Phase 10, Block 10.10, Don 2026-12-13)

The kernel's audit system writes one **record** per line; one action (a program started) writes several records
(`SYSCALL`, `EXECVE`, `CWD`, `PATH`, `PROCTITLE`, then `EOE`, "end of event") that share one **audit event id**.
`parsers/auditd.py` reads one record into one UDM event. Records are **not joined** (the plan's decision): each event
keeps `additional["audit_event_id"]`, so `additional.fields["audit_event_id"] = "1797149586.282:1978"` finds all
the records of one action.

**Where they come from.** Over syslog (the lab): the audit syslog plugin sends each record with the tag `audispd`
(also read: `audisp-syslog`, `auditd`, `audit`), and the record stays `NIX_SYSTEM`, as Google's auditd-over-syslog
setup does. A message is read as a record only when it starts with the record head below; any other message of those
programs is an ordinary syslog line. From a file: an `audit.log` dropped in `inbox/AUDITD/` (log type `AUDITD`), one
record per line, no syslog header.

**One record:**

```
[node=HOST ]type=TYPE msg=audit(SECONDS.MILLIS:SERIAL): key=value key="quoted" msg='key=value ...' [0x1D] NAME="enriched"
```

| Part | Goes to |
|------|---------|
| `SECONDS.MILLIS` | `metadata.event_timestamp` (UTC; the record's own time wins over the syslog header's, which stays in `additional["syslog_time"]`) |
| `SECONDS.MILLIS:SERIAL` | `additional["audit_event_id"]` |
| `TYPE` | `metadata.product_event_type`; `metadata.vendor_name` `Linux`, `metadata.product_name` `auditd` |
| `node=` | the host (`principal.hostname`, or `target.hostname` for logins); the syslog header's host only fills a gap, and is always kept in `additional["syslog_host"]` (P10-fix: the machine that really sent the record) |
| `msg='...'` (user-space records: PAM, sudo, systemd) | read as more key=values; a key already outside wins, the inner one is kept as `msg.KEY` |
| after the `0x1D` byte (ENRICHED format) | the names auditd looked up (`AUID="don"`, `SYSCALL=execve`), read like the rest. rsyslog turns `0x1D` into a space, which changes nothing: enriched keys are in capitals, raw ones in small letters, so `AUID` and `auid` never clash |

Values: `"quoted"` and `'quoted'` values are read as written (auditd never escapes inside them). A value that
auditd **hex-encodes** (it does so when the text holds a space, a quote or a control character) is decoded:
`proctitle`, `cmd`, `acct`, `comm`, `exe`, `cwd`, `name`, `key`, `data` and an `EXECVE`'s `aN`, when unquoted and
made only of pairs of `0-9A-F`. Bytes that are not UTF-8 become `�`; NUL bytes (between `proctitle`'s arguments)
become spaces. A bare word with no `=` (an `AVC`'s `denied {`) is skipped. The first value of a key wins.

**Who did it** (`principal.user.userid`): the login user `AUID` (enriched name, or the number), unless it is unset
(`4294967295`, `-1`, `unset`); then the user the process ran as, `UID`. Every number keeps its own key in
`additional` (`auid`, `uid` ...), and every value not mapped stays in `additional` under its own key, enriched ones
too.

| Record `TYPE` | `event_type` | Fields |
|---------------|--------------|--------|
| `SYSCALL` with `execve` or `execveat` (enriched `SYSCALL=`, or the number for `arch` x86_64 59/322, aarch64 221/281, i386 11/358) | `PROCESS_LAUNCH` | `pid` → `target.process.pid`, `exe` → `target.process.file.full_path`, `ppid` → `principal.process.pid`, `success` `yes`/`no` → `ALLOW`/`BLOCK` |
| `EXECVE` | `PROCESS_LAUNCH` | `a0`, `a1` ... (up to `argc`, long arguments rebuilt from `aN[0]`, `aN[1]` ...) joined by spaces → `target.process.command_line` |
| `USER_CMD` (sudo) | `PROCESS_LAUNCH` | `cmd` → `target.process.command_line`, `cwd` kept; `exe` → `principal.process.file.full_path`, `pid` → `principal.process.pid` |
| `USER_AUTH`, `USER_LOGIN` | `USER_LOGIN` | `acct` → `target.user.userid` (unless `?`); `addr` → `principal.ip` when it is an IP (a link-local zone, `fe80::1%eth0`, goes to `additional["principal_ip_zone"]` as for sshd); `hostname` → `principal.hostname` when it is not `?` and not an IP; `extensions.auth.type` `AUTHTYPE_UNSPECIFIED` |
| `ADD_USER`, `DEL_USER` | `USER_CREATION`, `USER_DELETION` | `acct` (or `id` when there is no `acct`) → `target.user.userid` |
| `ADD_GROUP`, `DEL_GROUP` | `GROUP_CREATION`, `GROUP_DELETION` | `acct` → `additional["group_name"]` (as in "Linux programs"), `id` kept |
| `USER_CHAUTHTOK` | `USER_CHANGE_PASSWORD` | `acct` → `target.user.userid` |
| `SERVICE_START`, `SERVICE_STOP` | `SERVICE_START`, `SERVICE_STOP` | `unit` → `target.application` |
| `CONFIG_CHANGE` | `SETTING_MODIFICATION` | the rule change stays in `additional` (`op`, `key`, `list`) |
| `DAEMON_START`, `DAEMON_END` | `STATUS_STARTUP`, `STATUS_SHUTDOWN` | auditd itself started or stopped |
| `PROCTITLE` | `PROCESS_UNCATEGORIZED` | the decoded `proctitle` → `target.process.command_line` |
| anything else (`CWD`, `PATH`, `EOE`, `CRED_*`, `USER_ACCT`, `USER_START`, `LOGIN`, `BPF`, `AVC` ...) | `GENERIC_EVENT` | all in `additional` |

For every type but the `SYSCALL` launch: `pid` → `principal.process.pid` and `exe` → `principal.process.file.full_path`
(the program that wrote the record); for the two login types they go to `target.process` instead (sshd or su runs on the
machine logged in to), and a login has no `principal.user` (the actor is sshd's own user; its ids stay in
`additional`). `res` (`success`/`1` or `failed`/`0`) → `security_result.action` `ALLOW`/`BLOCK`
for the mapped user-space types.

**Limits.** The head must match exactly (`type` 1 to 64 of `A-Z 0-9 _ [ ]`, seconds 1 to 12 digits, milliseconds 3,
serial 1 to 20); a time Python can't hold is a parse error. An `AUDITD` file line that is not a record is a parse
error; a syslog message that is not one is an ordinary line.

**Hunt with it:** `metadata.product_name = "auditd" AND target.process.command_line = /curl|wget/` (downloads),
`additional.fields["audit_event_id"] = "..."` (the other records of one action), `metadata.product_event_type =
"USER_LOGIN" AND security_result.action = "BLOCK"` (failed logins the kernel saw), and `metadata.product_name =
"auditd" AND principal.user.userid = "ubuntu"`.

## Wazuh alerts (Phase 10, Block 10.11, Don 2026-12-13)

Wazuh is another detector in the lab: its agents watch hosts, its manager applies rules, and every alert is one JSON
object on one line of `alerts.json`. `parsers/wazuh.py` reads one alert into one event. An alert is a **finding about**
an event, so most alerts stay `GENERIC_EVENT` with the finding in `security_result`; only logins and file changes get
their own types. About 85% of the lab's alerts are about Windows events that `WINEVTLOG` already has: they are kept
as findings, never turned into a second process or logon event (except Wazuh's own login rules, below).

**Where they come from.** Over syslog (the lab): rsyslog's imfile on the Wazuh manager sends each `alerts.json` line
with the tag `wazuh-alerts`; the record stays `NIX_SYSTEM`. A message of that program that starts with `{` is read as
an alert; any other message of it is an ordinary syslog line. From a file: an `alerts.json` dropped in `inbox/WAZUH/`
(log type `WAZUH`), one alert per line.

**The JSON.** Read strictly, as CloudTrail is (`ingest/strict_json.py`): a duplicate key, `NaN` or `Infinity` is a
parse error, and so is text that is not valid Unicode (a lone surrogate). It must be an object with a `rule` object.

| Alert field | Goes to |
|-------------|---------|
| `timestamp` (`2026-12-13T08:13:07.505+0000`) | `metadata.event_timestamp` (the alert's time, not the syslog header's, which stays in `additional["syslog_time"]`). Missing, not a time, or without a zone: parse error |
| `rule.id` | `security_result.rule_id` and `metadata.product_event_type` |
| `rule.description` | `security_result.summary` |
| `rule.level` (0-15) | `security_result.severity`: 0-3 `INFORMATIONAL`, 4-6 `LOW`, 7-11 `MEDIUM`, 12-14 `HIGH`, 15 `CRITICAL`; another value stays in `additional` |
| `rule.groups` | `security_result.category_details` (text items only) |
| `agent.name`, `agent.ip` | the watched host: `hostname` and `ip` of `principal`, or of `target` for a login or an alert with a source address (below). The manager's own alerts (`agent.id` `000`) have no `ip` |
| `manager.name` | `observer.hostname` (the syslog header's host only fills a gap, and is always kept in `additional["syslog_host"]`, P10-fix: any program on any host can send a line tagged `wazuh-alerts`, so the sender is what tells a real alert from a forged one) |
| `data.srcip`, `data.srcport` | `principal.ip` (an IP only; a link-local zone to `additional["principal_ip_zone"]`), `principal.port` (1-65535) |
| `data.dstuser` | `target.user.userid` |
| `data.srcuser` | `principal.user.userid`; for a login with no `dstuser`, `target.user.userid` (sshd's decoder puts the user who tried in `srcuser`) |
| `full_log` | `metadata.description`; without it the description is the whole line, as for any line |
| everything else | `additional`, by dotted path: `rule.mitre.id`, `data.win.eventdata.image`, `agent.id`. A list becomes compact JSON text (`["T1110.001","T1021.004"]`); `true`/`false` and numbers become their text; `null` is left out. A later value whose dotted name is already taken (`{"a.b":1,"a":{"b":2}}`) is kept as `NAME#2`, then `#3` and so on (P10-fix: never dropped) |

Vendor and product: `metadata.vendor_name` and `metadata.product_name` are `Wazuh`.

| `rule.groups` holds | `event_type` | And |
|---------------------|--------------|-----|
| `authentication_failed` or `invalid_login` | `USER_LOGIN` | `security_result.action` `BLOCK`; `extensions.auth.type` `AUTHTYPE_UNSPECIFIED` |
| `authentication_success` | `USER_LOGIN` | `ALLOW`, the same `extensions` |
| `syscheck` with `syscheck.event` `added`, `modified`, `deleted` | `FILE_CREATION`, `FILE_MODIFICATION`, `FILE_DELETION` | `syscheck.path` → `target.file.full_path`; `syscheck.md5_after`, `sha1_after`, `sha256_after` → `target.file.md5`, `sha1`, `sha256` |
| anything else | `GENERIC_EVENT` | |

The watched host is the `target` when the alert is a login (logins happen on it, as for every `NIX_SYSTEM` login) or
when `data.srcip` is an address (something came to it from there); otherwise it is the `principal`.

**Limits.** An alert nested more than 8 levels below the top is a parse error (the event XML rule); the line itself is
capped by `HK_MAX_RECORD_BYTES`.

**Hunt with it:** `metadata.product_name = "Wazuh" AND security_result.severity = "HIGH"`, `security_result.rule_id =
"5710" AND principal.ip = "10.0.1.10"` (SSH tries from one address), `metadata.product_name = "Wazuh" AND
additional.fields["rule.mitre.id"] = /T1110/`, and `metadata.event_type = "FILE_MODIFICATION" AND
metadata.product_name = "Wazuh"` (file integrity changes).

## AWS_ROUTE_53 (Resolver DNS query logs, Phase 11, Don 2026-12-13)

**Format:** S3-delivered gzipped files (`.log.gz`) under `AWSLogs/<account>/vpcdnsquerylogs/<vpc-id>/YYYY/MM/DD/`.
Each line is one JSON object, one DNS lookup made inside the VPC (AWS "Values that appear in Resolver query logs",
version 1.1). The feeder copies them into `inbox/AWS_ROUTE_53/`; the inbox reader undoes the gzip and
`split_json_lines` reads each line strictly (duplicate keys, `NaN` and lone surrogates are errors for that line).
Google's AWS_ROUTE_53 mapping page could not be read, so this mapping is ours, with real UDM names only.

AWS's example line (documentation values):

```json
{"srcaddr":"4.5.64.102","vpc_id":"vpc-7example","answers":[{"Rdata":"203.0.113.9","Type":"PTR","Class":"IN"}],"firewall_rule_group_id":"rslvr-frg-01234567890abcdef","firewall_rule_action":"BLOCK","query_name":"15.3.4.32.in-addr.arpa.","firewall_domain_list_id":"rslvr-fdl-01234567890abcdef","query_class":"IN","srcids":{"instance":"i-0d15cd0d3example"},"rcode":"NOERROR","query_type":"PTR","transport":"UDP","version":"1.100000","account_id":"111122223333","srcport":"56067","query_timestamp":"2021-02-04T17:51:55Z","region":"us-east-1"}
```

| Field | UDM | Rule |
| --- | --- | --- |
| `query_timestamp` | `metadata.event_timestamp` | ISO 8601 with a zone (`Z`); missing, unreadable or zone-less is a `ParseError` |
| (fixed) | `metadata.event_type`, `vendor_name`, `product_name` | `NETWORK_DNS`, `AMAZON`, `AWS Route 53 Resolver`; `GENERIC_EVENT` when `query_name` is missing or not text |
| `query_name` | `network.dns.questions[0].name` | As written, final dot kept (as DNS-Client 1014 in Block 10.8) |
| `query_type` | `network.dns.questions[0].type` | The record-type table in `udm-subset.md`, or `TYPE<n>` (1 to 5 digits, no leading zero, at most 65535) as `n`; another word stays in `additional["query_type"]` |
| `rcode` | `network.dns.response_code` | The response-code table in `udm-subset.md`; another word stays in `additional["rcode"]` |
| `answers[]` | `network.dns.answers[]` | `Rdata` → `data`, `Type` → `type` (same table; another word kept as `additional["answers.N.Type"]`); a `Class` other than `IN` kept as `additional["answers.N.Class"]` (N from 0), and so is any other part of an answer (`answers.N.TTL`); `answers` that is not a list, or an answer that is not an object with text `Rdata`, is a `ParseError`; `null` or `[]` is no answers |
| `srcaddr`, `srcport` | `principal.ip`, `principal.port` | An IPv4-mapped IPv6 address is stored as IPv4; the port is 1 to 5 plain digits 0-9, at most 65535; anything else is a `ParseError` |
| `srcids.instance` | `principal.resource.name`, `resource_type` `VIRTUAL_MACHINE` | As CloudTrail's `instanceId` |
| `transport` | `network.ip_protocol` | `UDP`, `TCP`; another word stays in `additional`; `network.application_protocol` is `DNS` on every event |
| `firewall_rule_action` | `security_result.action` | `BLOCK` → `BLOCK`; `ALLOW`, `ALERT` → `ALLOW`; the word also stays in `additional["firewall_rule_action"]` (so `ALERT` can be hunted); another word sets no action |
| `firewall_rule_group_id` | `security_result.rule_id` | |
| everything else | `additional`, by dotted path | `version`, `account_id`, `region`, `vpc_id`, `query_class`, `firewall_domain_list_id`, `srcids.resolver_endpoint`, `srcids.resolver_network_interface`, `additional_properties.is_delayed`, and any field AWS adds later; nested more than 8 levels is a `ParseError`; two values on one name keep the later as `NAME#2` (the shared flattener, as for Wazuh) |

No reason quotes a value from the line.

**Example hunts:** `metadata.log_type = "AWS_ROUTE_53" AND network.dns.questions.type = 16` (TXT lookups, a
tunnelling tell), `network.dns.response_code = 3 AND principal.ip = "10.0.2.30"` (NXDOMAINs from one host),
`metadata.log_type = "AWS_ROUTE_53" AND security_result.action = "BLOCK"` (DNS Firewall blocks), and
`principal.resource.name = "i-REDACTED"` (one instance's lookups).

## WINDOWS_FIREWALL (`pfirewall.log`, Phase 12, Block 12.2, Don 2026-12-13)

Windows Defender Firewall's packet log, turned on per profile ("Log dropped packets", "Log successful connections").
It is W3C extended text: `#` directive lines, then one row per packet with values separated by spaces. The Cylon
forwarder on DC01 and WS01 copies new rows into `inbox/WINDOWS_FIREWALL/`, with the file's `#Fields:` line and a
`#Computer: <name>` line of its own on top, because the log never says which machine wrote it. The relay on
CYLON01 writes a `#Sender: <ip>` line before every line it stores: the address that really connected, which the
sender cannot choose (P12-fix: `#Computer` is only what the sender says). Read by
`ingest/w3c.py` (`split_w3c`) and `parsers/windows_firewall.py`. Google has a `WINDOWS_FIREWALL` label; its mapping
page was not used, so the mapping is ours, with real UDM names.

```
#Version: 1.5
#Software: Microsoft Windows Firewall
#Time Format: Local
#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path pid
2026-12-13 15:20:00 DROP TCP 10.0.1.10 10.0.2.20 51544 445 52 S 2412345678 0 64240 - - - RECEIVE 4
```

| Field | UDM | Rule |
| --- | --- | --- |
| `date`, `time` | `metadata.event_timestamp` | Local time with no zone: read in `HK_SYSLOG_TZ` (the lab zone), as NXLog's Windows times. Missing, not `YYYY-MM-DD` and `HH:MM:SS`, or not a real time: parse error |
| (fixed) | `vendor_name` `Microsoft`, `product_name` `Windows Defender Firewall` | |
| `action` | `security_result.action`, `metadata.product_event_type` | `ALLOW` → `ALLOW`, `DROP` → `BLOCK`; the word is the product event type. `INFO-EVENTS-LOST` (Windows lost rows; the count is in `info`) is a `GENERIC_EVENT`. Another word: no action |
| (type) | `metadata.event_type` | `NETWORK_CONNECTION` when `src-ip` or `dst-ip` is there, else `GENERIC_EVENT` |
| `src-ip`, `src-port` | `principal.ip`, `principal.port` | The `::ffff:` rule; a port is 1 to 5 digits, at most 65535, else a parse error |
| `dst-ip`, `dst-port` | `target.ip`, `target.port` | as above |
| `path` | `network.direction` | `SEND` → `OUTBOUND`, `RECEIVE` → `INBOUND`; another word (`FORWARD`) stays in `additional` |
| `pid` | `principal.process.pid` (`SEND`) or `target.process.pid` (`RECEIVE`) | The local program's; 1 to 10 digits, else a parse error; with no `SEND`/`RECEIVE` it stays in `additional` |
| `protocol` | `network.ip_protocol` | `TCP`, `UDP`, `ICMP`, `ICMPv6` (any case) or the numbers 1, 2, 6, 17, 47, 50, 58; another value stays in `additional` |
| `#Computer` | `observer.hostname` | The machine whose firewall wrote the row: it may be either end |
| `#Sender` | `observer.ip` | The address that sent the row to the relay (P12-fix). One IP address, else the `#Sender:` line is an error and the rows after it carry none until a good one. Missing for files put in the inbox by hand |
| `size`, `tcpflags`, `tcpsyn`, `tcpack`, `tcpwin`, `icmptype`, `icmpcode`, `info` | `additional` | Under their own names, when not `-` |

**Real `INFO-EVENTS-LOST` lines are one value short (Block 13.14, 2026-12-14).** Windows writes
`2026-12-14 00:40:21 INFO-EVENTS-LOST - - - - - - - - - - - - 68 -`: the count in `info`, then `path`, and no `pid` at all,
so the row has 17 values for 18 names. The splitter gives such a row (its `action` is `INFO-EVENTS-LOST` and it is exactly
one value short) a `-` for the last column. Any other row with the wrong number of values is still an error.

**Hunt with it:** inbound SMB the firewall dropped, by who tried, `metadata.log_type = "WINDOWS_FIREWALL" AND
security_result.action = "BLOCK" AND target.port = 445`; a host that lost firewall rows (an attacker flooding to hide),
`metadata.product_event_type = "INFO-EVENTS-LOST"`; rows that claim DC01 but came from another machine (forged),
`metadata.log_type = "WINDOWS_FIREWALL" AND observer.hostname = "DC01" AND NOT observer.ip = "10.0.2.20"`.

## SURICATA_EVE (Suricata `eve.json`, Phase 12, Block 12.4, Don 2026-12-13)

Suricata is a free network sensor (an IDS: intrusion detection system). It watches the traffic on its own host's
network card, matches it against signature rules (the lab uses the free ET Open set), and writes one JSON line per
record to `eve.json`. The lab runs it on LNX01 and ATK01. rsyslog's `imfile` sends each line over syslog with the
program name `suricata-eve` (the `stats` records are left out), so they arrive as `NIX_SYSTEM` and are routed by
program, as Wazuh's alerts are; whole `eve.json` files can also go in `inbox/SURICATA_EVE/`. The mapping is ours:
Google's `SURICATA_EVE` parser page could not be read.

**Reading a line:** strict JSON (a duplicate key *with a different value*, `NaN` or deep nesting is refused), a JSON
object with a text `event_type`, and a `timestamp` with a zone (Suricata writes `2026-12-13T17:30:01.123456+0000`);
otherwise the line is an error. Over syslog the message must start with `{` to take this route.

**A key repeated with the same value is kept (Block 13.6/13.16).** Suricata's SMB records write `tree_id` twice with
the same value (`"tree_id":1,"tree_id":1`) in a tree-connect. That hides nothing, so the strict reader keeps it once
rather than refusing the record (which used to lose every SMB tree-connect flow — a lateral-movement signal). A
duplicate key with a *different* value is still refused, because Python's reader would otherwise silently keep the
last and an attacker could hide a field. This is shared by every JSON source, not just Suricata.

**Every record:**

| eve field | UDM field |
| --- | --- |
| `timestamp` | `metadata.event_timestamp` (to UTC) |
| `event_type` | `metadata.product_event_type` (`alert`, `flow`, `dns`...) |
| (fixed) | `metadata.vendor_name` `OISF`, `product_name` `Suricata`; `description` = the whole line |
| `src_ip`, `src_port` | `principal.ip`, `principal.port` (an IPv4-mapped address as IPv4; a port that is not a whole number 0 to 65535, or an address that is not text, is an error) |
| `dest_ip`, `dest_port` | `target.ip`, `target.port` |
| `proto` | `network.ip_protocol`: `TCP`, `UDP`, `ICMP`, `IPv6-ICMP` (`ICMP6`), `IGMP`, `GRE`, `ESP`, `PIM`, `VRRP`, `SCTP` in any case; a number 0-255 written as text by the same table, any other number `UNKNOWN_IP_PROTOCOL` (the word kept in `additional`) |
| `app_proto` | `network.application_protocol` for `dns`, `http`, `ssh`, `ftp`, `smb`, `rdp`, `ntp`, `ldap`, `krb5`, `smtp`, `imap`, `pop3`, `dhcp`, `quic`, `telnet`; any other word (`tls`, `failed`...) stays in `additional`: TLS is not always HTTPS, so it is not guessed |
| `flow_id` | `network.session_id`, as text (a whole number 0 to 2^63-1) |
| `community_id` | `network.community_id` |
| `flow.bytes_toserver`, `bytes_toclient`, `pkts_toserver`, `pkts_toclient` | `network.sent_bytes`, `received_bytes`, `sent_packets`, `received_packets` ("to server" is what the client sent) |
| `host` (the sensor's name, when `sensor-name` is set) | `observer.hostname`; over syslog the header's host fills it when `host` is missing |

Addresses are as Suricata wrote them: for an alert that is the packet's own direction, so a reply packet's alert has
the server as `principal`. The flow's first side is kept in `additional` (`flow.src_ip`, `flow.dest_ip`...).

**By `event_type`:**

| `event_type` | `metadata.event_type` | What else |
| --- | --- | --- |
| `alert` | `NETWORK_CONNECTION` | `security_result`: `alert.signature_id` → `rule_id` (text); `alert.signature` → `rule_name` and `summary`; `alert.category` → `category_details`; `alert.severity` 1 → `HIGH`, 2 → `MEDIUM`, 3 → `LOW`, 4 to 255 → `INFORMATIONAL` (0 or any other value stays in `additional`); `alert.action` `allowed` → `ALLOW`, `blocked` → `BLOCK`. `gid`, `rev` and `metadata` stay in `additional` |
| `dns` | `NETWORK_DNS` when it holds a question, else as below | questions: version 3's `dns.queries` (each `rrname` → `name`, `rrtype` → `type` by the Phase 11 number table), or version 2's `dns.rrname`/`dns.rrtype`; answers: each `dns.answers` item with text `rdata` → `data` (`rrtype` → `type`), else every text value of `dns.grouped` (its key → `type`); `dns.rcode` word → `response_code` (Phase 11 table). The `queries` list leaves `additional` only when every item was read whole; the `answers` and `grouped` lists always stay there too, so names and TTLs are kept |
| `http` | `NETWORK_HTTP` | `http.hostname` → `target.hostname`; `http.url` → `target.url` (as written: usually only the path); `http.http_method` → `network.http.method`; `http_user_agent` → `user_agent`; `http_refer` → `referral_url`; `status` → `response_code` (a whole number 0 to 999) |
| `tls` (and any record with a `tls` object) | `NETWORK_CONNECTION` | `tls.version` → `network.tls.version`; `sni` → `tls.client.server_name`; `ja3.hash` → `tls.client.ja3`; `ja3s.hash` → `tls.server.ja3s`; `subject`, `issuerdn` → `tls.server.certificate.subject`, `issuer`. `ja4`, `serial`, `fingerprint`, the dates and the JA3 strings stay in `additional` |
| `anomaly`, `stats` | `GENERIC_EVENT` | an anomaly is a packet oddity, not a connection |
| any other (`flow`, `ssh`, `fileinfo`, `smb`...) | `NETWORK_CONNECTION` when both `src_ip` and `dest_ip` are given, else `GENERIC_EVENT` | |

Every value not mapped stays in `additional` by its dotted path (`flow.state`, `alert.metadata.created_at`...), with
lists as JSON text (the shared `parsers/flatten.py`, at most 8 levels deep). Over syslog the header's facts go to
`additional` as for the other sub-parsers (`syslog_host`, `syslog_time`...).

**Hunting with it:** `network.community_id` (or `network.session_id` on one sensor) joins a connection's alert, flow,
DNS, HTTP and TLS records; `network.tls.client.ja3` finds one tool wherever it runs; `security_result.rule_id` finds
one signature's hits.

## BRO_JSON (Zeek JSON logs, Phase 12, Block 12.8, Don 2026-12-13)

Zeek is a free network sensor that writes one log per protocol (`conn.log`, `dns.log`, `http.log`...), each line a
summary of one connection or one request. With JSON output on, every line is one JSON object with **flat, dotted
keys** (`id.orig_h` is one key, not a nested object). Zeek is **not installed in the lab** (LNX01 has too little
memory beside Suricata): Don's card "Build both parsers now" (2026-12-13) had this parser built from hand-written
samples, to be checked against the first real lines. Google's `BRO_JSON` parser page could not be read, so the mapping
is ours.

**Arrival:** whole files in `inbox/BRO_JSON/`, or over syslog as `NIX_SYSTEM` when the program is `zeek` or
`zeek-<log>` (rsyslog `imfile` tags, one per log file) and the message starts with `{`.

**Reading a line:** strict JSON (a duplicate key, `NaN` or deep nesting is refused), a JSON object, and a `ts`:
seconds since 1970 as a number (Zeek's default, `1765617600.123456`) or ISO 8601 text with a zone (Zeek's
`JSON::TS_ISO8601`). Otherwise the line is an error.

**The log's name** (`metadata.product_event_type`): the record's own `_path` (Zeek's streaming-log package writes it);
else the `<log>` of a `zeek-<log>` syslog tag; else the inbox file name before its first `.` (`conn.log`,
`dns.2026-12-13-10-00-00.log`). A name must be 1 to 32 characters of `a-z`, `0-9` and `_`, else there is none and the
record is a `GENERIC_EVENT`. A record whose `_path` is not a name has none (its `_path` stays in `additional`): the
file's or tag's name is used only when the record has no `_path` at all.

**Every record:**

| Zeek field | UDM field |
| --- | --- |
| `ts` | `metadata.event_timestamp` (to UTC) |
| (fixed) | `metadata.vendor_name` `Zeek`, `product_name` `Zeek`; `description` = the whole line |
| `id.orig_h`, `id.orig_p` | `principal.ip`, `principal.port` (the side that started the connection; an IPv4-mapped address as IPv4; an address that is not text, or a port that is not a whole number 0 to 65535, is an error) |
| `id.resp_h`, `id.resp_p` | `target.ip`, `target.port` |
| `proto` | `network.ip_protocol`: `tcp`, `udp`, `icmp` (any case); `unknown_transport` or another word stays in `additional` |
| `service` | `network.application_protocol` when it is one word with a UDM name: `dns`, `http`, `ssh`, `ftp`, `smb`, `rdp`, `ntp`, `ldap`, `krb`/`krb_tcp` (`KRB5`), `smtp`, `imap`, `pop3`, `dhcp`, `quic`; `ssl`, a list (`ssl,http`) or another word stays in `additional` (TLS is not always HTTPS) |
| `uid` | `network.session_id`: every log line about one connection shares it |
| `community_id` (the community-id package) | `network.community_id`: the same for Zeek and Suricata, so one hunt joins both |
| `_node_name`, `_system_name` (when written) | `observer.hostname`; over syslog the header's host fills it when they are missing |

**By log:**

| Log | `metadata.event_type` | What else |
| --- | --- | --- |
| `conn` | `NETWORK_CONNECTION` when both `id.orig_h` and `id.resp_h` are given | `orig_bytes` → `network.sent_bytes`, `resp_bytes` → `received_bytes`, `orig_pkts` → `sent_packets`, `resp_pkts` → `received_packets` (whole numbers only); `conn_state`, `history`, `duration`, `local_orig`... stay in `additional` |
| `dns` | `NETWORK_DNS` when `query` is text | `query` → `network.dns.questions[0].name`, `qtype` → `questions[0].type` (a whole number 0 to 65535); each text in `answers` → `answers[].data`; `rcode` → `response_code`. `TTLs`, `qtype_name`, `rcode_name`, the flags and `trans_id` stay in `additional` |
| `http` | `NETWORK_HTTP` | `host` → `target.hostname`; `uri` → `target.url` (as written: the path); `method`, `user_agent`, `referrer` → `network.http.method`, `user_agent`, `referral_url`; `status_code` → `response_code` (0 to 999) |
| `ssl` | `NETWORK_CONNECTION` when both ends are given | `version` → `network.tls.version` (as written, `TLSv13`); `server_name` → `tls.client.server_name`; `ja3`, `ja3s` (the ja3 package) → `tls.client.ja3`, `tls.server.ja3s`; `subject`, `issuer` (older Zeek) → `tls.server.certificate.subject`, `issuer`. `cipher`, `curve`, `established`... stay in `additional` |
| `ssh` | `NETWORK_CONNECTION` when both ends are given | `network.application_protocol` `SSH`; `auth_success` `true` → `security_result.action` `ALLOW`, `false` → `BLOCK` (a failed login); `client`, `server`, `auth_attempts`... stay in `additional` |
| `notice` | `GENERIC_EVENT` | `security_result`: `note` → `rule_name`, `msg` → `summary`, `sub` → `description`; `src` → `principal.ip` and `dst`, `p` → `target.ip`, `target.port` when the `id.*` fields are missing; a `src` or `dst` that is not an address stays in `additional` (P12b-fix F2: it only fills a gap, so it never costs the record) |
| `weird`, `files`, `x509`, and any log with no name | `GENERIC_EVENT` | a weird is a protocol oddity, not a connection |
| any other log (`smb_mapping`, `rdp`, `dhcp`, `kerberos`...) | `NETWORK_CONNECTION` when both ends are given, else `GENERIC_EVENT` | |

Every value not mapped stays in `additional` under its own key (Zeek's keys are already dotted), with lists as JSON
text (the shared `parsers/flatten.py`). Over syslog the header's facts go to `additional` as for the other
sub-parsers (`syslog_host`, `syslog_time`...).

**Hunting with it:** `network.session_id = "<uid>"` gathers Zeek's `conn`, `dns`, `http` and `ssl` lines for one
connection; `network.community_id` joins them with Suricata's; `metadata.product_event_type = "ssh" AND
security_result.action = "BLOCK"` finds failed SSH logins seen on the wire.

## VELOCIRAPTOR (Velociraptor rows, Phase 12, Block 12.9, Don 2026-12-13)

Velociraptor is a free endpoint tool: a client on each host answers questions (artifacts, written in VQL) such as
"list the processes" or "list the sockets", and the server keeps every answer as rows. No clients run in the lab
yet: Don's card "Build both parsers now" (2026-12-13) had this parser built from hand-written rows. SecOps has no
default parser, so **the format is ours**: the server (or an export) writes one JSON object per row, with these
keys beside the row's own columns:

| Key | Meaning |
| --- | --- |
| `Artifact` (required, text) | the artifact's name, such as `Windows.System.Pslist` (a source is written `Name/Source`) |
| `ClientId` | the client's ID (`C.1a2b...`) |
| `Fqdn` | the host's name |
| `FlowId` | the collection's ID |
| `_ts` | when the row was made: seconds since 1970 (Velociraptor adds it to event rows) |

**Arrival:** whole files in `inbox/VELOCIRAPTOR/`, or over syslog as `NIX_SYSTEM` program `velociraptor-rows` with a
message starting `{` (the server's own log stays program `velociraptor`, read as before).

**Reading a line:** strict JSON, a JSON object with a text `Artifact`. Time: `_ts` (a number), else `Timestamp` (a
number, or ISO 8601 text with a zone), else **the time Cylon received the line**, with
`additional["cylon_time_source"] = "received"`: a hunt result (a process list) has no time of its own. A `_ts` or
`Timestamp` that is there but not a time is an error. The number `0` counts as no time (Don's card "Do both",
2026-12-13: the lab's first real rows came with `_ts` 0 and were dated 1970): the next one is read, and the 0 stays
in `additional`. The name `cylon_time_source` is Cylon's: a row that carries
its own value under it keeps that value as `cylon_time_source#2` (P12b-fix F1), so a row can't fake the mark.

**Every row:** `metadata.vendor_name` `Velocidex`, `product_name` `Velociraptor`, `product_event_type` = the
artifact's name, `description` = the whole line; `Fqdn` → `principal.hostname`. `ClientId` and `FlowId` stay in
`additional` (Phase 8 enrichment owns `principal.asset`).

**By artifact:**

| Artifact | `metadata.event_type` | Columns |
| --- | --- | --- |
| `Windows.System.Pslist`, `Linux.Sys.Pslist` | `PROCESS_UNCATEGORIZED` (a process seen running, not launched) | `Pid` → `principal.process.pid`, `Ppid` → `principal.process.parent_process.pid` (whole numbers, as text); `CommandLine` → `command_line`; `Exe` → `principal.process.file.full_path`; `Hash.MD5`, `Hash.SHA1`, `Hash.SHA256` → the file's `md5`, `sha1`, `sha256`; `Username` → `principal.user.userid` |
| `Windows.Network.Netstat` (`Laddr.IP`, `Laddr.Port`, `Raddr.IP`, `Raddr.Port`), `Windows.Network.NetstatEnriched` (`Laddr`, `Lport`, `Raddr`, `Rport`), `Linux.Network.Netstat` (`LocalAddr`, `LocalPort`, `RemoteAddr`, `RemotePort`) | `NETWORK_CONNECTION` when the remote address is given and its port is not 0; `NETWORK_UNCATEGORIZED` for a listening socket | local → `principal.ip`, `principal.port`; remote → `target.ip`, `target.port`; `Pid` → `principal.process.pid`; `Type` `TCP`/`TCP6` → `network.ip_protocol` `TCP`, `UDP`/`UDP6` → `UDP`. A bad address or port is kept in `additional`, never an error |
| any other | `GENERIC_EVENT` | every column in `additional` |

A socket row's process columns are read as a process list's are (`NetstatEnriched` gives `Path` for `Exe`).

**Fixes from the first real rows (Block 12.11, 2026-12-13; Don's card "Build both parsers now" said the first real
lines may need fixes):**

- `Linux.Sys.Pslist` writes `Pid` and `Ppid` as text (`"1"`): decimal text of 1 to 10 digits is read as the number
  (as Windows' `4` is). Other text stays in `additional`.
- `Linux.Network.Netstat` puts the process under `ProcessInfo`: `ProcessInfo.Pid` → `principal.process.pid` and
  `ProcessInfo.CommandLine` → `command_line`. That command line is `/proc/<pid>/cmdline`: its parts are separated by
  NUL characters, which become spaces (trailing ones dropped), so a hunt can match `sshd -D`.
- A listening socket's remote end is `0.0.0.0:0` or `:::0`: not a place. An unspecified address (`0.0.0.0`, `::`)
  never goes to an `ip` field, at either end, and a remote port 0 never to `target.port`; both stay in
  `additional`. A local port is kept (`principal.port` 22 is the listening port).
- `Linux.Network.Netstat/TCP4` rows have no `Type`: the source after `/` (`TCP4`, `TCP6`, `UDP4`, `UDP6`) gives
  `network.ip_protocol` when `Type` is missing.

A bad value in a mapped column (a `Pid` that is not a whole number, an address that is not an address) stays in
`additional` under its own name: an endpoint row is never refused for one odd column. Every column not mapped stays in
`additional` by its dotted path (`Hash.MD5`, `TokenInfo.IsElevated`...), with lists as JSON text.

**Hunting with it:** `metadata.log_type = "VELOCIRAPTOR" AND principal.process.file.sha256 = "<hash>"` finds a file
on every host that ran a process list; `target.ip = "10.0.1.10" AND metadata.log_type = "VELOCIRAPTOR"` finds which
program held a socket to the attacker.

## GUARDDUTY (AWS GuardDuty findings, Phase 13, Block 13.10, Don 2026-12-14)

GuardDuty is AWS's managed threat detector. It reads the account's CloudTrail, VPC flow logs and DNS logs on its own
(plus S3 data events and malware scans of instance disks in the lab) and writes a **finding** when something looks
like an attack: a brute force on SSH, a port probe, a lookup of a known command-and-control domain, stolen
credentials used from outside AWS. The lab exports every finding to the bucket `cylon-guardduty-findings-<account>`
(KMS-encrypted) under `AWSLogs/<account>/GuardDuty/<region>/YYYY/MM/DD/<uuid>.jsonl.gz`: one gzipped JSON line per
finding, in camelCase (the API's `GetFindings` uses PascalCase; this parser reads the export). The feeder copies
those objects into `inbox/GUARDDUTY/`. `GUARDDUTY` is SecOps' label; its mapping page could not be read, so this
mapping is ours, with real UDM names only. A finding GuardDuty updates (it saw the activity again) is exported again
with the same `id`, a higher `service.count` and a later `service.eventLastSeen`: each export is its own event, so a
hunt sees every time it happened.

**Reading a line:** strict JSON (a duplicate key, `NaN` or deep nesting is refused), a JSON object with a text `id`
and a text `type`, and a time with a zone: `service.eventLastSeen` (when GuardDuty last saw the activity), else
`updatedAt`; otherwise the line is an error. Any value below that is read only when it has the expected shape; a
value of the wrong kind (an address that is not an address, a port that is not 0 to 65535) is not mapped and stays in
`additional`, so one odd field never costs the finding.

**Every finding:**

| Finding field | UDM field |
| --- | --- |
| `service.eventLastSeen`, else `updatedAt` | `metadata.event_timestamp` (to UTC) |
| (fixed) | `metadata.vendor_name` `AMAZON`, `product_name` `AWS GuardDuty` |
| `type` (`Recon:EC2/PortProbeUnprotectedPort`) | `metadata.product_event_type` and `security_result.rule_name` |
| `id` | `security_result.rule_id` (the finding's ID, as the plan set) |
| `title` | `security_result.summary` |
| `description` | `security_result.description` |
| `severity` (a number, 1 to 10) | `security_result.severity`: 7 and up `HIGH`, 4 and up `MEDIUM`, 0 and up `LOW` (the plan's bands); the number itself stays in `additional` as `severity` |

**The resource** (`resource.resourceType`):

| Resource | Mapped to the resource's noun (below) |
| --- | --- |
| `Instance` | `resource.name` = `instanceDetails.instanceId`, `resource_type` `VIRTUAL_MACHINE`; `ip` = every network interface's `privateIpAddress`, in order, once each; `hostname` = the value of the instance's `Name` tag |
| `AccessKey` | `user.userid` = `accessKeyDetails.userName` |
| `S3Bucket` | `resource.name` = the first `s3BucketDetails[].name`, `resource_type` `STORAGE_BUCKET` |
| any other | nothing; every value stays in `additional` |

The resource's noun is `target` (the thing the finding is about), except where the action shows it acted: it asked a
DNS question, or its connection was outbound. Then it is `principal`, and the other end is `target`. An access key's
user is always `principal.user` (the one who called).

**By `service.action.actionType`:**

| actionType | `metadata.event_type` | What else |
| --- | --- | --- |
| `NETWORK_CONNECTION` | `NETWORK_CONNECTION` | `networkConnectionAction`: `connectionDirection` `INBOUND`: the remote end (`remoteIpDetails.ipAddressV4`, `remotePortDetails.port`) is `principal`, the resource `target`; `OUTBOUND` or `UNKNOWN`: the resource is `principal`, the remote end `target`. `localIpDetails.ipAddressV4` joins the resource's `ip` (first) and `localPortDetails.port` is its `port`; `direction` → `network.direction` (`UNKNOWN` → `UNKNOWN_DIRECTION`); `protocol` `TCP`/`UDP`/`ICMP` → `network.ip_protocol` |
| `PORT_PROBE` | `NETWORK_CONNECTION` | `portProbeAction.portProbeDetails`: every remote `ipAddressV4` → `principal.ip` (once each); the resource is `target`, with each local address in its `ip`; `target.port` only when every probe hit one port; `network.direction` `INBOUND` |
| `DNS_REQUEST` | `NETWORK_DNS` (`GENERIC_EVENT` when there is no `domain`) | `dnsRequestAction.domain` → `network.dns.questions[0].name`; `protocol` → `network.ip_protocol`; `network.application_protocol` `DNS`; the resource is `principal` (it asked) |
| `AWS_API_CALL` | `USER_RESOURCE_ACCESS` | `awsApiCallAction.remoteIpDetails.ipAddressV4` → `principal.ip` (the caller); an instance or bucket is `target` |
| any other, or none | `GENERIC_EVENT` | |

Every value not mapped stays in `additional` by its dotted path (`service.count`, `service.resourceRole`,
`service.additionalInfo.sample`, `resource.instanceDetails.networkInterfaces` as JSON text...), with lists as JSON text
(the shared `parsers/flatten.py`, at most 8 levels deep). GuardDuty's own test findings carry
`service.additionalInfo.sample` = `true`; they are stored like any other, and a hunt can leave them out with
`NOT additional.fields["service.additionalInfo.sample"] = "true"`.

**Real samples:** `tests/samples/GUARDDUTY/findings_real.jsonl` (3 of GuardDuty's own sample findings: a C&C DNS
lookup, an SSH brute force, a port probe) and `findings_real_2.jsonl` (8 more: a malware scan with no action, a Tor
client connection, a Bitcoin DNS lookup, three access-key API calls, a Kubernetes API call and an S3 discovery call).
What they show, by this mapping: a Kubernetes API call on an `EKSCluster` is outside the plan's actions and resources,
so it is a `GENERIC_EVENT` with only the finding mapped (its caller IP and user stay in `additional` under
`service.action.kubernetesApiCallAction.*` and `resource.kubernetesDetails.*`); an S3 finding also carries the
calling key's `resource.accessKeyDetails.userName`, which stays in `additional`, because only an `AccessKey`
resource maps its user. Both are candidates for a later block, on Don's word.

**Example hunts:** `metadata.log_type = "GUARDDUTY" AND security_result.severity = "HIGH"` (the serious ones);
`metadata.log_type = "GUARDDUTY" AND security_result.rule_name = /^UnauthorizedAccess:/` (credential and access
abuse); `principal.ip = "198.51.100.0"` across every source finds what else that address did (Suricata, Zeek, VPC
flow).

## Web access logs and SQL Server logins (Phase 13, Block 13.13, Don 2026-12-14)

The 13.4 servers sent lines that every parser stored as generic: WEB01's nginx access log, VULN01's Apache access
log (inside Docker), and SQL01's SQL Server logins. Block 13.8 allows a parser fix when a real line shows a gap.

**Web access lines (`NIX_SYSTEM`, `parsers/linux_programs.py`).** Programs: `nginx-access`, `nginx`, `httpd`,
`apache2`, `apache-access`, and any program whose name starts with `docker-` (the lab's Docker containers log as
`docker-<container>`). A message in the Common or Combined Log Format, the default of nginx and Apache:

`CLIENT IDENT USER [TIME] "REQUEST" STATUS BYTES` and, Combined only, ` "REFERER" "AGENT"`

must fit whole (`fullmatch`). A quoted part may hold `\"` (Apache's escape; nginx writes `\x22`) and is kept as
written. Any other line of these programs (nginx's error log, a container's own messages) stays `generic`.

| Raw | UDM |
|-----|-----|
| the line | `metadata.event_type` `NETWORK_HTTP`, label `http_access`; `network.application_protocol` `HTTP` |
| the header's host, program and pid | `target` (the web server answered), not `principal` |
| `CLIENT` | `principal.ip` when it is an IP address (IPv4-mapped IPv6 written as IPv4); else `additional["http_client"]` |
| `USER` (not `-`) | `principal.user.userid` (who the server says logged in, HTTP basic auth) |
| `IDENT` (not `-`) | `additional["http_ident"]` |
| `TIME` | `additional["log_time"]`, as written (the header's time is the event's time, as for every program) |
| `REQUEST` `METHOD URL HTTP/x.y` | `network.http.method`, `target.url`, `additional["http_version"]`; a request that does not split this way (a scanner's junk) → `additional["http_request"]`, whole |
| `STATUS` | `network.http.response_code` |
| `BYTES` (not `-`) | `network.received_bytes`: the body the client received (bytes are from the principal's side; the server "sent" them) |
| `REFERER`, `AGENT` (not `-`) | `network.http.referral_url`, `network.http.user_agent` |

Behind Docker's port mapping the client is the Docker bridge (`172.17.0.1`), not the real caller: the container
never sees the caller's address. VPC flow logs and Zeek still show the real one.

**SQL Server logins (`WINEVTLOG`, `parsers/mssql.py`).** Channel `Application`, provider `MSSQLSERVER` or
`MSSQL$<instance>` (`MSSQL$SQLEXPRESS` on SQL01), and three IDs:

| ID | What | `metadata.event_type`, `security_result.action` |
|----|------|------------------------------------------------|
| 18453 | login succeeded, Windows authentication | `USER_LOGIN`, `ALLOW` |
| 18454 | login succeeded, SQL Server authentication | `USER_LOGIN`, `ALLOW`, `extensions.auth.mechanism` `USERNAME_PASSWORD` |
| 18456 | login failed | `USER_LOGIN`, `BLOCK` |

Every one gets `extensions.auth.type` `AUTHTYPE_UNSPECIFIED`. Any other ID of these providers stays generic.
The event's values are unnamed `<Data>` items (Cylon keeps them as one list, `Data`):

| Data item | UDM |
|-----------|-----|
| the first: `DOMAIN\name` or a SQL login name | `target.user.userid` = name, `target.administrative_domain` = DOMAIN |
| ` Reason: TEXT` (18456) | `security_result.description` = TEXT |
| ` [CLIENT: ADDRESS]` | `principal.ip` when it is an IP address (a link-local zone goes to `additional["principal_ip_zone"]`, as for 4624); else (`<local machine>`, a name) `additional["sql_client"]` |
| `Hostname` | `target.hostname`; the provider → `target.application` |
| `UserID` (the SID in the event's header: the Windows account that logged in) | `target.user.windows_sid` |

`Data` leaves `additional` only when every item was read this way; a version of SQL Server that writes another item
keeps the whole list there, so nothing is lost.

**Hunt with it:** `metadata.product_event_type = "18456" AND target.application = /^MSSQL/` (failed SQL logins,
password spraying `sa`), `metadata.product_event_type = "http_access" AND target.url = /\.\.|%2e/ nocase` (path
traversal, CVE-2021-41773), and `network.http.user_agent = /\$\{jndi:/ nocase` (Log4Shell probes).

## Sample logs

- Raw samples live in `tests/samples/<LOG_TYPE>/` (uppercase, the log type label).
- **Every raw sample has an expected-UDM file next to it**: `console_login_failed.json` + `console_login_failed.udm.json`.
  The `.udm.json` holds a list of the events the parser must produce, in order (an empty list if none).
  Leave out `metadata.ingested_timestamp` (it changes on every run) and `metadata.id` (Don, 2026-12-08). The sample
  test rebuilds each ID itself with `make_event_id(log_type, record text, occurrence)` and compares, so a broken ID
  recipe can't be copied into the expected file. Expected parse errors are listed in the tables above.
- **Expected errors** (Don, 2026-12-10, Block 7c.3): a third file, `<name>.errors.json`, holds a list of
  `[record number, reason]`, for example `[[2, "eventTime is missing"]]`. Record number 0 means the whole file.
  No errors file means no errors are expected, so every sample is also checked for errors nobody wrote down.
- The sample test reads samples the way the runner will: `read_file` (gzip spotted by its first two bytes), the
  digest check on the path below the log-type folder (a digest is skipped, never parsed), split, then parse.
  Subfolders are read too (`CloudTrail-Digest/`). Gzip samples are written with timestamp 0 so their bytes never change.
- Each parser gets samples for normal events, edge cases (missing fields, odd values) and malformed input.
- Samples come from AWS and syslog documentation examples, or from real logs that have been **scrubbed first**.
  Scrub: account IDs, ARNs, `principalId`, access key IDs, IP addresses, usernames, hostnames, emails, and instance and ENI IDs.
  Use documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) and account `111122223333`.
