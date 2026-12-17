# NetCmd - Syslog collector (v19.6, v19.7.2)

## Flow

```
devices --UDP/TCP 514--> rsyslog --127.0.0.1:5514 (JSON)--> netcmd-syslog --> MariaDB netcmd_syslog (all sources)
                                 \--127.0.0.1:5515---------> netcmd-lnms-syslog (socat) --> LibreNMS syslog.php
                                                                       (devices known to LibreNMS only)
```

- `/etc/rsyslog.d/30-netcmd.conf` (installer): UDP and TCP 514, remote messages only (local logs are not
  forwarded). Each output has its own queue: a slow LibreNMS does not delay NetCmd and the reverse.
- LibreNMS is fed through `netcmd-lnms-syslog` (user `librenms`): on Ubuntu, rsyslog cannot run
  `syslog.php` itself (AppArmor profile of rsyslogd and `NoNewPrivileges`). Do not keep a
  `/etc/rsyslog.d/30-librenms.conf` of the LibreNMS documentation next to it.
- LibreNMS keeps the messages of its devices 10 days (`syslog_purge` = 10, set by the installer).
- NetCmd keeps every source, LibreNMS device or not (ESET, RADIUS, servers...): a source is created
  by its first message, identified by its IP address, and linked to the LibreNMS device that owns
  that IP (main address or an interface address) every 15 minutes.

## Cisco IOS / IOS-XE messages (v19.7.1)

A Cisco message can start with a message counter (`logging message-counter syslog`), a sequence
number (`service sequence-numbers`), an origin id and a timestamp with a time zone, before
`%FACILITY-SEVERITY-MNEMONIC:`. rsyslog takes the first of these fields for the program name.
NetCmd removes them, in its own store and in what it forwards to LibreNMS:

| Field | Value |
| --- | --- |
| Program | `%FACILITY-SEVERITY-MNEMONIC`, for example `%SSH-3-NO_MATCH` |
| Message | the text after the mnemonic |
| Reported time | the device timestamp when present (year added when missing) |

Counter and sequence numbers can therefore stay enabled on the switches.

## Store

- Database `netcmd_syslog`, account `netcmd_sl` (`/etc/netcmd/netcmd.env`).
- `syslog_msgs` partitioned per reception day and severity: purge = DROP PARTITION (no DELETE).
- `syslog_sources` (IP, syslog hostname, LibreNMS device, first / last seen, count),
  `syslog_stats` (messages and volume per day, source and severity), `syslog_meta` (service state).

## Retention (NetCmd > Syslog > Settings, admins)

| Severity | Default |
| --- | --- |
| 0 emerg, 1 alert, 2 crit, 3 err, 4 warning | 40 days |
| 5 notice | 20 days |
| 6 info | 5 days |
| 7 debug | 1 day (today and yesterday) |

Maximum size: 25 % of the disk by default; above it the oldest days are deleted first, least
severe first, today never. Maintenance every 15 minutes (partitions of the next 3 days, expired
partitions, size limit, LibreNMS matching).

## Consultation (admins and read-only users)

NetCmd > Syslog > **Last Messages** (v19.7): the 300 newest messages matching the column filters, run
by the database: funnel right of each title (Received: start and end date-time; Severity, Source, IP,
Program: lists with several choices, a search box and Select all - everything is selected when the
column has no filter, untick what is not wanted; Message: contains). Click a title: ascending,
descending, no sort. **Reset** removes the filters and the sort. The filters are in the page address.

NetCmd > Syslog > **View and Export**: period, maximum severity, facility, sources (several), and conditions
`field operator value` combined with AND (all) or OR (any). Fields: any text, message, program, tag,
syslog hostname, source IP, LibreNMS device. Operators: contains, does not contain, equals, starts
with, LIKE (`%` and `_`), regex, not regex (MariaDB REGEXP). 200 messages per page, newest first.
The filter is in the page address: it can be bookmarked or sent.

## Exports (admins)

- Formats txt, csv (Excel-ready, UTF-8 BOM), xlsx, jsonl (one JSON object per line, for an AI or a SIEM).
- Grouping (v19.7.4):
  | Choice | One line per |
  | --- | --- |
  | no grouping | message |
  | group repetitions per device (default) | identical message of one source (severity, program, text): count, first and last time |
  | group repetitions across devices | identical message of all sources: count, number and list of devices, first and last time |
- *Merge variable numbers* (option, v19.7.4): numbers standing alone are replaced by `#` before grouping
  (`Rx power -12.34 dBm` and `Rx power -9.80 dBm` give one line); port names (`Gi1/0/2`), IP and MAC
  addresses, times and words with digits are kept. Column `example` = one original message.
- Coverage (v19.7.4): first lines of the file (`# Coverage:` in txt and csv, second row in xlsx, first line
  `{"summary": ...}` in jsonl), on the View and Export page and in the mail of a background export:
  messages, devices, first and last message, lines written.
- `#011` (tab written by rsyslog) is stored as a tab since v19.7.4 and decoded when older messages are
  displayed or exported.
- Up to the threshold (Settings, default 10 000 lines, advised value shown from the server memory):
  immediate download. Above: background export (low priority, `netcmd-syslog` service), mail with the
  download link to the user (LibreNMS account e-mail, otherwise the default recipients of the Mail page),
  list in Syslog > Exports, files kept 7 days, gzip above 50 MB.
- xlsx is refused above 10 000 lines.

## Alert rules (admins)

Syslog > Messages > *Alert rule from this filter*, or Syslog > Alert rules: the filter (without its
period) + "at least N messages within M minutes" + pause after an alert + recipients (empty = default
recipients). Checked every minute; the mail lists the last 20 matching messages and is sent with the
provider of the Mail page.

## Setup your devices

Syslog > Setup your devices: configuration for Cisco IOS / IOS-XE, Catalyst 1300 / CBS, MikroTik RouterOS 7,
pfSense, ESET PROTECT On-Prem, Linux rsyslog, with the address of this server filled in and the
manufacturer source of each one.

Cisco IOS / IOS-XE (v19.7.2): the configuration sends to NetCmd through a discriminator that keeps the
Smart Licensing messages, the typed configuration commands and the "Configured from" messages on the
switch:

```
logging discriminator NETCMD facility drops SMART_LIC mnemonics drops CFGLOG_LOGGEDCMD|CONFIG_I
logging host <server> discriminator NETCMD
```

On a switch whose management interface is in a VRF: `logging host <server> vrf <name> discriminator
NETCMD` and `logging source-interface <interface> vrf <name>`.

## Check

- NetCmd > Syslog: last write, size, days kept, sources, messages of the day per severity.
- `systemctl status netcmd-syslog netcmd-lnms-syslog rsyslog`, `ss -lunpt | grep 514`.
- Test from a device or a PC: `logger -n <server> -P 514 -d -p local7.err "test"`.

Measured on the L6 test server (4 vCPU): 100 000 messages over TCP stored in about 4 s; 20 000 UDP
messages at about 10 000 per second, none lost (UDP receive buffer 16 MB); background export of
30 000 lines in jsonl (7.7 MB) in a few seconds.
