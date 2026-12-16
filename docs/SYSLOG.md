# NetCmd - Syslog collector (v19.6)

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

## Check

- NetCmd > Syslog: last write, size, days kept, sources, messages of the day per severity.
- `systemctl status netcmd-syslog netcmd-lnms-syslog rsyslog`, `ss -lunpt | grep 514`.
- Test from a device or a PC: `logger -n <server> -P 514 -d -p local7.err "test"`.

Measured on the L6 test server (4 vCPU): 100 000 messages over TCP stored in about 4 s; 20 000 UDP
messages at about 10 000 per second, none lost (UDP receive buffer 16 MB).
