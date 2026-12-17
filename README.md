# librenms-toolkit

*Developed by [Walyu PTE LTD](https://www.walyu.com) - IT research department.*

Companion tools for a [LibreNMS](https://www.librenms.org/) server managing Cisco switches:

| Component | Type | Purpose |
|---|---|---|
| [NetCmd](netcmd/) | Standalone web app (Python, port 8090) | Send the same CLI commands to many Cisco devices (SSH / Telnet), with per-device history and outputs; MAC Trace (locate the switch port of a MAC address); IP-MAC history (which MAC used an IP address, and where, at any date) |
| [CiscoEox](plugins/CiscoEox/) | LibreNMS local plugin | Cisco PSIRT advisories (openVuln API) and hardware / software End-of-Life dates on each device page; lifecycle report of all Cisco devices sorted by urgency of update or replacement |
| [Comment](plugins/Comment/) | LibreNMS local plugin | Device notes with Markdown, simple HTML, line breaks, inline editor and a common first line |
| [Netcmd](plugins/Netcmd/) | LibreNMS local plugin | NetCmd menu in the LibreNMS top bar, device page links (new run, MAC trace, history, syslog, IP-MAC) |

Developed for Ubuntu 26.04 with the current LibreNMS (Laravel 12, PHP 8.5).

![NetCmd](docs/netcmd.png)

## Installation

Each component ships a self-contained installer (run as root on the LibreNMS server). An existing
installation is backed up to `/root` before being replaced.

```bash
sudo bash netcmd/install-netcmd.sh
sudo bash plugins/CiscoEox/install-ciscoeox.sh
sudo bash plugins/Comment/install-comment.sh
sudo bash plugins/Netcmd/install-netcmd-plugin.sh
```

The source files next to each installer are the same files the installer writes; they are provided
for review.

Local plugins live in `/opt/librenms/app/Plugins/<Name>/`. This folder is ignored by git in
LibreNMS, so the plugins never block the LibreNMS daily update (`daily.sh`). To remove a plugin:

```bash
sudo mv /opt/librenms/app/Plugins/<Name> /root/<Name>.removed
```

## NetCmd

- Device list from the LibreNMS API (`/api/v0/devices`), filtered by OS (default `ios,iosxe,ciscosb,routeros`), with
  LibreNMS device groups as filter, sort by name or IP, preselection with `/?ip=<address>`;
  Telnet, SSH and History links on each device.
- Commands sent as typed with Netmiko, in parallel (installed as `netmiko[par4]`, Paramiko 4.x: Paramiko 5 has no
  SHA-1 key exchange and older Cisco IOS offer only those, v19.7.3); `enable` handling (login password or a specific
  enable password).
- Any device prompt (exec, config, config-xxx) ends a command; `[confirm]`, `[yes/no]` and
  `... [default]?` questions too. An empty line in the command list sends Enter (default answer).
  NetCmd never answers a question on its own.
- Supported device families (v19.4), chosen from the LibreNMS OS of each device:
  | LibreNMS OS | Devices | Connection |
  | --- | --- | --- |
  | `ios`, `iosxe` | Cisco IOS / IOS-XE | Netmiko `cisco_ios` (SSH, Telnet) |
  | `ciscosb` | Cisco Catalyst 1200 / 1300, CBS 250 / 350 | SSH 'none' authentication then `User Name:` / `Password:` in the shell, paging off with `terminal datadump` (SSH, Telnet) |
  | `routeros` | MikroTik RouterOS | Netmiko `mikrotik_routeros` (SSH only, no enable mode) |

  MAC Trace and the IP-MAC collectors read on Catalyst 1300 `show mac address-table`, `show vlan` (ports with
  tagged VLANs = trunks), `show cdp neighbors detail`, `show lldp neighbors`, `show arp`; on RouterOS
  `/interface bridge host`, `/ip neighbor`, `/ip arp` and `/ip dhcp-server lease`. A trace also follows an
  access port whose CDP / MNDP neighbor is a LibreNMS device of the OS filter (for example a MikroTik behind a
  Catalyst 1300 port).
- Status per device: `ok`, `potential error` (lines starting with `%`), `cmd_error` (known IOS
  errors, timeout), `conn_error`.
- Scripts: saved command sets with a free description and creation / modification dates (Scripts
  menu: add, edit, rename, delete, filter). On the New run page, a search field finds a script by
  part of its name or description and loads it; "Save and Run" (enabled once a name is typed) saves
  the commands as a new script, then runs them; an existing name gets an index: "name (2)".
- History in SQLite (runs, per-device outputs), text export. Passwords are never stored.
- Page footer and last line of every text export: version, Walyu PTE LTD copyright, license and source URL.
- Settings page: links from device names to LibreNMS, `telnet://` and `ssh://` links, group badges,
  custom logo (browser tab and title bar), VRF discovery command and lookup field, maximum MACs
  per search (MAC Trace).
- MAC Trace page: locates the switch port of every MAC address starting with the value typed (1 to
  12 hexadecimal digits, any notation; a full MAC address gives one result, a vendor OUI such as
  `00:40:8c` gives every device of that vendor). Start switches are chosen from the device list.
  Each switch is visited once, all matching MACs are followed together: `show mac address-table |
  include <mac>`; a MAC on a trunk with a CDP neighbor (Port-channel: one of its members) is followed
  on the neighbor management IP, otherwise its port is the final port, with the `show lldp neighbors`
  line of the port. Statuses: found, behind uplink (trunk without CDP neighbor, e.g. a non-Cisco
  switch), lease only, lost, unreachable, loop. Every switch is linked to LibreNMS; results are kept
  in the history with text and CSV exports. Port of
  [CiscoMacTrace](https://github.com/walyu-com/CiscoMacTrace).
- MAC Trace options, applied on every visited switch: "Check ALSO DHCP Leases" (`show ip dhcp
  binding`, all VRFs, switches serving DHCP only; a MAC found only in a lease is listed as "lease
  only" with its last IP address) and "Resolve IP by ARP" (global table and every VRF listed by the
  discovery command). A limit set in Settings (default 100) stops a search before tracing when the
  start switches see more matching MACs: use a longer prefix.
- MAC Trace by IP address: ARP lookup on a gateway (L3 device) chosen among the switches checked
  in the list. VRF field: only that VRF;
  VRF empty with "Discover VRFs": global table, then every VRF listed by the discovery command
  (Settings, default `show vrf brief`, VRF names read in the `Name` column); otherwise global
  table only. An IP with several MACs (VRFs) is listed, not traced. An IP whose ARP entry is on
  another device (e.g. a firewall) is reported as not found: use the MAC address.
- Connection errors show the exact reason. An SSH session closed during login (paramiko
  "transport shut down or saw EOF" or "Authentication timeout", no password checked) is retried once,
  then Telnet is used in "SSH, then Telnet" mode; a real password refusal is never retried.
- Configuration: `/etc/netcmd/netcmd.env` (LibreNMS URL and API token, OS filter, timeouts, port).

### IP-MAC history (v19)

- Collectors chosen among the LibreNMS devices (IP-MAC > Collectors: list with filters by name, type,
  role and errors, L3 / L2 / On ticks per device, actions on a selection), two roles that can be combined:
  - L3: ARP tables, global table and every VRF (`show vrf brief`, fallback `show ip vrf brief`,
    none when both are refused, e.g. C1000 or routers without VRF; per-device fixed list, exclusion
    list or "no VRF" possible). pfSense (OS `pfsense`) is an L3 collector: `arp --libxo json -an`
    over SSH (exec, no shell menu).
  - L2: `show mac address-table` (fallback `show mac-address-table`), with the port and VLAN; CDP /
    LLDP neighbors and `show etherchannel summary` once a day.
- Location of a MAC: for each switch, its latest sighting (a MAC table only shows active hosts: a
  MAC aged out of the last pass keeps its previous sightings until they become absent; LibreNMS FDB
  rows older than the L2 absence delay are ignored). Ports leading to another switch are ignored
  (CDP / LLDP neighbor that is an L2 collector or a LibreNMS FDB device, or a Cisco switch / router
  announced by CDP; Port-channels through their members); a recent live MAC Trace result wins; then
  the port with the fewest MAC addresses in the last pass of its switch (in a switched tree, a port
  towards the MAC carries at least the MACs of the final port), then the most recent sighting. A trunk towards a host (VMware ESXi, access point, IP phone) stays a possible
  location. The search page lists every port where the MAC is seen, with its MAC count and role.
  - Wi-Fi clients (v19.7.5): when the CDP / LLDP neighbor of the chosen port is an access point (LibreNMS
    device of type wireless), the location reads "Wi-Fi via <AP>". Random MAC addresses (locally administered
    bit set: private Wi-Fi addresses of phones and computers, virtual machines) carry a "random" tag; List / DB
    and MACs without IP can hide them or show them only.
  - UniFi AP ARP caches (v19.7.5): every AP of a VLAN keeps the IP of a roaming client and LibreNMS keeps these
    rows without date. Per MAC, the IP learned last stays active; an older IP known only from AP caches ends
    ("superseded" event) once the newer one is known for 8 hours (Settings).
  - Probable uplink (v19.2): a port with at least 10 MAC addresses (Settings), even without CDP / LLDP
    neighbor (e.g. the uplink of a non-Cisco switch known only through the LibreNMS FDB). When every active
    sighting of a MAC is on a probable uplink or a link to a known switch, its last access port (switch MAC
    table or live MAC Trace, absent for at most 7 days, Settings, 0 = off) stays its location: quiet hosts
    (building automation, sensors) age out of the access switch while an uplink switch keeps them longer.
    An active sighting on another access port always wins (real move).
  - v19.5: a port whose CDP / LLDP neighbor is a host (access point, ESXi, IP phone) stays an access port
    whatever its MAC count; a MAC that no switch sees any more (quiet host, aged out after the switch aging time,
    300 s on Catalyst 1300) keeps its last access port from the LibreNMS FDB table as well (7 days).
  - Default commands in Settings, every command can be replaced per device.
- Collectors follow the LibreNMS device list (checked every 15 minutes, database `devices`): a new
  device of the OS filter becomes a collector automatically (L2, plus L3 when LibreNMS has ARP entries
  on more than one of its interfaces; the L3 role is added later when the device starts routing, until
  an administrator sets the roles), a new pfSense too (L3; option in Settings, on by default); a device
  removed or disabled in LibreNMS disables its collector (its data becomes absent after the absence
  delay, history kept) and a device back enables it again; name, OS and IP are updated. A collector
  removed by an administrator is never added back automatically. Every change is an event
  `collector` (IP-MAC > Changes).
- Account: the Oxidized account by default (read from the Oxidized configuration at each pass, SSH
  port of the LibreNMS device or of the Oxidized model, else 22), or a stored account chosen when
  the devices are added and changeable per device. Stored passwords are encrypted
  (`/etc/netcmd/cred.key`, Fernet) and never displayed.
- The ARP and FDB tables known by LibreNMS (`ipv4_mac`, `ports_fdb`) are imported too, without
  overriding a recent observation of a live collector: the ARP (FDB) of a device that is itself an
  L3 (L2) collector is not imported, nor an IP seen live in any VRF (LibreNMS often stores ARP
  entries without VRF). For one IP, the ARP entries of network devices (OS filter + pfSense) win
  over those of end devices (access points, printers...); an IP on which end devices disagree is
  not stored (count shown on the Collectors page).
- Differential storage: one row per binding episode (VRF, IP, MAC, first seen, last seen). Same IP +
  same MAC: only "last seen" changes. Another MAC on the IP: the previous episode is closed
  (`replaced`). An IP not seen any more during the absence delay, while its source was collected
  successfully, keeps its last MAC (`absent`). Same principle for MAC locations (`moved` when the
  chosen location changes). Local MACs of the collectors (`bia`, own ARP entries, CPU) are
  excluded from the MAC tables; HSRP / VRRP / GLBP virtual MACs are not conflicts.
- A MAC seen in a MAC table without any active IP is marked "IP unknown since <date>".
- Tables of the IP-MAC pages (v19.3): click a column title to sort (ascending, then descending; numbers, IP
  addresses and port names in natural order, empty cells last); "Export view (CSV)" above each table saves the
  rows shown, in the order shown (filters and sort applied, `;` separator, UTF-8 with BOM).
- Reports: search by IP (optionally "at this date and time"), subnet or MAC prefix, CSV export;
  changes (new, replaced, absent, back, moved, IP unknown, conflict); conflicts (one IP, several
  MACs); MACs without IP. MAC Trace shows the database answer first; IP-MAC > Trace answers from
  the database and starts a live trace (collector account) when the answer is older than the
  freshness delay. Live traces feed the database.
- Frequency: 60 minutes by default for L3 and for L2 (Settings), "Refresh now" for all collectors
  or one. Advised minimum: 60 s per L3 collector + 30 s per L2 collector; a lower value is applied
  only after confirming the traffic overload risk.
- Collection: `netcmd-collect.timer` runs `app.py --collect` every minute (user `netcmd`), which
  runs only what is due. IP-MAC > Collectors > Last result: full transcript of the last pass of a
  collector (L3 and L2, `.txt`); run list (status, entries, duration, error) kept 30 days.

### Menus and Multi Scripting (v19.7)

- Drop-down menus (hover on a computer, click on a touch screen): **Scripting** (Common Scripting,
  Multi Scripting, Scripts Library, History, Devices, Settings), **MAC/IP-Locate** (Trace, IP-MAC
  search, List / DB, Conflicts, MACs without IP, Collectors, History, Settings), **Syslog** (Last
  Messages, View and Export, Alerts, Status, Setup your devices, Exports, Settings); the gear opens
  all the settings in tabs (General and Scripting, MAC/IP-Locate, Syslog, Mail, Collectors).
- **Multi Scripting**: one script, one block per device, `{Conn x}` sequential, `{nConn x}` stages in
  parallel, `{Wait n}`, `{Set var=value}` variables, preview, 5 s cancel window after a failed stage.
  Details: [docs/MULTI-SCRIPTING.md](docs/MULTI-SCRIPTING.md).
- LibreNMS: the Netcmd plugin adds a **NetCmd** menu to the LibreNMS top bar (file
  `resources/views/menu/custom.blade.php`, not tracked by LibreNMS git) and, on every device page,
  *Syslog of this device* and *IP-MAC of this device* (plus new run, MAC trace and history on the
  network devices).

### Mail and LibreNMS alerts (v19.6)

- **Mail** page (admins): send with Microsoft 365 (Graph), an SMTP server or Gmail (app password);
  the top of the page shows the current configuration (missing values in red), the last test and
  **Test this configuration** (v19.7); mail log. Secrets encrypted with `cred.key`.
- Microsoft 365: `netcmd/netcmd-m365-setup.ps1` (also downloadable from the Mail page) prepares the tenant (application, secret, shared
  sender mailbox, Exchange RBAC restriction) and prints one block to paste in NetCmd.
- **Create LibreNMS transport**: one click creates the LibreNMS API transport (and the alert operation
  on recent LibreNMS versions) that sends the alerts through NetCmd (`POST /api/notify`).
- Procedure: [docs/M365-CONNECTOR.md](docs/M365-CONNECTOR.md).

### Syslog collector (v19.6)

- rsyslog receives UDP/TCP 514 and feeds both LibreNMS (its devices, 10 days) and NetCmd (every
  source, unknown ones created automatically), MariaDB store partitioned per day and severity.
- **Syslog** page: reception state, size, sources, messages of the day; **Settings** (admins):
  retention per severity (40 / 20 / 5 / 1 days by default) and maximum share of the disk (25 %).
- **Messages** with advanced filters (fields, contains / equals / LIKE / regex, AND / OR); **exports**
  txt / csv / xlsx / jsonl with grouping of repetitions, background export with mail above a threshold;
  **alert rules** (N messages in M minutes); **Setup your devices** (Cisco, C1300, MikroTik, pfSense, ESET).
- Exports (v19.7.4): coverage at the top (messages, devices, first and last message), grouping per device or
  across devices, option to merge variable numbers, `#011` decoded as a tab.
- Cisco IOS / IOS-XE (v19.7.1): message counter, sequence number and time zone removed, program =
  `%FACILITY-SEVERITY-MNEMONIC`, in NetCmd and in LibreNMS; Setup your devices sends through a
  discriminator that keeps Smart Licensing and configuration messages on the switch (v19.7.2).
- **Last Messages** (v19.7): the 300 newest messages matching the column filters (date range,
  severity / source / IP / program lists, message contains), sort per column, Reset.
- Details: [docs/SYSLOG.md](docs/SYSLOG.md).

### Access

- Sign-in with the LibreNMS accounts (MySQL authentication of LibreNMS): role `admin` = full
  access, role `global-read` = reports, history and database lookups; other accounts are refused.
  Read-only MariaDB account `netcmd_ro` (SELECT on `users`, `roles`, `model_has_roles`, `ipv4_mac`,
  `ports_fdb`, `ports`, `devices`, `links`, `vlans`, `vendor_ouis`), created by the installer.
- `NETCMD_AUTH=off` in `/etc/netcmd/netcmd.env` disables the sign-in (v18 behaviour): restrict access
  to port 8090 (firewall) to the admin networks in that case.

## CiscoEox

- Advisories from the Cisco PSIRT openVuln API for the OS and version known by LibreNMS (free
  Cisco account and an application registered at <https://apiconsole.cisco.com>, grant type
  Client Credentials). The API matches on the version only, not on the configuration: an advisory
  may not apply to a device where the affected feature is disabled.
- "Disable scope" per advisory: Local (this device) or Global (all devices); disabled advisories are
  greyed out and moved to the end of the list.
- Hardware and software lifecycle tables (End-of-Sale, End of Security Support, Last Date of
  Support, bulletin URL) with "Rescan hardware" / "Rescan IOS" buttons that add the PIDs and
  release trains present in LibreNMS. Dates come from the public Cisco EoL bulletins; the Cisco
  EoX API requires a Smart Net Total Care or PSS contract and is not used.
- Device pages read a cache only; the cache is refreshed every 6 hours by
  `/etc/cron.d/librenms-ciscoeox` (`bin/refresh.php`) or by the "Refresh advisories now" button.
- Lifecycle report (v7, Overview > Plugins > Cisco lifecycle report, `/plugin/CiscoEox`, role
  `global-read` or `admin`): one line per Cisco device with model, version, hardware and release
  train dates, applicable critical / high / medium advisories (not applicable flags applied) and
  their first fixed releases, sorted by urgency class, then by the earliest end of security support
  or Last Date of Support:
  1 Replace (hardware past its Last Date of Support or end of security support), 2 Update IOS
  (critical / high advisories applicable, or train past its end of security support), ? To complete
  (lifecycle data missing, advisories not fetched), 3 Plan (end of security support or Last Date of
  Support within the planning horizon, default 18 months, or train past its end of software
  maintenance), 4 Watch (End-of-Sale passed, medium advisories only), 5 OK. Every reason is listed.
  Filters by class, group, OS, model and text; CSV export (visible lines) and print / PDF.

## Comment

- Renders the standard LibreNMS device notes with Markdown, simple HTML (links, bold, lists,
  tables...) and line breaks; attributes, scripts and unsafe links are removed.
- Inline editor (saved through the LibreNMS notes route and permissions), configurable height.
- "Common first line" shown on every device, with placeholders `{ip}`, `{sysname}`, `{name}`, `{id}`.
- Menu entry listing every device with notes.

## License / Credits

This software has been developed by Walyu PTE LTD - IT research department.
<https://www.walyu.com> - Incorporated in Singapore.

(C) Copyright 2026 Walyu PTE LTD

Released under the Apache License 2.0 (see [LICENSE](LICENSE)).

Built on and for:

| Project | Use | License |
|---|---|---|
| [LibreNMS](https://www.librenms.org/) | Host application of the plugins, device inventory API | GPL-3.0-or-later |
| [Netmiko](https://github.com/ktbyers/netmiko) | SSH / Telnet sessions to the devices (NetCmd) | MIT |
| [Flask](https://flask.palletsprojects.com/) / [Waitress](https://docs.pylonsproject.org/projects/waitress/) | NetCmd web application and server | BSD-3-Clause / ZPL-2.1 |
| [CiscoMacTrace](https://github.com/walyu-com/CiscoMacTrace) | MAC Trace logic (NetCmd), same author | Apache-2.0 |
| [Requests](https://requests.readthedocs.io/) | NetCmd calls to the LibreNMS API | Apache-2.0 |
| [PyMySQL](https://github.com/PyMySQL/PyMySQL), [bcrypt](https://github.com/pyca/bcrypt), [cryptography](https://cryptography.io/), [PyYAML](https://pyyaml.org/) | NetCmd: LibreNMS accounts and tables, stored account encryption, Oxidized configuration | MIT / Apache-2.0 / Apache-2.0 or BSD / MIT |
| [Cisco PSIRT openVuln API](https://developer.cisco.com/docs/psirt/) | Security advisories (CiscoEox) | Cisco API terms of service |

Cisco, IOS and Catalyst are trademarks of Cisco Systems, Inc. This project is not affiliated with
or endorsed by Cisco or by the LibreNMS project.
