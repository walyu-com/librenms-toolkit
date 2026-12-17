#!/bin/bash
# install-netcmd.sh - install or update NetCmd on the LibreNMS server (run as root)
# Web UI to send CLI commands to several devices (SSH/Telnet), device list from LibreNMS,
# per-device history with outputs, MAC Trace, IP-MAC history (v19). Listens on TCP 8090 (HTTP).
# Access: LibreNMS accounts (read-only MariaDB account netcmd_ro created by this script).
# IP-MAC collection: netcmd-collect.timer (every minute, runs what is due).
set -euo pipefail

PORT=8090
APP_DIR=/opt/netcmd
DATA_DIR=/var/lib/netcmd
CONF_DIR=/etc/netcmd
OX_CFG=/home/oxidized/.config/oxidized/config
LNMS_ENV=/opt/librenms/.env

[ "$(id -u)" -eq 0 ] || { echo "Run as root"; exit 1; }

echo "== Packages"
apt-get install -y python3-venv acl >/dev/null

echo "== System user and directories"
id netcmd >/dev/null 2>&1 || useradd -r -M -d "$APP_DIR" -s /usr/sbin/nologin netcmd
mkdir -p "$APP_DIR" "$DATA_DIR" "$CONF_DIR"

echo "== Application"
cat > "$APP_DIR/app.py" << 'EOF_NETCMD_APP'
#!/usr/bin/env python3
"""
NetCmd - send CLI commands to several network devices over SSH or Telnet.

Device list : LibreNMS API (/api/v0/devices), filtered by OS.
Execution   : Netmiko, one thread per device (bounded pool).
History     : SQLite, one row per run and one row per device result,
              including the full device output. Passwords are never stored.
MAC Trace   : hop-by-hop search of a MAC address (MAC table, trunk + CDP neighbor),
              port of CiscoMacTrace (Walyu PTE LTD, Apache-2.0).
IP-MAC      : (v19) periodic collection of ARP tables (all VRFs) and MAC tables of designated
              collectors (Cisco L3/L2, pfSense) plus the ARP/FDB data known by LibreNMS,
              differential history of IP-to-MAC bindings and MAC locations, reports.
              Collection: 'app.py --collect', run every minute by netcmd-collect.timer.
Access      : LibreNMS accounts (admin: full access, global-read: read only).
"""

import base64
import collections
import hashlib
import hmac
import secrets
import uuid
import csv
import io
import ipaddress
import json
import logging
import os
import re
import sqlite3
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta
from urllib.parse import quote

import requests
from flask import Flask, Response, abort, g, jsonify, redirect, render_template_string, request, session, url_for

try:
    from netmiko import ConnectHandler
    from netmiko.exceptions import (
        NetmikoAuthenticationException,
        NetmikoTimeoutException,
        ReadTimeout,
    )
except ImportError:  # allows syntax checks without netmiko installed
    ConnectHandler = None

    class NetmikoAuthenticationException(Exception):
        pass

    class NetmikoTimeoutException(Exception):
        pass

    class ReadTimeout(Exception):
        pass

try:
    from netmiko.cisco.cisco_s200 import CiscoS200SSH, CiscoS200Telnet

    class _C1300Mixin:
        """
        Cisco Catalyst 1200 / 1300 (and CBS / SG): SSH 'none' authentication, then 'User Name:' and
        'Password:' asked in the shell (Netmiko 4.8 only expects 'Username:'). Paging is disabled with
        'terminal datadump' ('terminal length 0' does not exist on these switches).
        """
        def special_login_handler(self, delay_factor=1.0):
            pat = r"(?:User ?Name:|Username:|login as|[Pp]assword:|(?m:[>#]\s*$))"
            out = ""
            for _ in range(6):
                new = self.read_until_pattern(pattern=pat, read_timeout=25.0)
                out += new
                if re.search(r"(?m:[>#]\s*$)", new):
                    return
                if re.search(r"[Pp]assword:", new):
                    self.write_channel(self.password + self.RETURN)
                else:
                    self.write_channel(self.username + self.RETURN)
            raise NetmikoAuthenticationException("Authentication failed: login prompts not accepted")

        def session_preparation(self):
            self.ansi_escape_codes = True
            self._test_channel_read(pattern=r"[>#]")
            self.set_base_prompt()
            self.disable_paging(command="terminal datadump")

    class C1300SSH(_C1300Mixin, CiscoS200SSH):
        pass

    class C1300Telnet(_C1300Mixin, CiscoS200Telnet):
        def telnet_login(self, *args, **kwargs):
            self.special_login_handler()
            return ""
except ImportError:
    C1300SSH = C1300Telnet = None


# ---------------------------------------------------------------------------
# Configuration (environment variables, see /etc/netcmd/netcmd.env)
# ---------------------------------------------------------------------------
LIBRENMS_URL = os.environ.get("NETCMD_LIBRENMS_URL", "http://127.0.0.1").rstrip("/")
LIBRENMS_TOKEN = os.environ.get("NETCMD_LIBRENMS_TOKEN", "")
OS_FILTER = [o.strip() for o in os.environ.get("NETCMD_OS_FILTER", "ios,iosxe,ciscosb,routeros").split(",") if o.strip()]
DB_PATH = os.environ.get("NETCMD_DB", "/var/lib/netcmd/history.db")
LISTEN = os.environ.get("NETCMD_LISTEN", "0.0.0.0")
PORT = int(os.environ.get("NETCMD_PORT", "8090"))
WORKERS = int(os.environ.get("NETCMD_WORKERS", "10"))
CONN_TIMEOUT = int(os.environ.get("NETCMD_CONN_TIMEOUT", "20"))
CMD_TIMEOUT = int(os.environ.get("NETCMD_CMD_TIMEOUT", "60"))
CACHE_SECONDS = 60
# v19: access control with the LibreNMS accounts, IP-MAC history
AUTH_MODE = os.environ.get("NETCMD_AUTH", "librenms").strip().lower()   # librenms | off
SECRET_KEY = os.environ.get("NETCMD_SECRET_KEY", "")
SESSION_HOURS = int(os.environ.get("NETCMD_SESSION_HOURS", "12"))
LNMS_DB_HOST = os.environ.get("NETCMD_LNMS_DB_HOST", "127.0.0.1")
LNMS_DB_SOCKET = os.environ.get("NETCMD_LNMS_DB_SOCKET", "")
LNMS_DB_NAME = os.environ.get("NETCMD_LNMS_DB_NAME", "librenms")
LNMS_DB_USER = os.environ.get("NETCMD_LNMS_DB_USER", "netcmd_ro")
LNMS_DB_PASS = os.environ.get("NETCMD_LNMS_DB_PASS", "")
SL_DB_NAME = os.environ.get("NETCMD_SL_DB_NAME", "netcmd_syslog")   # syslog store (MariaDB, v19.6)
SL_DB_USER = os.environ.get("NETCMD_SL_DB_USER", "netcmd_sl")
SL_DB_PASS = os.environ.get("NETCMD_SL_DB_PASS", "")
SL_DB_SOCKET = os.environ.get("NETCMD_SL_DB_SOCKET", LNMS_DB_SOCKET)
SL_DB_HOST = os.environ.get("NETCMD_SL_DB_HOST", LNMS_DB_HOST)
SL_LISTEN = os.environ.get("NETCMD_SYSLOG_LISTEN", "127.0.0.1")
SL_PORT = int(os.environ.get("NETCMD_SYSLOG_PORT", "5514"))
CRED_KEY_FILE = os.environ.get("NETCMD_CRED_KEY", "/etc/netcmd/cred.key")
OXIDIZED_CONFIG = os.environ.get("NETCMD_OXIDIZED_CONFIG", "/home/oxidized/.config/oxidized/config")
APP_VERSION = "19.7.7"
SOURCE_URL = "https://github.com/walyu-com/librenms-toolkit"
EXPORT_MARK = "Generated by NetCmd v%s - (C) 2026 Walyu PTE LTD - Apache License 2.0 - %s" % (APP_VERSION, SOURCE_URL)

ERR_MARKERS = (
    "% Invalid input",
    "% Incomplete command",
    "% Ambiguous command",
    "% Unknown command",
    "% Bad IP address",
    "% Unrecognized command",
    "% Wrong number of parameters",
    "% missing mandatory parameter",
    # MikroTik RouterOS
    "bad command name",
    "syntax error (line",
    "expected end of command",
    "input does not match any value",
)

# ---------------------------------------------------------------------------
# Device families, from the LibreNMS OS:
#   ios      Cisco IOS / IOS-XE (default)
#   smb      Cisco Catalyst 1200 / 1300, CBS, SG (LibreNMS 'ciscosb')
#   routeros MikroTik RouterOS
# ---------------------------------------------------------------------------
SMB_OS = ("ciscosb",)
ROUTEROS_OS = ("routeros",)
_OS_BY_IP = {}


def os_family(os_name):
    if os_name in SMB_OS:
        return "smb"
    if os_name in ROUTEROS_OS:
        return "routeros"
    return "ios"


def device_family(ip):
    """Family of a device by IP, from the LibreNMS device list (cached)."""
    if ip not in _OS_BY_IP:
        try:
            get_devices()
        except Exception:
            pass
    return os_family(_OS_BY_IP.get(ip, ""))

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # logo upload, Run form
app.secret_key = SECRET_KEY or os.urandom(32)  # random key: sessions end at each restart
app.config.update(SESSION_COOKIE_NAME="netcmd_session", SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  PERMANENT_SESSION_LIFETIME=timedelta(hours=SESSION_HOURS))
db_lock = threading.Lock()
executor = ThreadPoolExecutor(max_workers=WORKERS)
logging.getLogger("paramiko").setLevel(logging.CRITICAL)  # kex / banner tracebacks; the error is reported per device
_cache = {"time": 0.0, "devices": [], "error": "", "groups": []}


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------
@contextmanager
def db():
    """
    SQLite connection for one 'with' block: commit on success, rollback on error,
    and always closed (sqlite3's own context manager never closes the connection,
    leaked connections kept file descriptors open until 'unable to open database file').
    """
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def db_init():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with db_lock, db() as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                started TEXT NOT NULL,
                finished TEXT,
                client_ip TEXT,
                login TEXT,
                protocol TEXT,
                commands TEXT,
                device_count INTEGER,
                status TEXT
            );
            CREATE TABLE IF NOT EXISTS results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER NOT NULL REFERENCES runs(id),
                ip TEXT NOT NULL,
                name TEXT,
                status TEXT,
                error TEXT,
                protocol_used TEXT,
                output TEXT,
                started TEXT,
                duration REAL
            );
            CREATE INDEX IF NOT EXISTS idx_results_ip ON results(ip);
            CREATE INDEX IF NOT EXISTS idx_results_run ON results(run_id);
            CREATE TABLE IF NOT EXISTS settings (
                k TEXT PRIMARY KEY,
                v TEXT
            );
            CREATE TABLE IF NOT EXISTS export_jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created TEXT NOT NULL,
                username TEXT NOT NULL,
                mail_to TEXT NOT NULL DEFAULT '',
                base_url TEXT NOT NULL DEFAULT '',
                params TEXT NOT NULL,
                fmt TEXT NOT NULL,
                grp INTEGER NOT NULL DEFAULT 1,
                status TEXT NOT NULL DEFAULT 'queued',
                rows INTEGER NOT NULL DEFAULT 0,
                file TEXT NOT NULL DEFAULT '',
                size INTEGER NOT NULL DEFAULT 0,
                error TEXT NOT NULL DEFAULT '',
                finished TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS syslog_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                params TEXT NOT NULL,
                min_count INTEGER NOT NULL DEFAULT 1,
                window_min INTEGER NOT NULL DEFAULT 5,
                cooldown_min INTEGER NOT NULL DEFAULT 60,
                recipients TEXT NOT NULL DEFAULT '',
                last_check TEXT NOT NULL DEFAULT '',
                last_fired TEXT NOT NULL DEFAULT '',
                last_count INTEGER NOT NULL DEFAULT 0,
                fired INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS mail_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                source TEXT NOT NULL,
                recipients TEXT NOT NULL,
                subject TEXT NOT NULL,
                status TEXT NOT NULL,
                error TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_mail_log_ts ON mail_log(ts);
            CREATE TABLE IF NOT EXISTS scripts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE COLLATE NOCASE,
                body TEXT NOT NULL DEFAULT '',
                updated TEXT,
                description TEXT NOT NULL DEFAULT '',
                created TEXT
            );
            """
        )
        cols = [r[1] for r in conn.execute("PRAGMA table_info(runs)").fetchall()]
        if "enable_mode" not in cols:
            conn.execute("ALTER TABLE runs ADD COLUMN enable_mode INTEGER DEFAULT 1")
        if "kind" not in cols:  # 'cmd' (commands run) or 'mactrace'
            conn.execute("ALTER TABLE runs ADD COLUMN kind TEXT DEFAULT 'cmd'")
        if "summary" not in cols:
            conn.execute("ALTER TABLE runs ADD COLUMN summary TEXT")
        if "data" not in cols:  # MAC prefix trace result table (JSON)
            conn.execute("ALTER TABLE runs ADD COLUMN data TEXT")
        scols = [r[1] for r in conn.execute("PRAGMA table_info(scripts)").fetchall()]
        if "description" not in scols:
            conn.execute("ALTER TABLE scripts ADD COLUMN description TEXT NOT NULL DEFAULT ''")
        if "created" not in scols:
            conn.execute("ALTER TABLE scripts ADD COLUMN created TEXT")
            conn.execute("UPDATE scripts SET created=updated")
        rcols = [r[1] for r in conn.execute("PRAGMA table_info(results)").fetchall()]
        if "extra" not in rcols:  # MAC trace hop details (JSON)
            conn.execute("ALTER TABLE results ADD COLUMN extra TEXT")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS ipm_credentials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                label TEXT NOT NULL UNIQUE COLLATE NOCASE,
                username TEXT NOT NULL,
                secret TEXT NOT NULL,
                enable_secret TEXT NOT NULL DEFAULT '',
                enable_mode INTEGER NOT NULL DEFAULT 1,
                created TEXT,
                updated TEXT
            );
            CREATE TABLE IF NOT EXISTS ipm_collectors (
                ip TEXT PRIMARY KEY,
                device_id TEXT,
                name TEXT,
                os TEXT,
                kind TEXT NOT NULL DEFAULT 'cisco',
                role_l3 INTEGER NOT NULL DEFAULT 1,
                role_l2 INTEGER NOT NULL DEFAULT 0,
                cred_id INTEGER,
                port INTEGER,
                transport TEXT NOT NULL DEFAULT 'auto',
                enabled INTEGER NOT NULL DEFAULT 1,
                ovr TEXT NOT NULL DEFAULT '{}',
                detect TEXT NOT NULL DEFAULT '{}',
                last_l3 TEXT, ok_l3 TEXT, err_l3 TEXT,
                last_l2 TEXT, ok_l2 TEXT, err_l2 TEXT,
                refresh INTEGER NOT NULL DEFAULT 0,
                created TEXT,
                updated TEXT
            );
            CREATE TABLE IF NOT EXISTS ipm_ip (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                vrf TEXT NOT NULL DEFAULT '',
                ip TEXT NOT NULL,
                mac TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                state TEXT NOT NULL,
                ended TEXT,
                src_ip TEXT,
                src_name TEXT,
                src_type TEXT,
                intf TEXT,
                local INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_ipm_ip_key ON ipm_ip(vrf, ip, state);
            CREATE INDEX IF NOT EXISTS idx_ipm_ip_ip ON ipm_ip(ip);
            CREATE INDEX IF NOT EXISTS idx_ipm_ip_mac ON ipm_ip(mac);
            CREATE INDEX IF NOT EXISTS idx_ipm_ip_state ON ipm_ip(state, last_seen);
            CREATE TABLE IF NOT EXISTS ipm_l2 (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mac TEXT NOT NULL,
                vlan TEXT NOT NULL DEFAULT '',
                device_ip TEXT NOT NULL,
                device_name TEXT,
                port TEXT NOT NULL,
                edge INTEGER NOT NULL DEFAULT 0,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                state TEXT NOT NULL,
                ended TEXT,
                src_type TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_ipm_l2_key ON ipm_l2(mac, device_ip, port, vlan, state);
            CREATE INDEX IF NOT EXISTS idx_ipm_l2_state ON ipm_l2(state, last_seen);
            CREATE TABLE IF NOT EXISTS ipm_mac (
                mac TEXT PRIMARY KEY,
                first_seen TEXT,
                last_seen TEXT,
                ip TEXT,
                vrf TEXT,
                ip_state TEXT,
                unknown_since TEXT,
                device TEXT,
                port TEXT,
                vlan TEXT,
                vendor TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_ipm_mac_state ON ipm_mac(ip_state);
            CREATE TABLE IF NOT EXISTS ipm_local (
                device TEXT NOT NULL,
                mac TEXT NOT NULL,
                updated TEXT,
                PRIMARY KEY (device, mac)
            );
            CREATE TABLE IF NOT EXISTS ipm_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                type TEXT NOT NULL,
                vrf TEXT, ip TEXT, mac TEXT, old_mac TEXT,
                device TEXT, port TEXT, vlan TEXT,
                source TEXT, detail TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_ipm_events_ts ON ipm_events(ts);
            CREATE INDEX IF NOT EXISTS idx_ipm_events_ip ON ipm_events(ip);
            CREATE TABLE IF NOT EXISTS ipm_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                started TEXT, finished TEXT,
                collector TEXT, role TEXT, status TEXT,
                entries INTEGER, error TEXT, output TEXT, duration REAL
            );
            CREATE INDEX IF NOT EXISTS idx_ipm_runs_col ON ipm_runs(collector);
            """
        )
        l2cols = [r[1] for r in conn.execute("PRAGMA table_info(ipm_l2)").fetchall()]
        if "transit" not in l2cols:  # port leading to another switch whose MAC table is collected
            conn.execute("ALTER TABLE ipm_l2 ADD COLUMN transit INTEGER NOT NULL DEFAULT 0")
        ccols = [r[1] for r in conn.execute("PRAGMA table_info(ipm_collectors)").fetchall()]
        if "auto_roles" not in ccols:  # roles chosen automatically (re-evaluated until an administrator sets them)
            conn.execute("ALTER TABLE ipm_collectors ADD COLUMN auto_roles INTEGER NOT NULL DEFAULT 0")
            conn.execute("ALTER TABLE ipm_collectors ADD COLUMN sync_note TEXT")
        if "out_l3" not in ccols:  # full transcript of the last pass, per role (older passes: data in the tables)
            conn.execute("ALTER TABLE ipm_collectors ADD COLUMN out_l3 TEXT")
            conn.execute("ALTER TABLE ipm_collectors ADD COLUMN out_l2 TEXT")
            conn.execute("UPDATE ipm_runs SET output=NULL")
        icols = [r[1] for r in conn.execute("PRAGMA table_info(ipm_ip)").fetchall()]
        if "ap" not in icols:  # v19.7.5: binding read in the ARP cache of a UniFi access point
            conn.execute("ALTER TABLE ipm_ip ADD COLUMN ap INTEGER NOT NULL DEFAULT 0")
        mcols = [r[1] for r in conn.execute("PRAGMA table_info(ipm_mac)").fetchall()]
        for col, typ in (("loc_reason", "TEXT"), ("port_macs", "INTEGER"), ("sightings", "INTEGER"), ("loc_seen", "TEXT"),
                         ("via_ap", "TEXT")):
            if col not in mcols:
                conn.execute("ALTER TABLE ipm_mac ADD COLUMN %s %s" % (col, typ))


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ---------------------------------------------------------------------------
# Settings (Settings page, stored in the settings table)
# ---------------------------------------------------------------------------
DEFAULT_SETTINGS = {
    "link_librenms": "1",      # device name = link to the device in LibreNMS
    "librenms_web_url": "",    # empty = http://<host used to reach NetCmd>/
    "link_telnet": "1",        # telnet:// link right of the IP
    "link_ssh": "1",           # ssh:// link right of the IP
    "show_groups": "1",        # group (tag) badges in the device list
    "logo_ext": "",            # uploaded logo extension, empty = built-in logo
    "logo_ver": "0",           # changes on each upload (browser cache)
    "vrf_cmd": "show vrf brief",  # MAC Trace, IP lookup: command listing the VRFs
    "vrf_field": "Name",          # column of that command holding the VRF name
    "mac_limit": "100",           # MAC Trace: max MAC addresses per search (more = refine the prefix)
    # IP-MAC history (v19)
    "ipm_interval_l3": "60",      # minutes between two ARP collections of an L3 collector
    "ipm_interval_l2": "60",      # minutes between two MAC table collections of an L2 collector
    "ipm_grace_l3": "240",        # minutes without an IP-MAC binding before 'absent' (at least 2 passes)
    "ipm_grace_l2": "120",        # minutes without a MAC on a port before 'absent' (at least 2 passes)
    "ipm_fresh": "0",             # Trace: database answer is up to date below this age (0 = interval)
    "ipm_retention": "365",       # days of closed history kept
    "sl_keep_0": "40",            # syslog retention in days per severity (0 emerg ... 7 debug)
    "sl_keep_1": "40",
    "sl_keep_2": "40",
    "sl_keep_3": "40",
    "sl_keep_4": "40",
    "sl_keep_5": "20",
    "sl_keep_6": "5",
    "sl_keep_7": "1",
    "sl_max_disk_pct": "25",      # syslog store limited to this share of the disk
    "sl_export_threshold": "10000",  # exports above this number of lines run in the background
    "sl_export_keep_days": "7",
    "mail_provider": "m365",      # m365 | smtp | gmail
    "smtp_host": "",
    "smtp_port": "587",
    "smtp_security": "starttls",  # starttls | ssl | none
    "smtp_user": "",
    "smtp_pass": "",              # encrypted with cred.key
    "smtp_from": "",
    "gmail_user": "",
    "gmail_pass": "",             # app password, encrypted with cred.key
    "m365_tenant": "",            # Microsoft 365 connector (Graph sendMail, application permission Mail.Send)
    "m365_client": "",
    "m365_sender": "",
    "m365_auth": "secret",        # secret | cert
    "m365_secret": "",            # encrypted with cred.key
    "m365_cert": "",              # public certificate (PEM)
    "m365_key": "",               # private key (PEM), encrypted with cred.key
    "notify_token": "",           # SHA-256 of the /api/notify token
    "notify_token_enc": "",       # same token, encrypted with cred.key (shown to admins on the Mail page)
    "notify_to": "",              # default recipients of the LibreNMS alerts
    "notify_prefix": "[LibreNMS]",
    "mail_log_days": "90",
    "ipm_uplink_macs": "10",      # a port with at least this many MACs is a probable uplink (even without CDP / LLDP)
    "ipm_keep_access": "7",       # days an absent access-port location is kept while only probable uplinks see the MAC
    "ipm_ap_ip_hours": "8",       # hours after which an older IP of a MAC read in UniFi AP ARP caches ends (newest IP kept)
    "ipm_lnms_import": "1",       # import the ARP / FDB data known by LibreNMS
    "ipm_arp_cmd": "show ip arp",
    "ipm_arp_vrf_cmd": "show ip arp vrf {vrf}",
    "ipm_mac_cmd": "show mac address-table",
    "ipm_vrf_fallback": "show ip vrf brief",
    "ipm_detect_hours": "24",     # VRF list refresh
    "ipm_nbr_hours": "24",        # CDP / LLDP neighbor ports refresh
    "ipm_auto_cisco": "1",        # new LibreNMS devices of the OS filter become collectors automatically
    "ipm_auto_pfsense": "1",      # new pfSense devices become L3 collectors automatically
    "ipm_sync_minutes": "15",     # comparison of the collectors with the LibreNMS device list
    "ipm_ignored": "[]",          # LibreNMS device ids removed by an administrator: never added back automatically
    "ipm_sync_last": "",
    "ipm_refresh_req": "", "ipm_refresh_done": "", "ipm_lnms_last": "", "ipm_lnms_ok": "",
    "ipm_lnms_error": "", "ipm_lnms_count": "", "ipm_last_purge": "", "ipm_sync_error": "",
}

LOGO_TYPES = {
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "gif": "image/gif",
    "webp": "image/webp",
    "ico": "image/x-icon",
    "svg": "image/svg+xml",
}
LOGO_MAX_BYTES = 512 * 1024

DEFAULT_LOGO_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
    '<rect width="64" height="64" rx="12" fill="#1f5fbf"/>'
    '<path d="M14 20l14 12-14 12" fill="none" stroke="#fff" stroke-width="6" stroke-linecap="round" stroke-linejoin="round"/>'
    '<path d="M32 46h18" stroke="#fff" stroke-width="6" stroke-linecap="round"/></svg>'
)


def get_settings():
    st = dict(DEFAULT_SETTINGS)
    try:
        with db() as conn:
            for r in conn.execute("SELECT k, v FROM settings").fetchall():
                st[r["k"]] = r["v"]
    except sqlite3.Error:
        pass
    return st


def save_settings(values):
    with db_lock, db() as conn:
        for k, v in values.items():
            conn.execute("INSERT INTO settings(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(v)))


def logo_path(ext):
    return os.path.join(os.path.dirname(DB_PATH), "logo." + ext)


def get_scripts():
    with db() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM scripts ORDER BY name COLLATE NOCASE").fetchall()]


def clean_body(text):
    return "\n".join(l.rstrip() for l in (text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")).strip("\n")


def free_script_name(conn, name, exclude_id=None):
    """name if unused, otherwise 'name (2)', 'name (3)', ... (case-insensitive)."""
    def used(n):
        row = conn.execute("SELECT id FROM scripts WHERE name=? COLLATE NOCASE", (n,)).fetchone()
        return row is not None and row["id"] != exclude_id
    if not used(name):
        return name
    base = re.sub(r"\s\(\d+\)$", "", name)
    i = 2
    while used("%s (%d)" % (base, i)):
        i += 1
    return "%s (%d)" % (base, i)


def save_script(name, body, script_id=None, description=None, dedup=False):
    """
    Create (script_id None) or update a script. Return (error, saved name).
    dedup=True (Save and Run): an existing name gets an index, 'name (2)'.
    """
    name = " ".join((name or "").split())
    if not name:
        return "Script name required.", ""
    if len(name) > 80:
        return "Script name too long (80 characters max).", ""
    description = (description or "").strip()[:2000]
    with db_lock, db() as conn:
        if dedup:
            name = free_script_name(conn, name)
        other = conn.execute("SELECT id FROM scripts WHERE name=? COLLATE NOCASE", (name,)).fetchone()
        if other and other["id"] != script_id:
            return "A script is already named '%s'." % name, ""
        if script_id is None:
            conn.execute("INSERT INTO scripts(name, body, description, created, updated) VALUES(?,?,?,?,?)",
                         (name, body, description, now(), now()))
        else:
            conn.execute("UPDATE scripts SET name=?, body=?, description=?, updated=? WHERE id=?",
                         (name, body, description, now(), script_id))
    return "", name


def librenms_web_url(st):
    url = (st.get("librenms_web_url") or "").strip()
    if not url:
        url = "http://" + request.host.split(":")[0] + "/"
    return url.rstrip("/") + "/"


# ---------------------------------------------------------------------------
# LibreNMS device list
# ---------------------------------------------------------------------------
def get_devices(force=False):
    if not force and time.time() - _cache["time"] < CACHE_SECONDS and _cache["devices"]:
        return _cache["devices"], _cache["error"]
    try:
        r = requests.get(
            LIBRENMS_URL + "/api/v0/devices",
            headers={"X-Auth-Token": LIBRENMS_TOKEN},
            timeout=15,
        )
        r.raise_for_status()
        items = r.json().get("devices", [])
        devices = []
        for d in items:
            _OS_BY_IP[d.get("ip") or d.get("hostname")] = d.get("os", "")
            if OS_FILTER and d.get("os") not in OS_FILTER:
                continue
            if str(d.get("disabled", 0)) == "1":
                continue
            ip = d.get("ip") or d.get("hostname")
            devices.append(
                {
                    "id": str(d.get("device_id", "")),
                    "ip": ip,
                    "name": d.get("sysName") or d.get("hostname") or ip,
                    "os": d.get("os", ""),
                    "hardware": d.get("hardware") or "",
                    "up": str(d.get("status", 0)) == "1",
                }
            )
        devices.sort(key=lambda x: (x["name"] or "").lower())
        groups, gerr = get_groups()
        for dev in devices:
            dev["groups"] = [gr["name"] for gr in groups if dev["id"] in gr["ids"]]
        _cache.update(time=time.time(), devices=devices, error=gerr,
                      groups=[g["name"] for g in groups])
    except Exception as exc:  # keep last known list on error
        _cache["error"] = "LibreNMS API error: %s" % exc
    return _cache["devices"], _cache["error"]


def get_groups():
    """LibreNMS device groups (used as tags): [{name, ids:set(device_id)}]."""
    headers = {"X-Auth-Token": LIBRENMS_TOKEN}
    groups = []
    try:
        r = requests.get(LIBRENMS_URL + "/api/v0/devicegroups", headers=headers, timeout=15)
        if r.status_code == 404:  # no group defined yet
            return [], ""
        r.raise_for_status()
        for grp in r.json().get("groups", []):
            name = grp.get("name")
            if not name:
                continue
            r2 = requests.get(LIBRENMS_URL + "/api/v0/devicegroups/" + quote(name, safe=""),
                              headers=headers, timeout=15)
            ids = set()
            if r2.status_code == 200:
                ids = {str(x.get("device_id")) for x in r2.json().get("devices", [])}
            groups.append({"name": name, "ids": ids})
        groups.sort(key=lambda x: x["name"].lower())
        return groups, ""
    except Exception as exc:
        return groups, "LibreNMS device groups error: %s" % exc


# ---------------------------------------------------------------------------
# Device execution
# ---------------------------------------------------------------------------
def _connect(ip, user, password, proto, port=None, family="ios"):
    extra = {"port": int(port)} if port and proto == "ssh" else {}
    common = dict(host=ip, username=user, password=password, timeout=CONN_TIMEOUT, auth_timeout=CONN_TIMEOUT,
                  banner_timeout=CONN_TIMEOUT, fast_cli=False, **extra)
    if family == "smb":
        cls = C1300SSH if proto == "ssh" else C1300Telnet
        conn = cls(device_type="cisco_s200" if proto == "ssh" else "cisco_s200_telnet", **common)
    elif family == "routeros":
        conn = ConnectHandler(device_type="mikrotik_routeros", **common)
    else:
        conn = ConnectHandler(device_type="cisco_ios" if proto == "ssh" else "cisco_ios_telnet", **common)
    conn.nc_family = family
    return conn


PROMPT_END_RE = r"[>#:]\s*$"


def enter_enable(conn, auth, transcript):
    """
    Prompt ending:
      '#'  -> already privileged, nothing to do
      '>'  -> enable mode unchecked: stay in user mode
              enable mode checked  : send 'enable'
                 reply ending ':' -> send enable password (or login password if empty)
                 final prompt must end with '#', otherwise 'enable failed'
    Return an error string, or "" when commands may be sent.
    """
    if getattr(conn, "nc_family", "ios") == "routeros":
        return ""  # RouterOS: no enable mode, the account rights apply
    prompt = conn.find_prompt().strip()
    if prompt.endswith("#"):
        return ""
    if not prompt.endswith(">"):
        return "Unexpected prompt after login: %s" % prompt
    if not auth["enable_mode"]:
        return ""
    conn.write_channel("enable" + conn.RETURN)
    out = conn.read_until_pattern(pattern=PROMPT_END_RE, read_timeout=CONN_TIMEOUT)
    transcript.append(prompt + "enable")
    if out.rstrip().endswith(":"):
        secret = auth["enable_password"] or auth["password"]
        conn.write_channel(secret + conn.RETURN)
        out = conn.read_until_pattern(pattern=r"[>#]\s*$", read_timeout=CONN_TIMEOUT)
        transcript.append("Password: ********")
    final = conn.find_prompt().strip()
    if not final.endswith("#"):
        detail = " ".join(l.strip() for l in out.splitlines() if l.strip().startswith("%"))
        return "Enable failed" + (": " + detail if detail else "")
    return ""


def device_only_prompt_re(conn):
    """Regex of the device prompt only (no confirmation question)."""
    base = (getattr(conn, "base_prompt", "") or "").strip()
    if not base:
        return r"[>#]\s*$"
    return re.escape(base[:16]) + r"[^\r\n]*[>#]\s*$"


def device_prompt_re(conn):
    """
    Regex matching any prompt of the connected device at the end of the output:
    HOST>  HOST#  HOST(config)#  HOST(config-ext-nacl)#  ...
    Cisco IOS may truncate long hostnames in config mode: only the first 16 characters
    of the base prompt are required.
    """
    prompt = device_only_prompt_re(conn)
    # confirmation questions also end a command; an empty line in the command list
    # (sent as a single carriage return) answers them with the default value
    return "(?:" + prompt + ")|(?:" + CONFIRM_RE + ")"


# Cisco confirmation questions, at the very end of the output:
#   "Do you want to continue? [confirm]"        "Proceed with reload? [confirm]"
#   "... [yes/no]:"                              "Destination filename [startup-config]?"
#   "Delete filename [x]? " / "Erase ...? [confirm]" / "Are you sure? [y/n]"
CONFIRM_RE = (
    r"(?i:\[confirm\]\s*$"
    r"|\[yes/no\]\s*:?\s*$"
    r"|\?\s*\[[^\]\r\n]{1,40}\]\s*:?\s*$"
    r"|\[[^\]\r\n]{0,80}\]\?\s*$)"
)


def run_on_device(ip, auth, commands, protocol):
    """Return dict(status, error, protocol_used, output)."""
    conn, proto_used, last_error = _connect_any(ip, auth, protocol)
    if conn is None:
        return {"status": "conn_error", "error": last_error, "protocol_used": proto_used, "output": ""}

    status, error = "ok", ""
    parts = []
    try:
        try:
            err = enter_enable(conn, auth, parts)
        except ReadTimeout:
            err = "Enable failed: no prompt received"
        if err:
            return {"status": "conn_error", "error": err, "protocol_used": proto_used, "output": "\n".join(parts)}
        prompt = conn.find_prompt()
        prompt_re = device_prompt_re(conn)
        prompt_only_re = device_only_prompt_re(conn)
        for cmd in commands:
            if cmd.startswith(MS_WAIT_MARK):
                secs = int(cmd[len(MS_WAIT_MARK):] or 0)
                parts.append("%s{Wait %d}" % (prompt, secs))
                time.sleep(secs)
                continue
            try:
                # expect any prompt of this device (exec, config, config-xxx), not only the
                # prompt seen before the command: 'conf t', 'interface ...', 'end' change it
                out = conn.send_command(cmd, expect_string=prompt_re, read_timeout=CMD_TIMEOUT,
                                        strip_prompt=False, strip_command=False)
            except ReadTimeout:
                out = "!!! no prompt received within %ss" % CMD_TIMEOUT
                if status == "ok":
                    status, error = "cmd_error", "Timeout on: " + cmd
            echoed = out.lstrip().startswith(cmd.strip()) if cmd.strip() else False
            parts.append("%s%s" % (prompt, out.lstrip()) if echoed else "%s%s\n%s" % (prompt, cmd, out))
            if status in ("ok", "potential_error") and any(m in out for m in ERR_MARKERS):
                status, error = "cmd_error", "Rejected: " + cmd
            elif status in ("ok", "potential_error"):
                # any other line starting with '%' is reported as a potential error
                msgs = [l.strip() for l in out.splitlines() if l.lstrip().startswith("%")]
                if msgs:
                    item = "%s: %s" % (cmd.strip(), " | ".join(msgs))
                    if status == "ok":
                        status, error = "potential_error", "Potential error on " + item
                    else:
                        error = (error + " / " + item)[:1000]
            # next prompt taken from the end of the output: find_prompt() would send
            # an Enter and silently answer a pending "[confirm]" question
            tail = out.rstrip("\r\n").splitlines()[-1] if out.strip() else ""
            if re.search(prompt_only_re, tail):
                prompt = tail.strip()
            elif re.search(CONFIRM_RE, tail):
                prompt = ""
    except Exception as exc:
        status, error = "conn_error", "Session error: %s" % exc
    finally:
        try:
            conn.disconnect()
        except Exception:
            pass
    return {"status": status, "error": error, "protocol_used": proto_used, "output": "\n".join(parts)}


def worker(result_id, ip, auth, commands, protocol):
    t0 = time.time()
    with db_lock, db() as conn:
        conn.execute("UPDATE results SET status='running', started=? WHERE id=?", (now(), result_id))
    try:
        res = run_on_device(ip, auth, commands, protocol)
    except Exception as exc:
        res = {"status": "conn_error", "error": "Internal error: %s" % exc, "protocol_used": "", "output": ""}
    with db_lock, db() as conn:
        conn.execute(
            "UPDATE results SET status=?, error=?, protocol_used=?, output=?, duration=? WHERE id=?",
            (res["status"], res["error"], res["protocol_used"], res["output"], round(time.time() - t0, 1), result_id),
        )


def run_job(run_id, jobs, auth, commands, protocol):
    futures = [executor.submit(worker, rid, ip, auth, commands, protocol) for rid, ip in jobs]
    for f in futures:
        f.result()
    with db_lock, db() as conn:
        conn.execute("UPDATE runs SET finished=?, status='done' WHERE id=?", (now(), run_id))



# ---------------------------------------------------------------------------
# Multi Scripting (v19.7): one script, several switches.
#   {Conn name|ip}      sequential block (each block is its own stage, in script order)
#   {3Conn name|ip}     stage 3: the blocks of a stage run in parallel, stages in ascending order
#   {Wait 30}           pause (inside a block: in the session; at the end of a block: after it)
#   {Set vlan=20}       variable, used as {vlan} in commands and targets; asked before each run
# ---------------------------------------------------------------------------
MS_CONN_RE = re.compile(r"^\{\s*(\d*)\s*conn\s+(.+?)\s*\}$", re.I)
MS_WAIT_RE = re.compile(r"^\{\s*wait\s+(\d+)\s*\}$", re.I)
MS_SET_RE = re.compile(r"^\{\s*set\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*\}$", re.I)
MS_VAR_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
MS_WAIT_MARK = "\x00WAIT "
SL_LAST_N = 300        # Syslog > Last Messages: rows shown
SL_LAST_DAYS = 60      # ... look back when no start date is given
SL_PROG_DAYS = 2       # ... days scanned for the Program filter list
MS_MAX_BLOCKS = 200
MS_MAX_WAIT = 3600
MS_CANCEL_SECONDS = 5


def ms_is_multi(text):
    return any(MS_CONN_RE.match(l.strip()) for l in (text or "").splitlines())


def ms_variables(text):
    """Ordered {name_lower: (name, default)} of the {Set ...} lines."""
    out = {}
    for l in (text or "").splitlines():
        m = MS_SET_RE.match(l.strip())
        if m:
            out[m.group(1).lower()] = (m.group(1), m.group(2))
    return out


def ms_resolve(target, devices):
    """Target (name or IP) -> (ip, name, error). devices: [{ip, name, display}]."""
    t = target.strip()
    try:
        ipaddress.ip_address(t)
        d = next((d for d in devices if d["ip"] == t), None)
        return t, (d["name"] if d else t), ""
    except ValueError:
        pass
    tl = t.lower()
    hits = {d["ip"]: d for d in devices
            if tl in ((d.get("name") or "").lower(), (d.get("display") or "").lower(), (d.get("hostname") or "").lower())}
    if not hits:
        return "", t, "unknown device '%s'" % t
    if len(hits) > 1:
        return "", t, "'%s' matches several devices (%s): use the IP address" % (t, ", ".join(sorted(hits)))
    d = next(iter(hits.values()))
    return d["ip"], d.get("display") or d["name"], ""


def ms_parse(text, values, devices):
    """Script -> (stages, variables, errors). stages: [(stage_no, [block])];
    block: {ip, name, target, commands, wait_after, line}."""
    errors = []
    variables = ms_variables(text)
    vals = {}
    for k, (name, default) in variables.items():
        v = (values or {}).get(name, (values or {}).get(k))
        v = default if v is None else v
        if str(v).strip() == "":
            errors.append("variable {%s} has no value" % name)
        vals[k] = str(v)

    def subst(line):
        return MS_VAR_RE.sub(lambda m: vals[m.group(1).lower()] if m.group(1).lower() in vals else m.group(0), line)

    blocks, cur, numbered, plain = [], None, False, False
    for n, raw in enumerate((text or "").splitlines(), 1):
        line = raw.rstrip()
        st = line.strip()
        if MS_SET_RE.match(st):
            continue
        m = MS_CONN_RE.match(st)
        if m:
            if m.group(1):
                numbered = True
            else:
                plain = True
            target = subst(m.group(2))
            ip, name, err = ms_resolve(target, devices)
            if err:
                errors.append("line %d: %s" % (n, err))
            cur = {"stage": int(m.group(1)) if m.group(1) else None, "target": target, "ip": ip, "name": name,
                   "commands": [], "wait_after": 0, "line": n}
            blocks.append(cur)
            continue
        w = MS_WAIT_RE.match(st)
        if cur is None:
            if st:
                errors.append("line %d: command before the first {Conn ...}" % n)
            continue
        if w:
            secs = int(w.group(1))
            if secs > MS_MAX_WAIT:
                errors.append("line %d: {Wait} limited to %d seconds" % (n, MS_MAX_WAIT))
                secs = MS_MAX_WAIT
            cur["commands"].append(MS_WAIT_MARK + str(secs))
            continue
        cur["commands"].append(subst(line) if st else "")
    if numbered and plain:
        errors.append("{Conn} and {xConn} cannot be mixed in one script")
    if not blocks:
        errors.append("no {Conn ...} line")
    if len(blocks) > MS_MAX_BLOCKS:
        errors.append("more than %d blocks" % MS_MAX_BLOCKS)
    for i, b in enumerate(blocks, 1):
        c = b["commands"]
        while c and c[0] == "":
            c.pop(0)
        while c and (c[-1] == "" or c[-1].startswith(MS_WAIT_MARK)):
            last = c.pop()
            if last.startswith(MS_WAIT_MARK):
                b["wait_after"] += int(last[len(MS_WAIT_MARK):])
        if not c and not b["wait_after"]:
            errors.append("line %d: block without command" % b["line"])
        if b["stage"] is None:
            b["stage"] = i
    stages = {}
    for b in blocks:
        b["shown"] = "\n".join(("{Wait %s}" % c[len(MS_WAIT_MARK):]) if c.startswith(MS_WAIT_MARK) else c for c in b["commands"])
        stages.setdefault(b["stage"], []).append(b)
    for no, bl in stages.items():
        ips = [b["ip"] for b in bl if b["ip"]]
        dup = sorted({ip for ip in ips if ips.count(ip) > 1})
        if dup:
            errors.append("stage %d: same device twice (%s)" % (no, ", ".join(dup)))
    return sorted(stages.items()), [(name, vals.get(k, "")) for k, (name, _d) in variables.items()], errors


def ms_devices():
    """Devices NetCmd can target: the device list (OS filter) plus every LibreNMS device, with display names."""
    out, seen = [], set()
    try:
        devs, _err = get_devices()
    except Exception:
        devs = []
    disp = {}
    try:
        with lnms_db() as c, c.cursor() as cur:
            cur.execute("SELECT hostname, sysName, display FROM devices")
            for r in cur.fetchall():
                disp[r["hostname"]] = (r.get("display") or "", r.get("sysName") or "")
    except Exception:
        pass
    for d in devs:
        if d["ip"] in seen:
            continue
        seen.add(d["ip"])
        dd = disp.get(d["ip"], ("", ""))
        out.append({"ip": d["ip"], "name": d.get("name") or d["ip"], "display": dd[0], "hostname": d["ip"],
                    "os": d.get("os", "")})
    return out


def ms_run_job(run_id, stages, auth, protocol):
    """Stages in order; blocks of a stage in parallel; after a stage with an error, 5 s to cancel."""
    def cancelled():
        with db() as c:
            r = c.execute("SELECT status FROM runs WHERE id=?", (run_id,)).fetchone()
        return r is not None and r["status"] == "cancelling"

    def set_data(d):
        with db_lock, db() as c:
            c.execute("UPDATE runs SET data=? WHERE id=?", (json.dumps(d), run_id))

    def block_worker(b):
        worker(b["rid"], b["ip"], auth, b["commands"], protocol)
        if b["wait_after"]:
            time.sleep(b["wait_after"])

    stop = False
    for idx, (no, blocks) in enumerate(stages):
        if stop or cancelled():
            stop = True
            with db_lock, db() as c:
                for b in blocks:
                    c.execute("UPDATE results SET status='cancelled', error='not run (script cancelled)' WHERE id=?", (b["rid"],))
            continue
        set_data({"stage": no, "pause_until": 0})
        for f in [executor.submit(block_worker, b) for b in blocks]:
            f.result()
        with db() as c:
            bad = c.execute("SELECT COUNT(*) FROM results WHERE id IN (%s) AND status IN ('cmd_error','conn_error')"
                            % ",".join(str(b["rid"]) for b in blocks)).fetchone()[0]
        if bad and idx < len(stages) - 1:
            until = time.time() + MS_CANCEL_SECONDS
            set_data({"stage": no, "pause_until": until, "errors": bad})
            while time.time() < until:
                if cancelled():
                    stop = True
                    break
                time.sleep(0.3)
            set_data({"stage": no, "pause_until": 0})
    with db_lock, db() as c:
        c.execute("UPDATE runs SET finished=?, status=? WHERE id=?", (now(), "cancelled" if stop else "done", run_id))


# ---------------------------------------------------------------------------
# MAC trace (port of CiscoMacTrace, Walyu PTE LTD, Apache-2.0)
#   For each start switch, in order, until the MAC is located:
#     show mac address-table address <mac>  -> interface + VLAN
#     interface (or one of its Port-channel members) is a trunk with a CDP
#     neighbor -> connect to the neighbor management IP (next hop)
#     otherwise -> final port: MAC table of the port + LLDP neighbor line
# ---------------------------------------------------------------------------
TRACE_MAX_HOPS = 30

# interface prefix (lowercase, as written by IOS / IOS-XE in long or short form) -> short form
_IF_PREFIX = [
    (("twentyfivegige", "twentyfivegigabitethernet", "twe"), "Twe"),
    (("twogigabitethernet", "two", "tw"), "Tw"),
    (("tengigabitethernet", "tengige", "ten", "te"), "Te"),
    (("fivegigabitethernet", "fivegige", "fiv", "fi"), "Fi"),
    (("fortygigabitethernet", "fortygige", "for", "fo"), "Fo"),
    (("hundredgigabitethernet", "hundredgige", "hun", "hu"), "Hu"),
    (("appgigabitethernet", "app", "ap"), "Ap"),
    (("gigabitethernet", "gige", "gig", "gi"), "Gi"),
    (("fastethernet", "fas", "fa"), "Fa"),
    (("port-channel", "port", "po"), "Po"),
    (("ethernet", "eth", "et"), "Et"),
]
ROS_IF_PREFIXES = ("ether", "sfp", "sfpplus", "qsfpplus", "combo", "wlan", "bridge", "bond")
IF_TOKEN_RE = re.compile(r"\b([A-Za-z][A-Za-z\-]*)\s?(\d+(?:/\d+)*(?:\.\d+)?)\b")


class TraceError(Exception):
    pass


def normalize_mac(mac):
    """Any common MAC format -> xxxx.xxxx.xxxx, or None."""
    cleaned = re.sub(r"[^0-9a-f]", "", (mac or "").strip().lower())
    if len(cleaned) != 12:
        return None
    return "%s.%s.%s" % (cleaned[0:4], cleaned[4:8], cleaned[8:12])


def if_key(name):
    """Interface name -> short canonical form: 'GigabitEthernet1/0/5', 'Gig 1/0/5', 'Gi1/0/5' -> 'Gi1/0/5'."""
    m = re.match(r"^\s*([A-Za-z][A-Za-z\-]*)\s*(\d+(?:/\d+)*(?:\.\d+)?)\s*$", name or "")
    if not m:
        return (name or "").strip()
    prefix, num = m.group(1).lower(), m.group(2)
    if prefix in ROS_IF_PREFIXES:
        return (name or "").strip()
    for names, short in _IF_PREFIX:
        if prefix in names:
            return short + num
    return m.group(1)[:1].upper() + m.group(1)[1:2].lower() + num


def if_tokens(line):
    """Canonical names of every interface-looking token of a line."""
    return [if_key(a + b) for a, b in IF_TOKEN_RE.findall(line)]


def parse_mac_table(output, mac):
    """'show mac address-table address <mac>' -> (interface, vlan, line, count) or (None, None, None, 0)."""
    found = []
    for ln in output.splitlines():
        s = ln.strip()
        if mac in s.lower() and re.search(r"\b(dynamic|static)\b", s, re.IGNORECASE):
            found.append(s)
    if not found:
        return None, None, None, 0
    s = found[0]
    m_vlan = re.match(r"^\*?\s*(\d+)\s+", s)
    return if_key(s.split()[-1]), (m_vlan.group(1) if m_vlan else ""), s, len(found)


def parse_cdp_detail(output):
    """'show cdp neighbors detail' -> {local interface: {ip, device, platform, capabilities}}."""
    neighbors = {}
    for b in re.split(r"\n\s*-{10,}\s*\n", "\n" + output + "\n"):
        m_int = re.search(r"Interface:\s*([^,\r\n]+),", b, re.IGNORECASE)
        if not m_int:
            continue
        mgmt = re.findall(r"Management address\(es\):\s*(?:\n\s*)*IP address:\s*(\d+\.\d+\.\d+\.\d+)", b, re.IGNORECASE)
        entry = re.findall(r"Entry address\(es\):\s*(?:\n\s*)*IP address:\s*(\d+\.\d+\.\d+\.\d+)", b, re.IGNORECASE)
        ip = mgmt[-1] if mgmt else (entry[0] if entry else "")
        if not ip:  # Cisco SMB / C1300: 'Addresses:' then 'IP a.b.c.d'
            smb = re.findall(r"^\s*IP\s+(\d+\.\d+\.\d+\.\d+)\s*$", b, re.MULTILINE)
            ip = next((x for x in smb if x != "0.0.0.0"), "")
        dev = re.search(r"Device[ -]ID:\s*(\S+)", b)
        sysname = re.search(r"^\s*SysName:\s*(\S+)", b, re.MULTILINE)
        if sysname and dev and re.fullmatch(r"[0-9a-fA-F]{12}", dev.group(1)):
            dev = sysname  # C1300: device ID sent as a MAC address, SysName is the name
        plat = re.search(r"Platform:\s*([^,\r\n]+)", b)
        cap = re.search(r"Capabilities:\s*([^\r\n]+)", b)
        neighbors[if_key(m_int.group(1).strip())] = {
            "ip": ip,
            "device": dev.group(1) if dev else "",
            "platform": plat.group(1).strip() if plat else "",
            "capabilities": cap.group(1).strip() if cap else "",
        }
    return neighbors


def parse_po_members(output):
    """'show interfaces Port-channelN' -> member interfaces (canonical)."""
    m = re.search(r"Members in this channel:\s*([^\r\n]+)", output, re.IGNORECASE)
    return if_tokens(m.group(1)) if m else []


def filter_lldp(output, intf):
    """Header + lines of 'show lldp neighbors' whose local interface is intf."""
    header, data, header_done = [], [], False
    for ln in output.splitlines():
        if not ln.strip():
            continue
        if not header_done:
            header.append(ln)
            if re.search(r"Local\s+Intf|Local\s+Interface", ln, re.IGNORECASE):
                header_done = True
            continue
        if intf in if_tokens(ln):
            data.append(ln)
    if data and header_done:
        return "\n".join(header + data)
    return "(no LLDP neighbor on %s in 'show lldp neighbors')" % intf


def _show(conn, cmd, prompt, transcript):
    """Send a show command, keep it in the transcript, return the output."""
    try:
        out = conn.send_command(cmd, expect_string=device_only_prompt_re(conn), read_timeout=CMD_TIMEOUT)
    except ReadTimeout:
        transcript.append("%s%s\n!!! no prompt received within %ss" % (prompt, cmd, CMD_TIMEOUT))
        raise TraceError("Timeout on: " + cmd)
    transcript.append("%s%s\n%s" % (prompt, cmd, out.rstrip()))
    return out


def _show_mac(conn, args, prompt, transcript):
    """'show mac address-table ...', with the older 'show mac-address-table ...' syntax as fallback."""
    out = _show(conn, "show mac address-table " + args, prompt, transcript)
    if any(m in out for m in ERR_MARKERS):
        out = _show(conn, "show mac-address-table " + args, prompt, transcript)
    return out


def device_name(conn):
    """
    Hostname from the full exec prompt. Netmiko's cisco_ios base_prompt is cut to
    16 characters (IOS abbreviates the prompt in config mode), so it is not used here.
    """
    try:
        name = re.sub(r"[>#]\s*$", "", conn.find_prompt().strip())
        m = re.match(r"^\[[^@\]]*@([^\]]+)\]\s*$", name)  # RouterOS: [user@identity] >
        if m:
            name = m.group(1).strip()
    except Exception:
        name = ""
    return name or (getattr(conn, "base_prompt", "") or "").strip()


SESSION_CLOSED_MARKERS = ("transport shut down", "saw EOF", "Authentication timeout")
CONNECT_RETRY_DELAY = 2


def _last_line(exc):
    lines = [l.strip() for l in str(exc).splitlines() if l.strip()]
    return lines[-1] if lines else type(exc).__name__


def _connect_any(ip, auth, protocol, port=None, family=None):
    """
    Connect with the run protocol rules: return (conn, proto, error).
    paramiko reports two different cases as an authentication error:
      'Authentication failed.'  -> the device refused the credentials: stop, report it
      'transport shut down or saw EOF' / 'Authentication timeout.' -> the SSH session
        was closed during login, no password was checked: retry once, then next protocol
    """
    family = family or device_family(ip)
    order = ["ssh", "telnet"] if protocol == "auto" else [protocol]
    if family == "routeros":
        order = ["ssh"]  # RouterOS over Telnet is not supported by Netmiko
    last_error = ""
    for proto in order:
        for attempt in (1, 2):
            try:
                return _connect(ip, auth["user"], auth["password"], proto, port, family), proto, ""
            except NetmikoAuthenticationException as exc:
                detail = _last_line(exc)
                if any(m in detail for m in SESSION_CLOSED_MARKERS):
                    last_error = "Session closed during login (%s): %s" % (proto, detail)
                    if attempt == 1:
                        time.sleep(CONNECT_RETRY_DELAY)
                        continue
                    break
                return None, proto, "Authentication failed (%s): %s" % (proto, detail)
            except NetmikoTimeoutException as exc:
                last_error = "Timeout / unreachable (%s): %s" % (proto, _last_line(exc))
                break
            except Exception as exc:
                last_error = "%s (%s)" % (_last_line(exc), proto)
                break
    return None, "", last_error

def _new_hop(run_id, ip, name, extra):
    with db_lock, db() as conn:
        cur = conn.execute("INSERT INTO results(run_id, ip, name, status, started, extra) VALUES(?,?,?,'running',?,?)",
                           (run_id, ip, name or ip, now(), json.dumps(extra)))
        return cur.lastrowid


def _save_hop(hop_id, res, extra, t0):
    with db_lock, db() as conn:
        conn.execute(
            "UPDATE results SET name=COALESCE(NULLIF(?, ''), name), status=?, error=?, protocol_used=?, output=?, duration=?, extra=? WHERE id=?",
            (res["name"], res["status"], res["error"], res["protocol_used"], res["output"],
             round(time.time() - t0, 1), json.dumps(extra), hop_id),
        )


VRF_NAME_RE = re.compile(r"^[A-Za-z0-9_.:\-/]{1,64}$")
ARP_LINE_RE = re.compile(r"^\s*Internet\s+(\d+\.\d+\.\d+\.\d+)\s+\S+\s+([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})\s+\S+\s*(\S*)")


def is_ipv4(value):
    try:
        ipaddress.IPv4Address((value or "").strip())
        return True
    except ValueError:
        return False


def parse_vrf_list(output, field):
    """
    VRF names from a table output ('show vrf brief', 'show ip vrf', ...): the column whose
    header is 'field' (case-insensitive); the value is the word starting in that column.
    Continuation lines (empty column) are skipped.
    """
    lines = output.splitlines()
    want = (field or "Name").strip().lower()
    for i, ln in enumerate(lines):
        pos = None
        for m in re.finditer(r"\S+", ln):
            if m.group(0).lower() == want:
                pos = m.start()
                break
        if pos is None:
            continue
        names = []
        for row in lines[i + 1:]:
            if not row.strip() or set(row.strip()) <= set("-= "):
                continue
            if len(row) <= pos or (pos > 0 and not row[pos - 1].isspace()) or row[pos].isspace():
                continue
            name = row[pos:].split()[0]
            if VRF_NAME_RE.match(name) and name not in names:
                names.append(name)
        return names
    return []


def parse_arp(output, ip):
    """'show ip arp ...' -> [(mac, interface, line)] for this IP (incomplete entries ignored)."""
    found = []
    for ln in output.splitlines():
        m = ARP_LINE_RE.match(ln)
        if m and m.group(1) == ip:
            found.append((m.group(2).lower(), m.group(3), ln.strip()))
    return found


def arp_lookup(gw_ip, auth, protocol, ip, vrf, discover, vrf_cmd, vrf_field):
    """
    ARP lookup of ip on the gateway.
      vrf given          -> show ip arp vrf <vrf> <ip>
      vrf empty+discover -> show ip arp <ip>, then the same in every VRF listed by vrf_cmd
      vrf empty          -> show ip arp <ip> (global table only)
    Return dict(status resolved|not_found|conn_error|cmd_error, error, name, protocol_used,
                output, extra{macs:[{mac, vrf, intf}], vrfs})
    """
    res = {"status": "cmd_error", "error": "", "name": "", "protocol_used": "", "output": "", "extra": {}}
    conn, proto, err = _connect_any(gw_ip, auth, protocol)
    res["protocol_used"] = proto
    if conn is None:
        res.update(status="conn_error", error=err)
        return res
    parts = []
    try:
        res["name"] = device_name(conn)
        try:
            err = enter_enable(conn, auth, parts)
        except ReadTimeout:
            err = "Enable failed: no prompt received"
        if err:
            res.update(status="conn_error", error=err)
            return res
        prompt = conn.find_prompt().strip()
        tables = []  # (vrf label, command)
        fam = getattr(conn, "nc_family", "ios")
        if fam != "ios":
            cmd = "show arp" if fam == "smb" else "/ip arp print terse without-paging"
            out = _show(conn, cmd, prompt, parts)
            rows = parse_smb_arp(out) if fam == "smb" else parse_ros_arp(out)
            macs = [{"mac": normalize_mac(a["mac"]), "vrf": "global", "intf": a["intf"]} for a in rows if a["ip"] == ip]
            res["extra"]["macs"] = macs
            distinct = sorted({m["mac"] for m in macs})
            if not macs:
                res.update(status="not_found", error="%s not in the ARP table" % ip)
            else:
                res.update(status="resolved", error="%s = %s" % (ip, ", ".join(distinct)))
            return res
        if vrf:
            tables.append((vrf, "show ip arp vrf %s %s" % (vrf, ip)))
        else:
            tables.append(("global", "show ip arp " + ip))
            if discover:
                vrfs = parse_vrf_list(_show(conn, vrf_cmd, prompt, parts), vrf_field)
                res["extra"]["vrfs"] = vrfs
                if not vrfs:
                    parts.append("--- no VRF found in column '%s' of '%s' ---" % (vrf_field, vrf_cmd))
                tables += [(v, "show ip arp vrf %s %s" % (v, ip)) for v in vrfs]
        macs = []
        for label, cmd in tables:
            out = _show(conn, cmd, prompt, parts)
            if any(m in out for m in ERR_MARKERS):
                parts.append("--- command rejected, skipped ---")
                continue
            for mac, intf, _line in parse_arp(out, ip):
                macs.append({"mac": mac, "vrf": label, "intf": intf})
        res["extra"]["macs"] = macs
        searched = ", ".join(t[0] for t in tables)
        distinct = sorted({m["mac"] for m in macs})
        if not macs:
            res.update(status="not_found", error="%s not in the ARP table (VRF=%s)" % (ip, searched))
        elif len(distinct) == 1:
            res.update(status="resolved", error="%s = %s, VRF=%s" % (
                ip, distinct[0], ", ".join(sorted({m["vrf"] for m in macs}))))
        else:
            res.update(status="resolved", error="%s has %d different MACs: %s" % (
                ip, len(distinct), ", ".join("%s VRF=%s" % (m["mac"], m["vrf"]) for m in macs)))
        return res
    except TraceError as exc:
        res.update(status="cmd_error", error=str(exc))
        return res
    except Exception as exc:
        res.update(status="conn_error", error="Session error: %s" % exc)
        return res
    finally:
        res["output"] = "\n".join(parts)
        try:
            conn.disconnect()
        except Exception:
            pass


def _finish(run_id, summary):
    with db_lock, db() as conn:
        conn.execute("UPDATE runs SET finished=?, status='done', summary=? WHERE id=?", (now(), summary, run_id))


# ---------------------------------------------------------------------------
# MAC Trace: every switch is visited once, all MAC addresses starting with the
# searched prefix (a full MAC is a 12-digit prefix) are followed together until
# their final port.
# ---------------------------------------------------------------------------
PREFIX_MAX_SWITCHES = 200
DHCP_CMDS = ("show ip dhcp binding", "show ip dhcp bindings")
MACTAB_LINE_RE = re.compile(r"\b([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})\b")
DHCP_LINE_RE = re.compile(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F.]{6,})\s+(.*?)\s+(Automatic|Manual|Static)\b", re.IGNORECASE)
LLDP_LINE_RE = re.compile(r"^(\S+)\s+(\S+)\s+\d+\s+")


def normalize_prefix(value):
    """Beginning of a MAC address in any notation -> lowercase hex (1 to 12 digits), or None."""
    v = (value or "").strip().lower()
    if not v or re.search(r"[^0-9a-f:.\-\s]", v):
        return None
    h = re.sub(r"[^0-9a-f]", "", v)
    return h if 1 <= len(h) <= 12 else None


def dotted(hexstr):
    """'00408c' -> '0040.8c' (Cisco grouping, used in '| include')."""
    return ".".join(hexstr[i:i + 4] for i in range(0, len(hexstr), 4))


def mac_hex(mac):
    return re.sub(r"[^0-9a-f]", "", mac.lower())


def parse_mac_table_prefix(output, prefix):
    """MAC table lines -> {mac: [(vlan, port)]} for the MACs starting with prefix (hex)."""
    found = {}
    for ln in output.splitlines():
        s = ln.strip()
        m = MACTAB_LINE_RE.search(s)
        if not m or not re.search(r"\b(dynamic|static)\b", s, re.IGNORECASE):
            continue
        mac = m.group(1).lower()
        if not mac_hex(mac).startswith(prefix):
            continue
        port = s.split()[-1]
        if port.upper() == "CPU":
            continue
        m_vlan = re.match(r"^\*?\s*(\d+)\s+", s)
        found.setdefault(mac, []).append((m_vlan.group(1) if m_vlan else "", if_key(port)))
    return found


def parse_trunks(output):
    """'show interfaces trunk' -> set of trunk interfaces (canonical)."""
    trunks = set()
    for ln in output.splitlines():
        tok = ln.split()
        if tok and re.match(r"^[A-Za-z][A-Za-z\-]*\d", tok[0]):
            trunks.add(if_key(tok[0]))
    return trunks


def parse_lldp_table(output):
    """'show lldp neighbors' -> {local interface: neighbor device id}."""
    table, started = {}, False
    for ln in output.splitlines():
        if re.search(r"Local\s+Intf", ln, re.IGNORECASE):
            started = True
            continue
        m = LLDP_LINE_RE.match(ln) if started else None
        if m:
            table.setdefault(if_key(m.group(2)), m.group(1))
    return table


# ---- Cisco SMB (Catalyst 1200 / 1300, CBS) and MikroTik RouterOS parsers -------------
SMB_MAC_RE = re.compile(r"^\s*(\d+)\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s+(\S+)\s+(\S+)\s*$")
SMB_ARP_RE = re.compile(r"^\s*vlan\s+(\d+)\s+(?:(\S+)\s+)?(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s+(\S+)", re.IGNORECASE)
SMB_PORT_RE = re.compile(r"^([A-Za-z]+)(\d+(?:/\d+)*)$")


def parse_smb_mac_table(output):
    """C1300 'show mac address-table' -> [{vlan, mac (12 hex), port, type}]; type 'self' = the switch itself."""
    rows = []
    for ln in output.splitlines():
        m = SMB_MAC_RE.match(ln)
        if not m:
            continue
        vlan, mac, port, typ = m.group(1), mac12(m.group(2)), m.group(3), m.group(4).lower()
        rows.append({"vlan": vlan, "mac": mac, "port": if_key(port) if port != "0" else "", "type": typ})
    return rows


def smb_expand_ports(text):
    """'gi1/0/10-12,tw1/0/17-18,te1/0/3' -> canonical names of every port."""
    ports = []
    for item in re.split(r"[,\s]+", text.strip()):
        if not item:
            continue
        m = re.match(r"^([A-Za-z]+)((?:\d+/)*)(\d+)(?:-(\d+))?$", item)
        if not m:
            continue
        lo = int(m.group(3))
        hi = int(m.group(4)) if m.group(4) else lo
        for n in range(lo, min(hi, lo + 512) + 1):
            ports.append(if_key("%s%s%d" % (m.group(1), m.group(2), n)))
    return ports


def parse_smb_vlan_tagged(output):
    """C1300 'show vlan' -> set of ports carrying at least one tagged VLAN (trunk / general ports)."""
    tagged, start, col_t, col_u = set(), False, None, None
    for ln in output.splitlines():
        if re.search(r"Tagged Ports\s+UnTagged Ports", ln):
            col_t, col_u = ln.index("Tagged Ports"), ln.index("UnTagged Ports")
            continue
        if col_t is None:
            continue
        if re.match(r"^-{3,}", ln.strip()):
            start = True
            continue
        if not start or not ln.strip():
            continue
        part = ln[col_t - 2:col_u - 1] if len(ln) > col_t - 2 else ""
        tagged.update(smb_expand_ports(part))
    return tagged


def parse_smb_lldp(output):
    """C1300 'show lldp neighbors' -> {local port: system name (or device id)}; long names wrap on the next line."""
    table, started, last = {}, False, None
    for ln in output.splitlines():
        if re.match(r"^\s*Port\s+Device ID\s+Port ID\s+System Name", ln):
            started = True
            continue
        if not started or not ln.strip() or ln.strip().startswith("-"):
            continue
        tok = ln.split()
        if SMB_PORT_RE.match(tok[0]) and len(tok) >= 3:
            rest = tok[3:]
            if rest and rest[-1].isdigit():
                rest = rest[:-1]  # TTL
            while rest and re.match(r"^[A-Za-z]{1,2},?$", rest[-1]):
                rest = rest[:-1]  # capability letters
            last = if_key(tok[0])
            table[last] = " ".join(rest) or tok[1]
        elif last and len(tok) == 1 and ln[:1].isspace():
            table[last] += tok[0]  # wrapped system name
    return table


def parse_smb_po(output):
    """C1300 'show interfaces Port-Channel' -> {Po: [member ports]} (empty channels skipped)."""
    groups = {}
    for ln in output.splitlines():
        m = re.match(r"^\s*(Po\d+)\s+(.*\S)?\s*$", ln)
        if m and m.group(2):
            members = [if_key(x) for x in re.findall(r"[A-Za-z]+\d+(?:/\d+)*", m.group(2))]
            if members:
                groups[if_key(m.group(1))] = members
    return groups


def parse_smb_arp(output):
    """C1300 'show arp' -> [{vrf, ip, mac, intf, local}]."""
    rows = []
    for ln in output.splitlines():
        m = SMB_ARP_RE.match(ln)
        if m:
            rows.append({"vrf": "", "ip": m.group(3), "mac": mac12(m.group(4)), "intf": "vlan " + m.group(1),
                         "local": m.group(5).lower() == "static" and not m.group(2)})
    return rows


def ros_items(output):
    """RouterOS 'print terse' / 'print detail' -> [(flags, {key: value})], one per numbered item."""
    items, cur = [], None
    for ln in output.splitlines():
        m = re.match(r"^\s*(\d+)\s+([A-Z ]*?)\s*(?=[a-z][a-z0-9\-]*=)", ln)
        if m:
            cur = [m.group(2).replace(" ", ""), ln[m.end():]]
            items.append(cur)
        elif cur is not None and ln.strip():
            cur[1] += " " + ln.strip()
    out = []
    for flags, body in items:
        kv = {}
        for k, v in re.findall(r'([a-z][a-z0-9\-]*)=("(?:[^"\\]|\\.)*"|\S*)', body):
            kv[k] = v[1:-1] if v.startswith('"') else v
        out.append((flags, kv))
    return out


def parse_ros_bridge_hosts(output):
    """RouterOS '/interface bridge host print terse' -> [{vlan, mac, port, type, local}]."""
    rows = []
    for flags, kv in ros_items(output):
        mac = mac12(kv.get("mac-address"))
        port = kv.get("on-interface") or kv.get("interface") or ""
        if not mac or not port:
            continue
        rows.append({"vlan": kv.get("vid", kv.get("vlan-id", "")), "mac": mac, "port": port,
                     "type": "static" if "S" in flags else "dynamic", "local": "L" in flags})
    return rows


def parse_ros_arp(output):
    """RouterOS '/ip arp print terse' -> [{vrf, ip, mac, intf, local}] (incomplete entries skipped)."""
    rows = []
    for flags, kv in ros_items(output):
        mac = mac12(kv.get("mac-address"))
        if mac and is_ipv4(kv.get("address")) and "I" not in flags:
            rows.append({"vrf": "", "ip": kv["address"], "mac": mac, "intf": kv.get("interface", ""), "local": False})
    return rows


def parse_ros_neighbors(output):
    """RouterOS '/ip neighbor print detail' -> {local port: {ip, device, platform, capabilities}}."""
    nbr = {}
    for _flags, kv in ros_items(output):
        port = (kv.get("interface") or "").split(",")[0]
        if not port:
            continue
        nbr.setdefault(port, {"ip": kv.get("address4") or (kv.get("address") if is_ipv4(kv.get("address")) else ""),
                              "device": kv.get("identity", ""), "platform": kv.get("platform", ""),
                              "capabilities": kv.get("system-caps-enabled") or kv.get("system-caps", "")})
    return nbr


def parse_ros_leases(output, prefix):
    """RouterOS '/ip dhcp-server lease print terse' -> {mac: (ip, expires)} for the MACs starting with prefix."""
    leases = {}
    for _flags, kv in ros_items(output):
        h = mac12(kv.get("mac-address"))
        if h and h.startswith(prefix) and is_ipv4(kv.get("address")):
            leases["%s.%s.%s" % (h[0:4], h[4:8], h[8:12])] = (kv["address"], kv.get("expires-after", ""))
    return leases


def neighbor_is_visitable(n):
    """CDP / LLDP / MNDP neighbor that NetCmd can visit in a trace: IP of a LibreNMS device of the OS filter."""
    ip = (n or {}).get("ip") or ""
    return bool(ip) and _OS_BY_IP.get(ip) in OS_FILTER


def _prefix_visit_other(conn, fam, res, parts, prompt, prefix, arp, dhcp):
    """prefix_visit() for Cisco SMB (C1300) and MikroTik RouterOS switches."""
    if fam == "smb":
        rows = parse_smb_mac_table(_show(conn, "show mac address-table", prompt, parts))
    else:
        rows = parse_ros_bridge_hosts(_show(conn, "/interface bridge host print terse without-paging", prompt, parts))
    table = {}
    for r in rows:
        if r["port"] and r["type"] != "self" and not r.get("local") and r["mac"].startswith(prefix):
            table.setdefault("%s.%s.%s" % (r["mac"][0:4], r["mac"][4:8], r["mac"][8:12]), []).append((r["vlan"], r["port"]))
    if table:
        if fam == "smb":
            trunks = parse_smb_vlan_tagged(_show(conn, "show vlan", prompt, parts))
            cdp = parse_cdp_detail(_show(conn, "show cdp neighbors detail", prompt, parts))
            lldp = parse_smb_lldp(_show(conn, "show lldp neighbors", prompt, parts))
            po = parse_smb_po(_show(conn, "show interfaces Port-Channel", prompt, parts))
        else:
            trunks, lldp, po = set(), {}, {}
            cdp = parse_ros_neighbors(_show(conn, "/ip neighbor print detail without-paging", prompt, parts))
            lldp = {p: n["device"] for p, n in cdp.items()}
        for mac, entries in table.items():
            vlan, port = entries[0]
            cands = po.get(port) or [port]
            d = {"vlan": vlan, "port": port, "count": len(entries), "lldp": next((lldp[c] for c in cands if c in lldp), "")}
            nb = next(((c, cdp[c]) for c in cands if c in cdp and cdp[c]["ip"]), None)
            if nb and (port in trunks or neighbor_is_visitable(nb[1])):
                d.update(kind="forward", via=nb[0], next_ip=nb[1]["ip"], next_name=nb[1]["device"])
            elif port in trunks:
                d["kind"] = "uplink"
            else:
                d["kind"] = "final"
            res["decisions"][mac] = d
    if arp:
        if fam == "smb":
            found = parse_smb_arp(_show(conn, "show arp", prompt, parts))
        else:
            found = parse_ros_arp(_show(conn, "/ip arp print terse without-paging", prompt, parts))
        for a in found:
            if a["mac"].startswith(prefix):
                res["arp"].setdefault("%s.%s.%s" % (a["mac"][0:4], a["mac"][4:8], a["mac"][8:12]), (a["ip"], "global"))
    if dhcp:
        if fam == "smb":
            out = _show(conn, "show ip dhcp binding", prompt, parts)
            if _cli_ok(out):
                res["dhcp"] = parse_dhcp_bindings(out, prefix)
        else:
            out = _show(conn, "/ip dhcp-server lease print terse without-paging", prompt, parts)
            if _cli_ok(out):
                res["dhcp"] = parse_ros_leases(out, prefix)
    n = len(res["decisions"])
    res.update(status="ok", error="%d MAC(s): %d final, %d forwarded, %d behind uplink" % (
        n, sum(1 for d in res["decisions"].values() if d["kind"] == "final"),
        sum(1 for d in res["decisions"].values() if d["kind"] == "forward"),
        sum(1 for d in res["decisions"].values() if d["kind"] == "uplink")))
    return res


def _collect_other(conn, fam, res, parts, prompt, want_l3, want_l2, st):
    """collect_cisco() for Cisco SMB (C1300) and MikroTik RouterOS. Return the index of the first L2 part."""
    det = res["detect"]
    if want_l3:
        det.update(vrf_cmd="none", vrfs=[], vrf_ts=now(), vrf_error="")
        cmd = "show arp" if fam == "smb" else "/ip arp print terse without-paging"
        out = _show(conn, cmd, prompt, parts)
        if not _cli_ok(out):
            raise TraceError("ARP command rejected: " + cmd)
        res["arp"] += parse_smb_arp(out) if fam == "smb" else parse_ros_arp(out)
    split = len(parts)
    if want_l2:
        if fam == "smb":
            out = _show(conn, "show mac address-table", prompt, parts)
            if not _cli_ok(out):
                raise TraceError("MAC table command rejected: show mac address-table")
            rows = parse_smb_mac_table(out)
            res["local"] |= {r["mac"] for r in rows if r["type"] == "self"}
            res["mac"] = [{"vlan": r["vlan"], "mac": r["mac"], "type": r["type"], "port": r["port"]}
                          for r in rows if r["type"] != "self" and r["port"]]
            res["trunks"] = sorted(parse_smb_vlan_tagged(_show(conn, "show vlan", prompt, parts)))
        else:
            out = _show(conn, "/interface bridge host print terse without-paging", prompt, parts)
            if not _cli_ok(out):
                raise TraceError("Bridge host command rejected")
            rows = parse_ros_bridge_hosts(out)
            bridges = {r["port"] for r in rows if r["local"]}
            res["local"] |= {r["mac"] for r in rows if r["local"]}
            res["mac"] = [{"vlan": r["vlan"], "mac": r["mac"], "type": r["type"], "port": r["port"]}
                          for r in rows if not r["local"] and r["port"] not in bridges]
            res["trunks"] = []
        age = ts_age_min(det.get("nbr_ts"))
        if age is None or age > 60 * ipm_settings_int(st, "ipm_nbr_hours") or "nbr" not in det:
            nbr = {}
            if fam == "smb":
                cdp_out = _show(conn, "show cdp neighbors detail", prompt, parts)
                if _cli_ok(cdp_out):
                    for p_, n in parse_cdp_detail(cdp_out).items():
                        nbr[p_] = {"ip": n["ip"], "name": n["device"], "platform": n["platform"], "caps": n["capabilities"]}
                lldp_out = _show(conn, "show lldp neighbors", prompt, parts)
                if _cli_ok(lldp_out):
                    for p_, name in parse_smb_lldp(lldp_out).items():
                        nbr.setdefault(p_, {"ip": "", "name": name, "platform": "lldp"})
                po_out = _show(conn, "show interfaces Port-Channel", prompt, parts)
                det["po"] = parse_smb_po(po_out) if _cli_ok(po_out) else {}
            else:
                n_out = _show(conn, "/ip neighbor print detail without-paging", prompt, parts)
                if _cli_ok(n_out):
                    for p_, n in parse_ros_neighbors(n_out).items():
                        nbr[p_] = {"ip": n["ip"], "name": n["device"], "platform": n["platform"], "caps": n["capabilities"]}
                det["po"] = {}
            det["nbr"], det["nbr_ports"], det["nbr_ts"] = nbr, sorted(nbr), now()
    return split


def parse_dhcp_bindings(output, prefix):
    """DHCP bindings -> {mac: (ip, lease expiration)}; client-id '01' + MAC or plain MAC."""
    leases = {}
    for ln in output.splitlines():
        m = DHCP_LINE_RE.match(ln)
        if not m:
            continue
        h = mac_hex(m.group(2))
        if len(h) == 14 and h.startswith("01"):
            h = h[2:]
        if len(h) != 12 or not h.startswith(prefix):
            continue
        mac = "%s.%s.%s" % (h[0:4], h[4:8], h[8:12])
        leases[mac] = (m.group(1), m.group(3).strip())
    return leases


def parse_arp_prefix(output, prefix):
    """'show ip arp' -> {mac: ip} for the MACs starting with prefix."""
    found = {}
    for ln in output.splitlines():
        m = ARP_LINE_RE.match(ln)
        if m and mac_hex(m.group(2)).startswith(prefix):
            found[m.group(2).lower()] = m.group(1)
    return found


def prefix_visit(ip, auth, protocol, prefix, arp, dhcp, vrf_cmd, vrf_field):
    """
    One switch of a prefix trace. Return dict:
      status ok | conn_error | cmd_error, error, name, protocol_used, output,
      decisions {mac: {kind: final|forward|uplink, vlan, port, via, next_ip, next_name, lldp, count}},
      arp {mac: (ip, vrf)}, dhcp {mac: (ip, expires)}
    """
    res = {"status": "cmd_error", "error": "", "name": "", "protocol_used": "", "output": "",
           "decisions": {}, "arp": {}, "dhcp": {}}
    conn, proto, err = _connect_any(ip, auth, protocol)
    res["protocol_used"] = proto
    if conn is None:
        res.update(status="conn_error", error=err)
        return res
    parts = []
    try:
        res["name"] = device_name(conn)
        try:
            err = enter_enable(conn, auth, parts)
        except ReadTimeout:
            err = "Enable failed: no prompt received"
        if err:
            res.update(status="conn_error", error=err)
            return res
        prompt = conn.find_prompt().strip()
        fam = getattr(conn, "nc_family", "ios")
        if fam != "ios":
            return _prefix_visit_other(conn, fam, res, parts, prompt, prefix, arp, dhcp)

        table = parse_mac_table_prefix(_show_mac(conn, "| include " + dotted(prefix), prompt, parts), prefix)
        if table:
            trunks = parse_trunks(_show(conn, "show interfaces trunk", prompt, parts))
            cdp = parse_cdp_detail(_show(conn, "show cdp neighbors detail", prompt, parts))
            lldp = parse_lldp_table(_show(conn, "show lldp neighbors", prompt, parts))
            po_members = {}
            for mac, entries in table.items():
                vlan, port = entries[0]
                d = {"vlan": vlan, "port": port, "count": len(entries), "lldp": lldp.get(port, "")}
                if port in trunks:
                    cands = [port]
                    if port.startswith("Po"):
                        if port not in po_members:
                            po_members[port] = parse_po_members(_show(conn, "show interfaces " + port, prompt, parts))
                        cands = po_members[port] or [port]
                    nb = next(((c, cdp[c]) for c in cands if c in cdp and cdp[c]["ip"]), None)
                    if nb:
                        d.update(kind="forward", via=nb[0], next_ip=nb[1]["ip"], next_name=nb[1]["device"])
                    else:
                        d.update(kind="uplink", lldp=next((lldp[c] for c in cands if c in lldp), d["lldp"]))
                else:
                    d["kind"] = "final"
                res["decisions"][mac] = d

        if arp:
            vrfs = []
            if vrf_cmd:
                out = _show(conn, vrf_cmd, prompt, parts)
                if not any(m in out for m in ERR_MARKERS):
                    vrfs = parse_vrf_list(out, vrf_field)
            for label, cmd in [("global", "show ip arp | include " + dotted(prefix))] + \
                    [(v, "show ip arp vrf %s | include %s" % (v, dotted(prefix))) for v in vrfs]:
                out = _show(conn, cmd, prompt, parts)
                if not any(m in out for m in ERR_MARKERS):
                    for mac, aip in parse_arp_prefix(out, prefix).items():
                        res["arp"].setdefault(mac, (aip, label))
        if dhcp:
            for cmd in DHCP_CMDS:
                out = _show(conn, cmd, prompt, parts)
                if not any(m in out for m in ERR_MARKERS):
                    res["dhcp"] = parse_dhcp_bindings(out, prefix)
                    break
        n = len(res["decisions"])
        res.update(status="ok", error="%d MAC(s): %d final, %d forwarded, %d behind uplink" % (
            n, sum(1 for d in res["decisions"].values() if d["kind"] == "final"),
            sum(1 for d in res["decisions"].values() if d["kind"] == "forward"),
            sum(1 for d in res["decisions"].values() if d["kind"] == "uplink")))
        return res
    except TraceError as exc:
        res.update(status="cmd_error", error=str(exc))
        return res
    except Exception as exc:
        res.update(status="conn_error", error="Session error: %s" % exc)
        return res
    finally:
        res["output"] = "\n".join(parts)
        try:
            conn.disconnect()
        except Exception:
            pass


def resolve_prefix(starts, visits, max_hops):
    """
    Follow each MAC from the start switches through the per-switch decisions.
    starts: [ip]; visits: {ip: visit result}. Return {mac: row}.
    """
    rows = {}
    for start in starts:
        v = visits.get(start)
        if not v or v["status"] != "ok":
            continue
        for mac in v["decisions"]:
            if mac in rows and rows[mac]["status"] in ("found", "behind_uplink"):
                continue
            path, ip, seen = [], start, set()
            row = {"mac": mac, "status": "lost", "switch_ip": "", "switch": "", "port": "", "vlan": "",
                   "lldp": "", "detail": "", "path": path}
            while True:
                vv = visits.get(ip)
                path.append(ip)
                if vv is None:
                    row.update(status="not_visited", detail="max hops or switch limit reached at %s" % ip)
                    break
                if vv["status"] != "ok":
                    # last known location stays in switch / port; the failed neighbor is in the detail
                    row.update(status="unreachable", detail="next hop %s: %s" % (ip, vv["error"]))
                    break
                d = vv["decisions"].get(mac)
                if d is None:
                    row.update(status="lost", detail="next hop %s (%s): not in its MAC address table" % (vv["name"] or ip, ip))
                    break
                row.update(switch_ip=ip, switch=vv["name"] or ip, port=d["port"], vlan=d["vlan"], lldp=d["lldp"])
                if d["kind"] == "final":
                    row.update(status="found", detail=("%d entries, first one used" % d["count"]) if d["count"] > 1 else "")
                    break
                if d["kind"] == "uplink":
                    row.update(status="behind_uplink", detail="trunk without CDP neighbor (non-Cisco switch?)")
                    break
                seen.add(ip)
                ip = d["next_ip"]
                if ip in seen or len(path) > max_hops:
                    row.update(status="loop" if ip in seen else "not_visited",
                               detail="loop" if ip in seen else "max hops reached")
                    break
            rows[mac] = row
    return rows


def _label(prefix):
    return dotted(prefix) + ("" if len(prefix) == 12 else "*")


def prefix_job(run_id, starts, auth, protocol, prefix, arp, dhcp, vrf_cmd, vrf_field, max_hops, limit, lookup=None):
    """
    MAC Trace: breadth-first visit from the start switches, each switch visited once,
    every MAC starting with prefix followed to its final port. lookup (IP input): ARP
    lookup on the gateway first, then the trace of the MAC found.
    """
    visits = {}
    summary = ""
    try:
        if lookup:
            extra = {"attempt": 0, "hop": "ARP"}
            t0 = time.time()
            hid = _new_hop(run_id, lookup["gw_ip"], lookup["gw_name"], extra)
            res = arp_lookup(lookup["gw_ip"], auth, protocol, lookup["ip"], lookup["vrf"], lookup["discover"],
                             lookup["vrf_cmd"], lookup["vrf_field"])
            extra.update(res["extra"])
            _save_hop(hid, res, extra, t0)
            if res["status"] != "resolved":
                msg = res["error"] or res["status"]
                if res["status"] == "not_found":
                    msg += " - not found, use the MAC address"
                summary = "IP lookup: " + msg
                return
            distinct = sorted({m["mac"] for m in res["extra"]["macs"]})
            if len(distinct) > 1:
                summary = "IP lookup: " + res["error"] + " - choose one and trace it by MAC"
                return
            prefix = mac_hex(distinct[0])
            with db_lock, db() as conn:
                conn.execute("UPDATE runs SET commands=? WHERE id=?", ("%s -> %s" % (lookup["ip"], distinct[0]), run_id))
            starts = starts or [(lookup["gw_ip"], lookup["gw_name"])]

        names = dict(starts)
        start_ips = [ip for ip, _n in starts]
        layer = list(start_ips)
        depth = 0
        while layer and depth <= max_hops and len(visits) < PREFIX_MAX_SWITCHES:
            layer = [ip for ip in dict.fromkeys(layer) if ip not in visits][:PREFIX_MAX_SWITCHES - len(visits)]
            if not layer:
                break
            depth += 1
            hops = {ip: _new_hop(run_id, ip, names.get(ip, ip), {"attempt": 0, "hop": depth}) for ip in layer}
            t0 = time.time()
            with ThreadPoolExecutor(max_workers=max(1, min(WORKERS, len(layer)))) as pool:
                futs = {ip: pool.submit(prefix_visit, ip, auth, protocol, prefix, arp, dhcp, vrf_cmd, vrf_field)
                        for ip in layer}
                for ip, f in futs.items():
                    try:
                        res = f.result()
                    except Exception as exc:
                        res = {"status": "conn_error", "error": "Internal error: %s" % exc, "name": "",
                               "protocol_used": "", "output": "", "decisions": {}, "arp": {}, "dhcp": {}}
                    visits[ip] = res
                    _save_hop(hops[ip], res, {"attempt": 0, "hop": depth}, t0)
            if depth == 1:
                seen = set()
                for ip in start_ips:
                    seen |= set(visits.get(ip, {}).get("decisions", {}))
                    seen |= set(visits.get(ip, {}).get("dhcp", {}))
                if len(seen) > limit:
                    summary = "%d MAC addresses match %s on the start switches (limit %d): nothing traced, use a longer MAC prefix" % (
                        len(seen), _label(prefix), limit)
                    return
            nxt = []
            for ip in layer:
                for d in visits[ip]["decisions"].values():
                    if d["kind"] == "forward" and d["next_ip"] not in visits:
                        nxt.append(d["next_ip"])
                        names.setdefault(d["next_ip"], d.get("next_name") or d["next_ip"])
            layer = nxt

        rows = resolve_prefix(start_ips, visits, max_hops)
        arps, leases = {}, {}
        for ip, v in visits.items():
            for mac, val in v.get("arp", {}).items():
                arps.setdefault(mac, (val[0], val[1], v["name"] or ip))
            for mac, val in v.get("dhcp", {}).items():
                leases.setdefault(mac, (val[0], val[1], v["name"] or ip))
        truncated = 0
        for mac in sorted(set(leases) - set(rows)):
            if len(rows) >= limit:
                truncated += 1
                continue
            rows[mac] = {"mac": mac, "status": "lease_only", "switch_ip": "", "switch": "", "port": "",
                         "vlan": "", "lldp": "", "detail": "not in any MAC address table visited", "path": []}
        for mac, r in rows.items():
            a, l = arps.get(mac), leases.get(mac)
            r["arp_ip"] = ("%s (VRF=%s)" % (a[0], a[1])) if a else ""
            r["lease_ip"] = l[0] if l else ""
            r["lease_exp"] = ("%s - %s" % (l[1], l[2])) if l else ""
        order = sorted(rows.values(), key=lambda r: (r["status"] != "found", r["switch"].lower(), r["port"], r["mac"]))
        if len(prefix) == 12 and len(order) == 1 and order[0]["status"] == "found":
            r = order[0]
            summary = "Found: %s (%s) port %s, VLAN %s" % (r["switch"], r["switch_ip"], r["port"], r["vlan"] or "-")
        else:
            counts = {}
            for r in order:
                counts[r["status"]] = counts.get(r["status"], 0) + 1
            summary = "%d MAC(s) %s: " % (len(order), _label(prefix)) + (", ".join(
                "%d %s" % (n, k.replace("_", " ")) for k, n in sorted(counts.items())) or "none found") + \
                " - %d switch(es) visited" % len(visits)
        if truncated:
            summary += " - %d more lease-only MAC(s) not listed (limit %d)" % (truncated, limit)
        with db_lock, db() as conn:
            conn.execute("UPDATE runs SET data=? WHERE id=?", (json.dumps(order), run_id))
        ipm_from_trace(order, arps)
    except Exception as exc:
        summary = "Internal error: %s" % exc
    finally:
        _finish(run_id, summary)

# ---------------------------------------------------------------------------
# IP-MAC history (v19): collectors (Cisco L3/L2, pfSense), LibreNMS import,
# differential storage of IP-to-MAC bindings and MAC locations.
# MAC addresses are stored as 12 lowercase hexadecimal digits.
# ---------------------------------------------------------------------------
IPM_ARP_RE = re.compile(
    r"^\s*Internet\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})\s+\S+\s*(\S*)")
IPM_MACTAB_RE = re.compile(
    r"^\s*\*?\s*(\d+|All|N/A|-)\s+([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})\s+(\S+)\s+(.*\S)\s*$", re.IGNORECASE)
IPM_BIA_RE = re.compile(r"address is ([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})(?:\s*\(bia ([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})\))?")
IPM_NON_PORTS = {"CPU", "ROUTER", "SWITCH", "DROP", "SUP-ETH1", "STACK"}
IPM_LOCK = os.path.join(os.path.dirname(DB_PATH), "collect.lock")
IPM_VIRTUAL_PREFIXES = ("00000c07ac", "00000c9ff", "00005e0001", "00005e0002", "0007b4")


def mac12(value):
    """Any MAC notation -> 12 lowercase hex digits, or ''."""
    h = re.sub(r"[^0-9a-f]", "", (value or "").lower())
    return h if len(h) == 12 else ""


def mac_disp(h):
    return "%s.%s.%s" % (h[0:4], h[4:8], h[8:12]) if h and len(h) == 12 else (h or "")


def mac_is_multicast(h):
    try:
        return bool(int(h[0:2], 16) & 1)
    except ValueError:
        return True


def mac_is_random(h):
    """Locally administered unicast MAC (bit 0x02 of the first octet): private / random Wi-Fi address of phones
    and computers, also virtual machines and some containers."""
    try:
        b = int(h[0:2], 16)
    except (TypeError, ValueError):
        return False
    return bool(b & 2) and not b & 1


def mac_is_virtual(h):
    """HSRP v1/v2, VRRP, GLBP virtual MAC addresses (gateways, not hosts)."""
    return any(h.startswith(p) for p in IPM_VIRTUAL_PREFIXES)


def ipm_settings_int(st, key, minimum=1):
    try:
        return max(minimum, int(str(st.get(key) or DEFAULT_SETTINGS[key]).strip()))
    except ValueError:
        return int(DEFAULT_SETTINGS[key])


def ts_minus(minutes):
    return (datetime.now() - timedelta(minutes=minutes)).strftime("%Y-%m-%d %H:%M:%S")


def ts_age_min(ts):
    try:
        return (datetime.now() - datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")).total_seconds() / 60.0
    except (TypeError, ValueError):
        return None


# ---- LibreNMS database (read-only account) --------------------------------
def lnms_db():
    import pymysql
    kw = {
        "user": LNMS_DB_USER, "password": LNMS_DB_PASS, "database": LNMS_DB_NAME, "charset": "utf8mb4",
        "cursorclass": pymysql.cursors.DictCursor, "connect_timeout": 5, "read_timeout": 120,
    }
    if LNMS_DB_SOCKET:
        kw["unix_socket"] = LNMS_DB_SOCKET
    else:
        kw["host"] = LNMS_DB_HOST
    return pymysql.connect(**kw)


_login_fail = {}


def lnms_check_login(username, password, client_ip):
    """LibreNMS account check (auth_type mysql, bcrypt). Return (user dict, error)."""
    now_t = time.time()
    fails = [t for t in _login_fail.get(client_ip, []) if now_t - t < 300]
    _login_fail[client_ip] = fails
    if len(fails) >= 10:
        return None, "Too many failed logins from this address, try again in 5 minutes."
    try:
        import bcrypt
        with lnms_db() as c, c.cursor() as cur:
            cur.execute("SELECT user_id, username, realname, password, enabled, auth_type FROM users WHERE username=%s",
                        (username,))
            row = cur.fetchone()
            roles = set()
            if row:
                cur.execute("SELECT r.name FROM model_has_roles m JOIN roles r ON r.id=m.role_id "
                            "WHERE m.model_id=%s AND m.model_type LIKE %s", (row["user_id"], "%User"))
                roles = {r["name"] for r in cur.fetchall()}
    except Exception as exc:
        return None, "LibreNMS account check unavailable: %s" % _last_line(exc)
    ok = False
    if row and row.get("auth_type") == "mysql" and str(row.get("enabled", 1)) == "1" and row.get("password"):
        h = row["password"]
        if h.startswith("$2y$"):
            h = "$2b$" + h[4:]
        try:
            ok = bcrypt.checkpw((password or "").encode("utf-8"), h.encode("utf-8"))
        except ValueError:
            ok = False
    if not ok:
        _login_fail.setdefault(client_ip, []).append(now_t)
        return None, "Invalid login or password."
    role = "admin" if "admin" in roles else ("read" if "global-read" in roles else "")
    if not role:
        return None, "This LibreNMS account has no admin or global-read role."
    _login_fail.pop(client_ip, None)
    return {"name": row["username"], "realname": row.get("realname") or "", "role": role}, ""


# ---- Stored accounts (encrypted) and Oxidized accounts --------------------
def _fernet():
    from cryptography.fernet import Fernet
    with open(CRED_KEY_FILE, "rb") as fh:
        return Fernet(fh.read().strip())


def cred_enc(value):
    return _fernet().encrypt(value.encode("utf-8")).decode("ascii") if value else ""


def cred_dec(value):
    return _fernet().decrypt(value.encode("ascii")).decode("utf-8") if value else ""



# ---------------------------------------------------------------------------
# Microsoft 365 mail connector (Microsoft Graph, application permission Mail.Send)
# ---------------------------------------------------------------------------
GRAPH_TOKEN_URL = "https://login.microsoftonline.com/%s/oauth2/v2.0/token"
GRAPH_SENDMAIL_URL = "https://graph.microsoft.com/v1.0/users/%s/sendMail"
MAIL_RE = re.compile(r"^[^@\s,;]+@[^@\s,;]+\.[A-Za-z]{2,}$")
NOTIFY_MAX_PER_MIN = 60
_m365_tok = {"key": "", "token": "", "exp": 0.0}
_m365_lock = threading.Lock()
_notify_times = collections.deque()


class M365Error(Exception):
    pass


def _b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def parse_recipients(text):
    """'a@x.com; b@y.com, c@z.com' -> (valid list, invalid list)."""
    good, bad = [], []
    for a in re.split(r"[,;\s]+", text or ""):
        if a:
            (good if MAIL_RE.match(a) else bad).append(a)
    return list(dict.fromkeys(good)), bad


def m365_config(st=None):
    st = st or get_settings()
    cfg = {"tenant": st.get("m365_tenant", ""), "client": st.get("m365_client", ""), "sender": st.get("m365_sender", ""),
           "auth": st.get("m365_auth") or "secret", "cert": st.get("m365_cert", "")}
    try:
        cfg["secret"] = cred_dec(st.get("m365_secret", ""))
        cfg["key"] = cred_dec(st.get("m365_key", ""))
    except Exception:
        cfg["secret"] = cfg["key"] = ""
        cfg["decrypt_error"] = True
    return cfg


def m365_missing(cfg):
    """Names of the settings still missing for the connector to work."""
    miss = [n for n, k in (("Tenant ID", "tenant"), ("Client ID", "client"), ("Sender mailbox", "sender")) if not cfg.get(k)]
    if cfg.get("auth") == "cert":
        miss += [n for n, k in (("Certificate", "cert"), ("Private key", "key")) if not cfg.get(k)]
    elif not cfg.get("secret"):
        miss.append("Client secret")
    if cfg.get("decrypt_error"):
        miss.append("stored secret unreadable (cred.key changed): enter it again")
    return miss


def m365_client_assertion(cfg):
    """JWT signed with the certificate private key (RS256, header x5t = SHA-1 thumbprint)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    cert = x509.load_pem_x509_certificate(cfg["cert"].encode("ascii"))
    key = serialization.load_pem_private_key(cfg["key"].encode("ascii"), password=None)
    t = int(time.time())
    head = {"alg": "RS256", "typ": "JWT", "x5t": _b64url(cert.fingerprint(hashes.SHA1()))}
    body = {"aud": GRAPH_TOKEN_URL % cfg["tenant"], "iss": cfg["client"], "sub": cfg["client"],
            "jti": str(uuid.uuid4()), "nbf": t - 60, "iat": t - 60, "exp": t + 600}
    signing = _b64url(json.dumps(head, separators=(",", ":")).encode()) + "." + \
        _b64url(json.dumps(body, separators=(",", ":")).encode())
    sig = key.sign(signing.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return signing + "." + _b64url(sig)


def _graph_error(r):
    try:
        j = r.json()
    except ValueError:
        return "HTTP %d" % r.status_code
    if "error_description" in j:  # token endpoint
        return "%s: %s" % (j.get("error", ""), j["error_description"].splitlines()[0])
    e = j.get("error") or {}
    return "HTTP %d %s: %s" % (r.status_code, e.get("code", ""), e.get("message", ""))


def m365_token(cfg, force=False):
    cred = cfg["secret"] if cfg["auth"] != "cert" else cfg["key"]
    key = hashlib.sha256(("%s|%s|%s|%s" % (cfg["tenant"], cfg["client"], cfg["auth"], cred)).encode()).hexdigest()
    with _m365_lock:
        if not force and _m365_tok["key"] == key and _m365_tok["exp"] > time.time():
            return _m365_tok["token"]
    data = {"client_id": cfg["client"], "scope": "https://graph.microsoft.com/.default", "grant_type": "client_credentials"}
    if cfg["auth"] == "cert":
        try:
            data.update(client_assertion_type="urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                        client_assertion=m365_client_assertion(cfg))
        except Exception as e:
            raise M365Error("Certificate or private key unusable: %s" % e)
    else:
        data["client_secret"] = cfg["secret"]
    try:
        r = requests.post(GRAPH_TOKEN_URL % quote(cfg["tenant"], safe=""), data=data, timeout=20)
    except requests.RequestException as e:
        raise M365Error("Token request failed (network): %s" % e)
    if r.status_code != 200:
        raise M365Error("Token refused by Microsoft Entra ID: " + _graph_error(r))
    j = r.json()
    with _m365_lock:
        _m365_tok.update(key=key, token=j["access_token"], exp=time.time() + int(j.get("expires_in", 3599)) - 300)
    return j["access_token"]


def mail_log(source, to_list, subject, status, error=""):
    try:
        with db_lock, db() as conn:
            conn.execute("INSERT INTO mail_log(ts, source, recipients, subject, status, error) VALUES(?,?,?,?,?,?)",
                         (now(), source, ", ".join(to_list), subject[:300], status, (error or "")[:1000]))
            days = ipm_settings_int({"mail_log_days": get_setting_db(conn, "mail_log_days")}, "mail_log_days", 1)
            conn.execute("DELETE FROM mail_log WHERE ts < ?", (ts_minus(60 * 24 * days),))
    except Exception:
        app.logger.exception("mail_log")


def m365_send(to_list, subject, body, source="netcmd", html=False):
    """Send one mail through Microsoft Graph. Return (ok, error text). Every attempt is logged."""
    cfg = m365_config()
    miss = m365_missing(cfg)
    if miss:
        err = "Microsoft 365 connector not configured: " + ", ".join(miss)
        mail_log(source, to_list, subject, "error", err)
        return False, err
    if not to_list:
        mail_log(source, to_list, subject, "error", "no recipient")
        return False, "no recipient"
    msg = {"message": {"subject": subject,
                       "body": {"contentType": "HTML" if html else "Text", "content": body},
                       "toRecipients": [{"emailAddress": {"address": a}} for a in to_list]},
           "saveToSentItems": False}
    try:
        for attempt in (1, 2):
            tok = m365_token(cfg, force=attempt == 2)
            r = requests.post(GRAPH_SENDMAIL_URL % quote(cfg["sender"], safe="@"), json=msg, timeout=30,
                              headers={"Authorization": "Bearer " + tok})
            if r.status_code == 401 and attempt == 1:
                continue  # token revoked or rotated: get a new one once
            if r.status_code == 202:
                mail_log(source, to_list, subject, "sent")
                return True, ""
            raise M365Error("sendMail refused: " + _graph_error(r))
    except M365Error as e:
        mail_log(source, to_list, subject, "error", str(e))
        return False, str(e)
    except requests.RequestException as e:
        mail_log(source, to_list, subject, "error", "network: %s" % e)
        return False, "network: %s" % e
    return False, "unknown error"


# ---- SMTP and Gmail providers -----------------------------------------------
GMAIL_HOST, GMAIL_PORT = "smtp.gmail.com", 587
# ---- BEGIN M365_SETUP_PS1 (copy of netcmd/netcmd-m365-setup.ps1) ----
M365_SETUP_PS1 = r'''<#
.SYNOPSIS
  netcmd-m365-setup.ps1 - prepares a Microsoft 365 tenant for the NetCmd mail connector (v19.6).

.DESCRIPTION
  Run once per tenant by a Microsoft 365 administrator (Application Administrator in Entra ID and
  Organization Management in Exchange Online). The script:
    1. creates (or reuses) the Entra ID application and adds a client secret;
    2. creates (or reuses) the shared mailbox used as sender (no licence needed);
    3. allows the application to send ONLY from that mailbox (Exchange RBAC for Applications,
       no Mail.Send permission in Entra ID);
    4. checks the restriction (InScope True for the sender, False for another mailbox);
    5. prints ONE configuration block to paste in NetCmd > Mail (also copied to the clipboard).

  Sign-in: Microsoft Graph with a device code (browser, no Windows account broker), Exchange Online
  with -DisableWAM. If a Windows window "Stay signed in to all your apps" appears anyway, untick
  "Allow my organization to manage my device" and choose "No, sign in to this app only".

.EXAMPLE
  .\netcmd-m365-setup.ps1 -Sender netcmd@contoso.com -Name "NetCmd - NMS01"

.NOTES
  (C) 2026 Walyu PTE LTD - Apache License 2.0 - https://github.com/walyu-com/librenms-toolkit
  Requires the modules Microsoft.Graph.Applications and ExchangeOnlineManagement (3.7.2 or later);
  missing modules are installed for the current user after confirmation.
  Exchange can take 30 minutes to 2 hours to apply a new RBAC assignment: a first test mail may be
  refused with ErrorAccessDenied during that time.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Sender,
    [string]$Name = "NetCmd",
    [string]$MailboxName = "NetCmd",
    [int]$SecretMonths = 24,
    [string]$TenantId
)

$ErrorActionPreference = "Stop"

function Write-Step([string]$Text) { Write-Host ""; Write-Host "== $Text" -ForegroundColor Cyan }
function Write-Ok([string]$Text) { Write-Host "   OK   $Text" -ForegroundColor Green }
function Write-Warn2([string]$Text) { Write-Host "   WARN $Text" -ForegroundColor Yellow }

function Use-Module2([string]$Module, [string]$MinVersion) {
    $m = Get-Module -ListAvailable -Name $Module | Sort-Object Version -Descending | Select-Object -First 1
    if (-not $m -or ($MinVersion -and $m.Version -lt [version]$MinVersion)) {
        $a = Read-Host "Module $Module ($MinVersion or later) missing. Install it for the current user? (y/n)"
        if ($a -ne "y") { throw "Module $Module required." }
        Install-Module $Module -Scope CurrentUser -Force -AllowClobber
    }
    Import-Module $Module -ErrorAction Stop
}

if ($Sender -notmatch '^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$') { throw "Sender must be a mail address, for example netcmd@contoso.com" }
if ($SecretMonths -lt 1 -or $SecretMonths -gt 24) { throw "SecretMonths must be between 1 and 24." }
$ScopeName = "$Name sender"

Write-Step "Modules"
Use-Module2 "Microsoft.Graph.Applications" ""
Use-Module2 "ExchangeOnlineManagement" "3.7.2"
Write-Ok "Microsoft.Graph.Applications and ExchangeOnlineManagement loaded"

# ---------------------------------------------------------------------------
Write-Step "Microsoft Graph sign-in (device code: open the link shown and enter the code)"
$gp = @{ Scopes = @("Application.ReadWrite.All"); UseDeviceAuthentication = $true; NoWelcome = $true; ContextScope = "Process" }
if ($TenantId) { $gp.TenantId = $TenantId }
Connect-MgGraph @gp
$ctx = Get-MgContext
$TenantId = $ctx.TenantId
Write-Ok "Tenant $TenantId, signed in as $($ctx.Account)"

Write-Step "Entra ID application '$Name'"
$app = Get-MgApplication -Filter "displayName eq '$($Name -replace "'", "''")'" -All | Select-Object -First 1
if ($app) {
    Write-Ok "existing application reused (client ID $($app.AppId))"
} else {
    $app = New-MgApplication -DisplayName $Name -SignInAudience "AzureADMyOrg" `
        -Notes "NetCmd mail connector (Graph sendMail). Mail.Send granted by Exchange RBAC for Applications, scope '$ScopeName'."
    Write-Ok "application created (client ID $($app.AppId))"
}
$sp = Get-MgServicePrincipal -Filter "appId eq '$($app.AppId)'" | Select-Object -First 1
if (-not $sp) {
    $sp = New-MgServicePrincipal -AppId $app.AppId
    Write-Ok "enterprise application created (object ID $($sp.Id))"
} else {
    Write-Ok "enterprise application found (object ID $($sp.Id))"
}

# Mail.Send granted in Entra ID would cancel the mailbox restriction (Entra and Exchange grants add up)
$graphSp = Get-MgServicePrincipal -Filter "appId eq '00000003-0000-0000-c000-000000000000'" | Select-Object -First 1
$mailSendRole = $graphSp.AppRoles | Where-Object { $_.Value -eq "Mail.Send" } | Select-Object -First 1
$entraGrant = Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp.Id -All |
    Where-Object { $_.AppRoleId -eq $mailSendRole.Id }
if ($entraGrant) {
    Write-Warn2 "Mail.Send is granted in Entra ID: the application can send from ANY mailbox."
    Write-Warn2 "Remove it in Entra ID > App registrations > $Name > API permissions to keep the restriction."
}

$end = (Get-Date).AddMonths($SecretMonths)
$newCred = Add-MgApplicationPassword -ApplicationId $app.Id -PasswordCredential @{ DisplayName = "netcmd $(Get-Date -Format yyyy-MM-dd)"; EndDateTime = $end }
$Secret = $newCred.SecretText
Write-Ok "client secret created, expires $($end.ToString('yyyy-MM-dd')) (renew before that date)"
Disconnect-MgGraph | Out-Null

# ---------------------------------------------------------------------------
Write-Step "Exchange Online sign-in"
Connect-ExchangeOnline -DisableWAM -ShowBanner:$false
Write-Ok "connected"

Write-Step "Sender mailbox $Sender"
$mbx = Get-Mailbox -Identity $Sender -ErrorAction SilentlyContinue
if ($mbx) {
    Write-Ok "existing mailbox reused ($($mbx.RecipientTypeDetails))"
} else {
    $null = New-Mailbox -Shared -Name $MailboxName -DisplayName $MailboxName -PrimarySmtpAddress $Sender -WarningAction SilentlyContinue
    Write-Host "   shared mailbox created, waiting for replication" -NoNewline
    for ($i = 0; $i -lt 30 -and -not $mbx; $i++) {
        Start-Sleep -Seconds 10; Write-Host "." -NoNewline
        $mbx = Get-Mailbox -Identity $Sender -ErrorAction SilentlyContinue
    }
    Write-Host ""
    if (-not $mbx) { throw "Mailbox $Sender not visible after 5 minutes: run the script again later (it reuses what exists)." }
    Write-Ok "shared mailbox ready"
}

Write-Step "Exchange RBAC for Applications (send only from $Sender)"
if (-not (Get-ServicePrincipal -Identity $sp.Id -ErrorAction SilentlyContinue)) {
    $null = New-ServicePrincipal -AppId $app.AppId -ObjectId $sp.Id -DisplayName $Name
    Write-Ok "Exchange service principal created"
} else {
    Write-Ok "Exchange service principal found"
}
$filter = "PrimarySmtpAddress -eq '$($mbx.PrimarySmtpAddress)'"
$scope = Get-ManagementScope -Identity $ScopeName -ErrorAction SilentlyContinue
if (-not $scope) {
    $null = New-ManagementScope -Name $ScopeName -RecipientRestrictionFilter $filter
    Write-Ok "management scope '$ScopeName' created"
} elseif ($scope.RecipientFilter -ne $filter) {
    Set-ManagementScope -Identity $ScopeName -RecipientRestrictionFilter $filter
    Write-Ok "management scope '$ScopeName' updated"
} else {
    Write-Ok "management scope '$ScopeName' found"
}
$ra = Get-ManagementRoleAssignment -Role "Application Mail.Send" -ErrorAction SilentlyContinue |
    Where-Object { [string]$_.RoleAssignee -eq [string]$sp.Id -or [string]$_.RoleAssigneeName -eq [string]$sp.Id -or [string]$_.App -eq [string]$sp.Id }
if (-not $ra) {
    try {
        $null = New-ManagementRoleAssignment -App $sp.Id -Role "Application Mail.Send" -CustomResourceScope $ScopeName
        Write-Ok "role 'Application Mail.Send' assigned on scope '$ScopeName'"
    } catch {
        if ($_.Exception.Message -match "already exists") { Write-Ok "role 'Application Mail.Send' already assigned" } else { throw }
    }
} else {
    Write-Ok "role 'Application Mail.Send' already assigned"
}

Write-Step "Check"
$t1 = Test-ServicePrincipalAuthorization -Identity $sp.Id -Resource $mbx.PrimarySmtpAddress |
    Where-Object { $_.RoleName -eq "Application Mail.Send" } | Select-Object -First 1
if ($t1.InScope) { Write-Ok "$($mbx.PrimarySmtpAddress): InScope True" } else { Write-Warn2 "$($mbx.PrimarySmtpAddress): InScope False" }
$other = Get-Mailbox -RecipientTypeDetails UserMailbox -ResultSize 5 | Where-Object { $_.PrimarySmtpAddress -ne $mbx.PrimarySmtpAddress } | Select-Object -First 1
if ($other) {
    $t2 = Test-ServicePrincipalAuthorization -Identity $sp.Id -Resource $other.PrimarySmtpAddress |
        Where-Object { $_.RoleName -eq "Application Mail.Send" } | Select-Object -First 1
    if ($t2 -and $t2.InScope) { Write-Warn2 "$($other.PrimarySmtpAddress): InScope True (restriction not effective)" }
    else { Write-Ok "$($other.PrimarySmtpAddress): InScope False (other mailboxes refused)" }
}
Disconnect-ExchangeOnline -Confirm:$false | Out-Null

# ---------------------------------------------------------------------------
$block = [ordered]@{ tenant = $TenantId; client = $app.AppId; sender = [string]$mbx.PrimarySmtpAddress; secret = $Secret } |
    ConvertTo-Json -Compress
try { Set-Clipboard -Value $block; $clip = " (also copied to the clipboard)" } catch { $clip = "" }
Write-Step "Configuration block for NetCmd > Mail > Microsoft 365 > Paste$clip"
Write-Host ""
Write-Host $block -ForegroundColor White
Write-Host ""
Write-Host "Then: Save, Send test mail, Create LibreNMS transport."
Write-Host "Exchange may need 30 minutes to 2 hours before the first mail is accepted (ErrorAccessDenied until then)."
'''
# ---- END M365_SETUP_PS1 ----


MAIL_PROVIDERS = (("m365", "Microsoft 365 (Graph)"), ("smtp", "SMTP server"), ("gmail", "Gmail (app password)"))


def _dec(v):
    try:
        return cred_dec(v)
    except Exception:
        return ""


def smtp_config(st=None):
    """Effective SMTP settings for the smtp and gmail providers."""
    st = st or get_settings()
    if (st.get("mail_provider") or "m365") == "gmail":
        u = st.get("gmail_user", "")
        return {"host": GMAIL_HOST, "port": GMAIL_PORT, "security": "starttls", "user": u,
                "password": _dec(st.get("gmail_pass", "")).replace(" ", ""), "from": u}
    try:
        port = int(st.get("smtp_port") or 0)
    except ValueError:
        port = 0
    sec = st.get("smtp_security") or "starttls"
    return {"host": st.get("smtp_host", ""), "port": port or {"ssl": 465, "none": 25}.get(sec, 587), "security": sec,
            "user": st.get("smtp_user", ""), "password": _dec(st.get("smtp_pass", "")),
            "from": st.get("smtp_from", "") or st.get("smtp_user", "")}


def mail_missing(st=None):
    """Settings still missing for the selected provider."""
    st = st or get_settings()
    prov = st.get("mail_provider") or "m365"
    if prov == "m365":
        return m365_missing(m365_config(st))
    c = smtp_config(st)
    if prov == "gmail":
        return [n for n, ok in (("Gmail address", c["user"]), ("App password", c["password"])) if not ok]
    miss = [n for n, ok in (("SMTP server", c["host"]), ("From address", c["from"])) if not ok]
    if c["user"] and not c["password"]:
        miss.append("SMTP password")
    return miss


def mail_summary(st=None):
    """Rows (label, value, ok) describing the active mail configuration, for the top of the Mail page."""
    st = st or get_settings()
    prov = st.get("mail_provider") or "m365"
    rows = [("Provider", dict(MAIL_PROVIDERS).get(prov, prov), True)]
    if prov == "m365":
        c = m365_config(st)
        rows += [("Tenant ID", c["tenant"] or "missing", bool(c["tenant"])),
                 ("Client ID", c["client"] or "missing", bool(c["client"])),
                 ("Sender mailbox", c["sender"] or "missing", bool(c["sender"])),
                 ("Authentication", "certificate" if c["auth"] == "cert" else "client secret", True)]
        if c["auth"] == "cert":
            rows += [("Certificate", "stored" if c["cert"] else "missing", bool(c["cert"])),
                     ("Private key", "stored (encrypted)" if c["key"] else "missing", bool(c["key"]))]
        else:
            rows.append(("Client secret", "unreadable (cred.key changed): enter it again" if c.get("decrypt_error")
                         else ("stored (encrypted)" if c["secret"] else "missing"), bool(c["secret"])))
    else:
        c = smtp_config(st)
        if prov == "gmail":
            rows += [("Gmail address", c["user"] or "missing", bool(c["user"])),
                     ("App password", "stored (encrypted)" if c["password"] else "missing", bool(c["password"])),
                     ("Server", "%s:%s STARTTLS" % (c["host"], c["port"]), True)]
        else:
            rows += [("SMTP server", ("%s:%s %s" % (c["host"], c["port"], c["security"].upper())) if c["host"] else "missing", bool(c["host"])),
                     ("From address", c["from"] or "missing", bool(c["from"])),
                     ("User", c["user"] or "(no authentication)", True)]
            if c["user"]:
                rows.append(("Password", "stored (encrypted)" if c["password"] else "missing", bool(c["password"])))
    good, bad = parse_recipients(st.get("notify_to", ""))
    rows.append(("Default recipients", "; ".join(good) or "none (alerts need the option to=)", bool(good) and not bad))
    rows.append(("Subject prefix", st.get("notify_prefix", "") or "-", True))
    return rows


def smtp_send(to_list, subject, body, source="netcmd"):
    import smtplib
    import ssl
    from email.message import EmailMessage
    from email.utils import formatdate, make_msgid
    st = get_settings()
    miss = mail_missing(st)
    if miss:
        err = "Mail not configured: " + ", ".join(miss)
        mail_log(source, to_list, subject, "error", err)
        return False, err
    if not to_list:
        mail_log(source, to_list, subject, "error", "no recipient")
        return False, "no recipient"
    c = smtp_config(st)
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = c["from"], ", ".join(to_list), subject
    msg["Date"], msg["Message-ID"] = formatdate(localtime=True), make_msgid(domain=c["from"].split("@")[-1] or None)
    msg.set_content(body)
    try:
        ctx = ssl.create_default_context()
        if c["security"] == "ssl":
            srv = smtplib.SMTP_SSL(c["host"], c["port"], timeout=30, context=ctx)
        else:
            srv = smtplib.SMTP(c["host"], c["port"], timeout=30)
        with srv:
            srv.ehlo()
            if c["security"] == "starttls":
                srv.starttls(context=ctx)
                srv.ehlo()
            if c["user"]:
                srv.login(c["user"], c["password"])
            srv.send_message(msg)
    except smtplib.SMTPAuthenticationError as e:
        err = "SMTP authentication refused: %s %s" % (e.smtp_code, (e.smtp_error or b"").decode("utf-8", "replace")[:300])
        mail_log(source, to_list, subject, "error", err)
        return False, err
    except (smtplib.SMTPException, OSError) as e:
        err = "SMTP error: %s" % e
        mail_log(source, to_list, subject, "error", err)
        return False, err
    mail_log(source, to_list, subject, "sent")
    return True, ""


def mail_send(to_list, subject, body, source="netcmd"):
    """Send through the provider selected on the Mail page."""
    if (get_settings().get("mail_provider") or "m365") == "m365":
        return m365_send(to_list, subject, body, source=source)
    return smtp_send(to_list, subject, body, source=source)


def parse_m365_block(text):
    """Configuration block printed by netcmd-m365-setup.ps1 (JSON) or 'key=value' lines -> settings values."""
    text = (text or "").strip()
    data = {}
    if text.startswith("{"):
        try:
            data = {str(k).lower(): str(v).strip() for k, v in json.loads(text).items()}
        except (ValueError, AttributeError):
            return None, "Configuration block not readable (JSON expected)."
    else:
        for ln in re.split(r"[\r\n;]+", text):
            if "=" in ln:
                k, v = ln.split("=", 1)
                data[k.strip().lower()] = v.strip()
    alias = {"tenantid": "tenant", "clientid": "client", "appid": "client", "client_secret": "secret",
             "clientsecret": "secret", "from": "sender", "mailbox": "sender"}
    data = {alias.get(k, k): v for k, v in data.items()}
    miss = [k for k in ("tenant", "client", "sender", "secret") if not data.get(k)]
    if miss:
        return None, "Configuration block incomplete: missing %s." % ", ".join(miss)
    return {"mail_provider": "m365", "m365_tenant": data["tenant"], "m365_client": data["client"],
            "m365_sender": data["sender"], "m365_auth": "secret", "m365_secret": cred_enc(data["secret"])}, ""



# ---------------------------------------------------------------------------
# Syslog store (v19.6): rsyslog (UDP/TCP 514) -> netcmd-syslog (127.0.0.1:5514, JSON, octet-counted)
# -> MariaDB netcmd_syslog. Table syslog_msgs partitioned by (reception day, severity): the purge
# per severity is a DROP PARTITION, never a DELETE.
# ---------------------------------------------------------------------------
SEVERITIES = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")
FACILITIES = ("kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp",
              "ntp", "audit", "alert", "clock", "local0", "local1", "local2", "local3", "local4", "local5", "local6",
              "local7")
SL_PART_AHEAD = 3          # days of partitions created in advance
SL_MAINT_SECONDS = 900     # maintenance (partitions, purge, size limit, LibreNMS match)
SL_FLUSH_SECONDS = 1.0
SL_BATCH = 2000

SL_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS syslog_sources (
        id INT UNSIGNED NOT NULL AUTO_INCREMENT,
        ip VARCHAR(45) NOT NULL,
        hostname VARCHAR(255) NOT NULL DEFAULT '',
        device_id INT UNSIGNED NULL,
        lnms_name VARCHAR(255) NOT NULL DEFAULT '',
        first_seen DATETIME NOT NULL,
        last_seen DATETIME NOT NULL,
        msgs BIGINT UNSIGNED NOT NULL DEFAULT 0,
        PRIMARY KEY (id),
        UNIQUE KEY uk_ip (ip)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
    """CREATE TABLE IF NOT EXISTS syslog_stats (
        d DATE NOT NULL,
        source_id INT UNSIGNED NOT NULL,
        sev TINYINT UNSIGNED NOT NULL,
        n INT UNSIGNED NOT NULL DEFAULT 0,
        bytes BIGINT UNSIGNED NOT NULL DEFAULT 0,
        PRIMARY KEY (d, source_id, sev)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
    """CREATE TABLE IF NOT EXISTS syslog_meta (
        k VARCHAR(64) NOT NULL,
        v TEXT,
        PRIMARY KEY (k)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
)


def sl_db():
    import pymysql
    kw = {"user": SL_DB_USER, "password": SL_DB_PASS, "database": SL_DB_NAME, "charset": "utf8mb4",
          "cursorclass": pymysql.cursors.DictCursor, "connect_timeout": 5, "read_timeout": 300, "autocommit": True}
    if SL_DB_SOCKET:
        kw["unix_socket"] = SL_DB_SOCKET
    else:
        kw["host"] = SL_DB_HOST
    return pymysql.connect(**kw)


def sl_part_name(day, sev):
    return "p%s_%d" % (day.strftime("%Y%m%d"), sev)


def sl_parts_sql(days):
    out = []
    for day in days:
        for sev in range(8):
            out.append("PARTITION %s VALUES LESS THAN ('%s', %d)" % (sl_part_name(day, sev), day.isoformat(), sev + 1))
    return out


def sl_schema_init(conn):
    """Create the tables; syslog_msgs with today's and the next days' partitions."""
    from datetime import date
    with conn.cursor() as cur:
        for q in SL_SCHEMA:
            cur.execute(q)
        cur.execute("SHOW TABLES LIKE 'syslog_msgs'")
        if not cur.fetchone():
            today = date.today()
            days = [today + timedelta(days=i) for i in range(SL_PART_AHEAD + 1)]
            parts = ["PARTITION p_old VALUES LESS THAN ('%s', 0)" % today.isoformat()] + sl_parts_sql(days) + \
                ["PARTITION p_max VALUES LESS THAN (MAXVALUE, MAXVALUE)"]
            cur.execute("""CREATE TABLE syslog_msgs (
                id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
                d DATE NOT NULL,
                sev TINYINT UNSIGNED NOT NULL,
                received DATETIME(3) NOT NULL,
                reported DATETIME NULL,
                source_id INT UNSIGNED NOT NULL,
                fac TINYINT UNSIGNED NOT NULL,
                host VARCHAR(255) NOT NULL DEFAULT '',
                program VARCHAR(64) NOT NULL DEFAULT '',
                tag VARCHAR(128) NOT NULL DEFAULT '',
                msg TEXT NOT NULL,
                PRIMARY KEY (id, d, sev),
                KEY k_received (received),
                KEY k_source (source_id, received)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            PARTITION BY RANGE COLUMNS (d, sev) (%s)""" % ",\n".join(parts))


def sl_partitions(conn):
    """[(name, day or None, sev or None, rows, bytes)] of syslog_msgs."""
    with conn.cursor() as cur:
        cur.execute("SELECT PARTITION_NAME AS name, TABLE_ROWS AS n, DATA_LENGTH + INDEX_LENGTH AS b "
                    "FROM information_schema.PARTITIONS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'syslog_msgs' "
                    "ORDER BY PARTITION_ORDINAL_POSITION")
        out = []
        for r in cur.fetchall():
            m = re.match(r"^p(\d{8})_(\d)$", r["name"] or "")
            day = datetime.strptime(m.group(1), "%Y%m%d").date() if m else None
            out.append((r["name"], day, int(m.group(2)) if m else None, int(r["n"] or 0), int(r["b"] or 0)))
        return out


def sl_keep_days(st=None):
    st = st or get_settings()
    out = []
    for sev in range(8):
        try:
            out.append(max(1, min(3650, int(st.get("sl_keep_%d" % sev) or DEFAULT_SETTINGS["sl_keep_%d" % sev]))))
        except ValueError:
            out.append(int(DEFAULT_SETTINGS["sl_keep_%d" % sev]))
    return out


def sl_maintenance(conn, st=None, now_day=None):
    """Add the coming days' partitions, drop the expired ones, enforce the disk limit. Return a log list."""
    from datetime import date
    st = st or get_settings()
    today = now_day or date.today()
    log = []
    parts = sl_partitions(conn)
    days = sorted({p[1] for p in parts if p[1]})
    last = days[-1] if days else today - timedelta(days=1)
    want = [today + timedelta(days=i) for i in range(SL_PART_AHEAD + 1)]
    new = [d for d in want if d > last]
    with conn.cursor() as cur:
        if new:
            cur.execute("ALTER TABLE syslog_msgs REORGANIZE PARTITION p_max INTO (%s, "
                        "PARTITION p_max VALUES LESS THAN (MAXVALUE, MAXVALUE))" % ", ".join(sl_parts_sql(new)))
            log.append("partitions added up to %s" % new[-1].isoformat())
        keep = sl_keep_days(st)
        drop = [p[0] for p in parts if p[1] and p[1] < today - timedelta(days=keep[p[2]])]
        if drop:
            cur.execute("ALTER TABLE syslog_msgs DROP PARTITION %s" % ", ".join(drop))
            log.append("%d expired partition(s) dropped" % len(drop))
        # disk limit: oldest day first, least severe first; today is kept
        try:
            pct = max(1, min(90, int(st.get("sl_max_disk_pct") or 25)))
        except ValueError:
            pct = 25
        cur.execute("SELECT @@datadir AS d")
        datadir = cur.fetchone()["d"]
        try:
            stv = os.statvfs(datadir)
            limit = stv.f_blocks * stv.f_frsize * pct // 100
        except OSError:
            limit = 0
        if limit:
            parts = sl_partitions(conn)
            total = sum(p[4] for p in parts)
            cand = sorted([p for p in parts if p[1] and p[1] < today and p[4] > 0], key=lambda p: (p[1], -p[2]))
            dropped = []
            while total > limit and cand:
                p = cand.pop(0)
                cur.execute("ALTER TABLE syslog_msgs DROP PARTITION %s" % p[0])
                total -= p[4]
                dropped.append(p[0])
            if dropped:
                log.append("disk limit %d%%: %d partition(s) dropped (%s ... %s)" % (pct, len(dropped), dropped[0], dropped[-1]))
                sl_meta_set(conn, "last_size_drop", "%s %s" % (now(), ", ".join(dropped)))
            # dropped day partitions must exist again for late messages: only past days are dropped, no re-creation needed
    return log


def sl_meta_set(conn, k, v):
    with conn.cursor() as cur:
        cur.execute("INSERT INTO syslog_meta (k, v) VALUES (%s, %s) ON DUPLICATE KEY UPDATE v = VALUES(v)", (k, str(v)))


def sl_meta(conn):
    with conn.cursor() as cur:
        cur.execute("SELECT k, v FROM syslog_meta")
        return {r["k"]: r["v"] for r in cur.fetchall()}


def _sl_ip_shared(ip):
    """Loopback, unspecified, link-local addresses: never identify a device."""
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return a.is_loopback or a.is_unspecified or a.is_link_local


def sl_match_sources(conn):
    """Link the syslog sources to the LibreNMS devices (main IP, hostname, or any IPv4 of the device)."""
    try:
        lc = lnms_db()
    except Exception as e:
        return "LibreNMS not reachable: %s" % e
    ip2dev = {}
    try:
        with lc.cursor() as cur:
            cur.execute("SELECT device_id, hostname, sysName, display, INET6_NTOA(ip) AS ip FROM devices")
            devs = cur.fetchall()
            for d in devs:
                name = d["display"] or d["sysName"] or d["hostname"]
                for key in (d["ip"], d["hostname"], d["sysName"]):
                    if key:
                        ip2dev.setdefault(str(key).lower(), (d["device_id"], name))
            try:
                cur.execute("SELECT p.device_id, a.ipv4_address AS ip FROM ipv4_addresses a JOIN ports p ON p.port_id = a.port_id")
                names = {d["device_id"]: (d["display"] or d["sysName"] or d["hostname"]) for d in devs}
                owners = collections.defaultdict(set)
                for r in cur.fetchall():
                    owners[r["ip"]].add(r["device_id"])
                for ip, devset in owners.items():
                    if len(devset) == 1 and not _sl_ip_shared(ip):   # same address on several devices: ambiguous
                        dev = next(iter(devset))
                        ip2dev.setdefault(ip, (dev, names.get(dev, "")))
            except Exception:
                pass
    finally:
        lc.close()
    for k in [k for k in ip2dev if _sl_ip_shared(k)]:
        del ip2dev[k]
    n = 0
    with conn.cursor() as cur:
        cur.execute("SELECT id, ip, hostname, device_id, lnms_name FROM syslog_sources")
        for r in cur.fetchall():
            m = ip2dev.get(r["ip"])
            if not m and _sl_ip_shared(r["ip"]):   # this server itself: match its syslog hostname
                m = ip2dev.get((r["hostname"] or "").lower())
            dev, name = m if m else (None, "")
            if dev != r["device_id"] or (name or "") != (r.get("lnms_name") or ""):
                cur.execute("UPDATE syslog_sources SET device_id = %s, lnms_name = %s WHERE id = %s", (dev, name or "", r["id"]))
                n += 1
    return "%d source(s) relinked" % n


def _sl_parse_ts(v):
    if not v:
        return None
    try:
        t = datetime.fromisoformat(v)
        if t.tzinfo is not None:
            t = t.astimezone().replace(tzinfo=None)
        return t.replace(microsecond=0)
    except ValueError:
        return None


# Cisco IOS / IOS-XE: "[counter]: [sequence]: [origin-id:] [*|.]timestamp [zone]: %FAC-SEV-MNEMONIC: text".
# rsyslog takes the first field it meets (counter, sequence number, zone) for the program name.
CISCO_SYSLOG_RE = re.compile(
    r"^(?:\d*:\s+)?(?:\d+:\s+)?(?:[\w.\-]+:\s+)?"
    r"(?:[*.]?(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}(?:\s+\d{4})?\s+\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:\s+[A-Za-z][\w+\-]*)?:\s+"
    r"|(?:\d+[ywdh]\d+[wdhm]|\d+:\d{2}:\d{2}):\s+)?"
    r"(?P<prog>%[A-Za-z]\w*(?:-\w+)*-[0-7]-\w+):\s?(?P<msg>.*)$", re.S)


def _sl_cisco_ts(text, received):
    """Device timestamp without zone -> datetime (year added when missing, never far in the future)."""
    parts = text.split()
    try:
        if len(parts) == 4:
            return datetime.strptime(" ".join(parts), "%b %d %Y %H:%M:%S")
        t = datetime.strptime("%d %s" % (received.year, " ".join(parts)), "%Y %b %d %H:%M:%S")
        return t.replace(year=t.year - 1) if (t - received).days > 180 else t
    except ValueError:
        return None


def sl_cisco_split(tag, msg, received):
    """(program, text, device time or None) of a Cisco IOS message, None for anything else."""
    m = CISCO_SYSLOG_RE.match(tag + msg)
    if not m:
        return None
    return m.group("prog"), m.group("msg"), (_sl_cisco_ts(m.group("ts"), received) if m.group("ts") else None)


def sl_parse_record(raw, received):
    """One JSON record from rsyslog -> row dict (or None)."""
    try:
        j = json.loads(raw)
    except ValueError:
        return None
    try:
        sev = max(0, min(7, int(j.get("sev", 6))))
        fac = max(0, min(23, int(j.get("fac", 1))))
    except (TypeError, ValueError):
        sev, fac = 6, 1
    ip = str(j.get("ip") or "").strip()[:45] or "unknown"
    msg = str(j.get("msg") or "")
    msg = sl_untab(msg)
    tag = str(j.get("tag") or "")
    prog = str(j.get("prog") or "")
    reported = _sl_parse_ts(j.get("tr"))
    cisco = sl_cisco_split(tag, msg, received)
    if cisco:
        prog, msg, dev_time = cisco
        tag = prog + ":"
        reported = dev_time or reported
    elif msg.startswith(" "):
        msg = msg[1:]   # rsyslog keeps the space that follows the tag
    return {"d": received.date(), "sev": sev, "received": received, "reported": reported,
            "ip": ip, "fac": fac, "host": str(j.get("host") or "")[:255], "program": prog[:64],
            "tag": tag[:128], "msg": msg}


class SyslogWriter:
    """Buffers the records and writes them in batches (sources created on the fly)."""

    def __init__(self):
        import queue
        self.q = queue.Queue(maxsize=200000)
        self.src = {}
        self.stats = collections.Counter()
        self.bytes = collections.Counter()
        self.seen = {}
        self.received = 0
        self.written = 0
        self.dropped = 0
        self.conn = None

    def put(self, rec):
        try:
            self.q.put_nowait(rec)
            self.received += 1
        except Exception:
            self.dropped += 1

    def _conn(self):
        if self.conn is None:
            self.conn = sl_db()
        return self.conn

    def _source_id(self, cur, rec):
        sid = self.src.get(rec["ip"])
        if sid:
            return sid
        cur.execute("INSERT INTO syslog_sources (ip, hostname, first_seen, last_seen) VALUES (%s, %s, %s, %s) "
                    "ON DUPLICATE KEY UPDATE id = LAST_INSERT_ID(id)",
                    (rec["ip"], rec["host"], rec["received"].replace(microsecond=0), rec["received"].replace(microsecond=0)))
        sid = cur.lastrowid
        self.src[rec["ip"]] = sid
        return sid

    def flush(self, batch):
        if not batch:
            return
        conn = self._conn()
        with conn.cursor() as cur:
            rows = []
            for r in batch:
                sid = self._source_id(cur, r)
                rows.append((r["d"], r["sev"], r["received"], r["reported"], sid, r["fac"], r["host"], r["program"],
                             r["tag"], r["msg"]))
                self.stats[(r["d"], sid, r["sev"])] += 1
                self.bytes[(r["d"], sid, r["sev"])] += len(r["msg"])
                self.seen[sid] = r["received"].replace(microsecond=0)
            cur.executemany("INSERT INTO syslog_msgs (d, sev, received, reported, source_id, fac, host, program, tag, msg) "
                            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)", rows)
        self.written += len(batch)

    def flush_stats(self):
        if not self.stats:
            return
        conn = self._conn()
        with conn.cursor() as cur:
            cur.executemany("INSERT INTO syslog_stats (d, source_id, sev, n, bytes) VALUES (%s, %s, %s, %s, %s) "
                            "ON DUPLICATE KEY UPDATE n = n + VALUES(n), bytes = bytes + VALUES(bytes)",
                            [(k[0], k[1], k[2], v, self.bytes[k]) for k, v in self.stats.items()])
            per_src = collections.Counter()
            for k, v in self.stats.items():
                per_src[k[1]] += v
            cur.executemany("UPDATE syslog_sources SET last_seen = GREATEST(last_seen, %s), msgs = msgs + %s WHERE id = %s",
                            [(self.seen[sid], n, sid) for sid, n in per_src.items()])
        self.stats.clear()
        self.bytes.clear()

    def run(self):
        import queue
        last_stats = time.time()
        while True:
            batch = []
            try:
                batch.append(self.q.get(timeout=SL_FLUSH_SECONDS))
                while len(batch) < SL_BATCH:
                    batch.append(self.q.get_nowait())
            except queue.Empty:
                pass
            try:
                self.flush(batch)
                if time.time() - last_stats >= 30:
                    self.flush_stats()
                    sl_meta_set(self._conn(), "heartbeat", "%s %d %d %d" % (now(), self.received, self.written, self.dropped))
                    last_stats = time.time()
            except Exception as e:
                sys.stderr.write("netcmd-syslog: write error: %s\n" % e)
                try:
                    self.conn.close()
                except Exception:
                    pass
                self.conn = None
                self.src.clear()
                for r in batch:   # keep the batch: retried at the next pass
                    self.put(r)
                time.sleep(5)


def sl_octet_frames(buf):
    """Split an octet-counted stream ('LEN SP DATA'...). Return (frames, rest)."""
    frames = []
    while True:
        sp = buf.find(b" ")
        if sp <= 0 or not buf[:sp].isdigit():
            if sp > 10 or (sp < 0 and len(buf) > 10):
                nl = buf.find(b"\n")   # not octet-counted: newline framing
                if nl < 0:
                    return frames, buf
                frames.append(buf[:nl])
                buf = buf[nl + 1:]
                continue
            return frames, buf
        n = int(buf[:sp])
        if len(buf) < sp + 1 + n:
            return frames, buf
        frames.append(buf[sp + 1:sp + 1 + n])
        buf = buf[sp + 1 + n:]


def syslog_server():
    """netcmd-syslog.service: receive the JSON records forwarded by rsyslog, store them, maintain the store."""
    import asyncio
    conn = sl_db()
    sl_schema_init(conn)
    w = SyslogWriter()
    threading.Thread(target=w.run, daemon=True).start()

    def maint_loop():
        while True:
            try:
                c = sl_db()
                try:
                    log = sl_maintenance(c)
                    log.append(sl_match_sources(c))
                    sl_meta_set(c, "maintenance", "%s %s" % (now(), "; ".join(x for x in log if x)))
                finally:
                    c.close()
            except Exception as e:
                sys.stderr.write("netcmd-syslog: maintenance error: %s\n" % e)
            time.sleep(SL_MAINT_SECONDS)
    threading.Thread(target=maint_loop, daemon=True).start()
    threading.Thread(target=sl_jobs_loop, daemon=True).start()
    threading.Thread(target=sl_rules_loop, daemon=True).start()
    conn.close()

    async def handle(reader, writer):
        buf = b""
        while True:
            data = await reader.read(65536)
            if not data:
                break
            buf += data
            frames, buf = sl_octet_frames(buf)
            t = datetime.now()
            for f in frames:
                rec = sl_parse_record(f.decode("utf-8", "replace"), t)
                if rec:
                    w.put(rec)
        writer.close()

    async def main():
        srv = await asyncio.start_server(handle, SL_LISTEN, SL_PORT, limit=1 << 20)
        print("netcmd-syslog listening on %s:%d" % (SL_LISTEN, SL_PORT), flush=True)
        async with srv:
            await srv.serve_forever()
    asyncio.run(main())


def sl_status():
    """Figures for the Syslog page."""
    from datetime import date
    out = {"error": ""}
    try:
        conn = sl_db()
    except Exception as e:
        out["error"] = "Syslog store not reachable: %s" % e
        return out
    try:
        meta = sl_meta(conn)
        out["heartbeat"] = meta.get("heartbeat", "")
        out["maintenance"] = meta.get("maintenance", "")
        parts = sl_partitions(conn)
        out["size"] = sum(p[4] for p in parts)
        days = sorted({p[1] for p in parts if p[1]})
        out["first_day"], out["last_day"] = (days[0], days[-1]) if days else (None, None)
        with conn.cursor() as cur:
            cur.execute("SELECT sev, SUM(n) AS n, SUM(bytes) AS b FROM syslog_stats WHERE d = %s GROUP BY sev", (date.today(),))
            out["today"] = {r["sev"]: (int(r["n"]), int(r["b"])) for r in cur.fetchall()}
            cur.execute("SELECT COUNT(*) AS n, SUM(device_id IS NULL) AS u FROM syslog_sources")
            r = cur.fetchone()
            out["sources"], out["unknown"] = int(r["n"] or 0), int(r["u"] or 0)
            cur.execute("SELECT s.ip, s.hostname, s.lnms_name, s.device_id, s.last_seen, COALESCE(SUM(t.n), 0) AS n "
                        "FROM syslog_sources s LEFT JOIN syslog_stats t ON t.source_id = s.id AND t.d = %s "
                        "GROUP BY s.id ORDER BY n DESC, s.last_seen DESC LIMIT 50", (date.today(),))
            out["top"] = cur.fetchall()
        try:
            stv = os.statvfs("/")
            out["disk_total"] = stv.f_blocks * stv.f_frsize
        except OSError:
            out["disk_total"] = 0
    except Exception as e:
        out["error"] = "Syslog store: %s" % e
    finally:
        conn.close()
    return out


def human_bytes(n):
    n = float(n or 0)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            return ("%.0f %s" if u == "B" else "%.1f %s") % (n, u)
        n /= 1024


# ---- Syslog consultation, exports, alert rules (v19.6 lot 3) ----------------
SL_FIELDS = (("any", "Any text"), ("msg", "Message"), ("program", "Program"), ("tag", "Tag"), ("host", "Hostname (syslog)"),
             ("ip", "Source IP"), ("device", "LibreNMS device"))
SL_FIELD_SQL = {"any": "CONCAT_WS(' ', m.host, m.program, m.tag, m.msg)", "msg": "m.msg", "program": "m.program",
                "tag": "m.tag", "host": "m.host", "ip": "s.ip", "device": "s.lnms_name"}
SL_OPS = (("contains", "contains"), ("ncontains", "does not contain"), ("equals", "equals"), ("starts", "starts with"),
          ("like", "LIKE (% and _)"), ("regex", "regex"), ("nregex", "not regex"))
SL_PAGE = 200
SL_XLSX_MAX = 10000
SL_GZIP_ABOVE = 50 * 1024 * 1024
EXPORT_DIR = os.path.join(os.path.dirname(DB_PATH), "exports")
SL_FORMATS = ("txt", "csv", "xlsx", "jsonl")


def _like_escape(v):
    return v.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def sl_params(args, default_hours=24):
    """Request args (MultiDict) -> normalized filter dict."""
    nowt = datetime.now().replace(second=0, microsecond=0)

    def dt(v, d):
        try:
            return datetime.strptime((v or "").strip()[:16], "%Y-%m-%dT%H:%M")
        except ValueError:
            return d
    p = {"from": dt(args.get("from"), nowt - timedelta(hours=default_hours)), "to": dt(args.get("to"), None)}
    try:
        p["sevmax"] = max(0, min(7, int(args.get("sevmax", 7))))
    except ValueError:
        p["sevmax"] = 7
    p["src"] = sorted({int(x) for x in args.getlist("src") if str(x).isdigit()})
    try:
        p["fac"] = int(args.get("fac")) if str(args.get("fac", "")).strip() != "" else None
    except ValueError:
        p["fac"] = None
    conds = []
    for f, o, v in zip(args.getlist("cf"), args.getlist("co"), args.getlist("cv")):
        if f in SL_FIELD_SQL and o in dict(SL_OPS) and v != "":
            conds.append([f, o, v])
    p["conds"] = conds
    p["mode"] = "any" if args.get("mode") == "any" else "all"
    return p


def sl_params_query(p, with_time=True):
    """Filter dict -> list of (key, value) for a query string."""
    q = []
    if with_time:
        q.append(("from", p["from"].strftime("%Y-%m-%dT%H:%M")))
        if p.get("to"):
            q.append(("to", p["to"].strftime("%Y-%m-%dT%H:%M")))
    q.append(("sevmax", str(p["sevmax"])))
    q += [("src", str(x)) for x in p["src"]]
    if p.get("fac") is not None:
        q.append(("fac", str(p["fac"])))
    for f, o, v in p["conds"]:
        q += [("cf", f), ("co", o), ("cv", v)]
    q.append(("mode", p["mode"]))
    return q


def sl_params_json(p):
    d = dict(p)
    d["from"] = d["from"].isoformat() if d.get("from") else None
    d["to"] = d["to"].isoformat() if d.get("to") else None
    return json.dumps(d)


def sl_params_load(text):
    d = json.loads(text)
    for k in ("from", "to"):
        d[k] = datetime.fromisoformat(d[k]) if d.get(k) else None
    d.setdefault("conds", []); d.setdefault("src", []); d.setdefault("sevmax", 7); d.setdefault("mode", "all")
    d.setdefault("fac", None)
    return d


def sl_where(p, since=None):
    """Filter dict -> (WHERE sql, args). 'since' replaces the period (alert rules)."""
    w, a = [], []
    t0 = since or p.get("from") or (datetime.now() - timedelta(hours=24))
    t1 = None if since else p.get("to")
    w.append("m.d >= %s"); a.append(t0.date())
    w.append("m.received >= %s"); a.append(t0)
    if t1:
        w.append("m.d <= %s"); a.append(t1.date())
        w.append("m.received < %s"); a.append(t1)
    if p["sevmax"] < 7:
        w.append("m.sev <= %s"); a.append(p["sevmax"])
    if p["src"]:
        w.append("m.source_id IN (%s)" % ",".join(["%s"] * len(p["src"]))); a += p["src"]
    if p.get("fac") is not None:
        w.append("m.fac = %s"); a.append(p["fac"])
    cw = []
    for f, o, v in p["conds"]:
        col = SL_FIELD_SQL[f]
        if o == "contains":
            cw.append("%s LIKE %%s" % col); a.append("%" + _like_escape(v) + "%")
        elif o == "ncontains":
            cw.append("%s NOT LIKE %%s" % col); a.append("%" + _like_escape(v) + "%")
        elif o == "equals":
            cw.append("%s = %%s" % col); a.append(v)
        elif o == "starts":
            cw.append("%s LIKE %%s" % col); a.append(_like_escape(v) + "%")
        elif o == "like":
            cw.append("%s LIKE %%s" % col); a.append(v)
        elif o == "regex":
            cw.append("%s REGEXP %%s" % col); a.append(v)
        elif o == "nregex":
            cw.append("%s NOT REGEXP %%s" % col); a.append(v)
    if cw:
        w.append("(" + (" OR " if p["mode"] == "any" else " AND ").join(cw) + ")")
    return " AND ".join(w), a


def sl_describe(p):
    out = ["period %s to %s" % (p["from"].strftime("%Y-%m-%d %H:%M") if p.get("from") else "-",
                                p["to"].strftime("%Y-%m-%d %H:%M") if p.get("to") else "now")]
    if p["sevmax"] < 7:
        out.append("severity <= %d %s" % (p["sevmax"], SEVERITIES[p["sevmax"]]))
    if p["src"]:
        out.append("%d source(s)" % len(p["src"]))
    if p.get("fac") is not None:
        out.append("facility %s" % (FACILITIES[p["fac"]] if 0 <= p["fac"] < len(FACILITIES) else p["fac"]))
    if p["conds"]:
        out.append((" OR " if p["mode"] == "any" else " AND ").join(
            "%s %s '%s'" % (dict(SL_FIELDS)[f], dict(SL_OPS)[o], v) for f, o, v in p["conds"]))
    return ", ".join(out)


SL_SELECT = ("SELECT m.id, m.received, m.reported, m.sev, m.fac, m.host, m.program, m.tag, m.msg, s.ip, "
             "s.lnms_name AS device FROM syslog_msgs m JOIN syslog_sources s ON s.id = m.source_id WHERE ")
def sl_sources_list(conn):
    with conn.cursor() as cur:
        cur.execute("SELECT id, ip, hostname, lnms_name, device_id, last_seen FROM syslog_sources ORDER BY lnms_name = '', lnms_name, ip")
        return cur.fetchall()


def sl_source_label(r):
    return "%s (%s)" % (r["lnms_name"] or r["hostname"] or "unknown", r["ip"])


# ---- export writers --------------------------------------------------------
SL_COLS = ("received", "reported", "severity", "facility", "source_ip", "device", "host", "program", "tag", "message")
SL_GCOLS = ("count", "first", "last", "severity", "source_ip", "device", "host", "program", "message")
SL_XCOLS = ("count", "devices_count", "devices", "first", "last", "severity", "program", "message")
SL_GROUP_MODES = (("0", "no grouping"), ("1", "group repetitions per device"), ("2", "group repetitions across devices"))
# numbers standing alone (-12.34, 514): not inside a word, a port name (Gi1/0/2), an IP / MAC address or a time
SL_NUM_RE = "(?<![[:alnum:]_/.:#-])-?[0-9]+([.][0-9]+)?(?![[:alnum:]_/.:])"
SL_GROUP_CONCAT_MAX = 65535


def sl_untab(text):
    """rsyslog writes the tab character as #011."""
    return text.replace("#011", "\t") if text and "#011" in text else (text or "")


def sl_gmode(grp):
    """Export grouping value -> (mode 0 none / 1 per device / 2 across devices, numbers merged).
    Stored in export_jobs.grp as mode + 10 if numbers are merged (old values 0 and 1 unchanged)."""
    try:
        g = int(grp)
    except (TypeError, ValueError):
        g = 1 if grp else 0
    return g % 10 if g % 10 in (0, 1, 2) else 1, g >= 10


def sl_gmode_label(grp):
    mode, norm = sl_gmode(grp)
    return dict(SL_GROUP_MODES)[str(mode)] + (", numbers merged" if norm and mode else "")


def _sl_group_sql(mode, norm):
    key = "REGEXP_REPLACE(m.msg, '%s', '#')" % SL_NUM_RE if norm else "m.msg"
    if mode == 2:
        sel = ("SELECT COUNT(*) AS n, COUNT(DISTINCT m.source_id) AS ndev, "
               "GROUP_CONCAT(DISTINCT COALESCE(NULLIF(s.lnms_name, ''), s.ip) ORDER BY COALESCE(NULLIF(s.lnms_name, ''), s.ip) "
               "SEPARATOR ', ') AS devices, MIN(m.received) AS first, MAX(m.received) AS last, m.sev, m.program, "
               "MIN(%s) AS msg, MIN(m.msg) AS example FROM syslog_msgs m JOIN syslog_sources s ON s.id = m.source_id WHERE " % key)
        grp = " GROUP BY m.sev, m.program, MD5(%s)" % key
    else:
        sel = ("SELECT COUNT(*) AS n, MIN(m.received) AS first, MAX(m.received) AS last, m.sev, m.program, "
               "MIN(%s) AS msg, MIN(m.msg) AS example, s.ip, s.lnms_name AS device, MIN(m.host) AS host FROM syslog_msgs m "
               "JOIN syslog_sources s ON s.id = m.source_id WHERE " % key)
        grp = " GROUP BY m.source_id, m.sev, m.program, MD5(%s)" % key
    return sel, grp


def sl_cols(grp):
    mode, norm = sl_gmode(grp)
    cols = {0: SL_COLS, 1: SL_GCOLS, 2: SL_XCOLS}[mode]
    return cols + ("example",) if (norm and mode) else cols


def _sl_row(r, grp):
    mode, norm = sl_gmode(grp)
    if mode == 1:
        row = [int(r["n"]), str(r["first"])[:19], str(r["last"])[:19], SEVERITIES[r["sev"]], r["ip"], r["device"] or "",
               r["host"] or "", r["program"], sl_untab(r["msg"])]
    elif mode == 2:
        row = [int(r["n"]), int(r["ndev"]), r["devices"] or "", str(r["first"])[:19], str(r["last"])[:19], SEVERITIES[r["sev"]],
               r["program"], sl_untab(r["msg"])]
    else:
        return [str(r["received"])[:23], str(r["reported"] or ""), SEVERITIES[r["sev"]],
                FACILITIES[r["fac"]] if r["fac"] < len(FACILITIES) else str(r["fac"]), r["ip"], r["device"] or "",
                r["host"], r["program"], r["tag"], sl_untab(r["msg"])]
    if norm:
        row.append(sl_untab(r["example"]))
    return row


def sl_count(conn, p, group=False, cap=None):
    where, a = sl_where(p)
    mode, norm = sl_gmode(group)
    if mode:
        sel, grp = _sl_group_sql(mode, norm)
        q = "SELECT COUNT(*) AS n FROM (SELECT 1 FROM syslog_msgs m JOIN syslog_sources s ON s.id = m.source_id WHERE %s%s%s) x" % (
            where, grp, " LIMIT %d" % cap if cap else "")
    else:
        q = "SELECT COUNT(*) AS n FROM (SELECT 1 FROM syslog_msgs m JOIN syslog_sources s ON s.id = m.source_id WHERE %s%s) x" % (
            where, " LIMIT %d" % cap if cap else "")
    with conn.cursor() as cur:
        cur.execute(q, a)
        return int(cur.fetchone()["n"])


def sl_coverage(conn, p):
    """Real coverage of a filter: messages, devices (sources), first and last message."""
    where, a = sl_where(p)
    with conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) AS n, COUNT(DISTINCT m.source_id) AS ndev, MIN(m.received) AS first, MAX(m.received) AS last "
                    "FROM syslog_msgs m JOIN syslog_sources s ON s.id = m.source_id WHERE " + where, a)
        r = cur.fetchone()
    return {"messages": int(r["n"] or 0), "devices": int(r["ndev"] or 0),
            "first": str(r["first"])[:19] if r["first"] else "", "last": str(r["last"])[:19] if r["last"] else ""}


def sl_coverage_text(cov, lines=None, grp=None):
    t = "%d message(s) from %d device(s), first %s, last %s" % (
        cov["messages"], cov["devices"], cov["first"] or "-", cov["last"] or "-")
    if lines is not None:
        t += ", %d line(s)" % lines
    if grp is not None:
        t += " (%s)" % sl_gmode_label(grp)
    return t


def sl_export_rows(conn, p, group, batch=5000):
    """Yield the rows of an export (server-side cursor, constant memory)."""
    import pymysql
    where, a = sl_where(p)
    mode, norm = sl_gmode(group)
    if mode:
        sel, grp = _sl_group_sql(mode, norm)
        q = sel + where + grp + " ORDER BY last DESC"
    else:
        q = SL_SELECT + where + " ORDER BY m.received, m.id"
    with conn.cursor() as cur:
        cur.execute("SET SESSION group_concat_max_len = %d" % SL_GROUP_CONCAT_MAX)
    with conn.cursor(pymysql.cursors.SSDictCursor) as cur:
        cur.execute(q, a)
        while True:
            rows = cur.fetchmany(batch)
            if not rows:
                break
            for r in rows:
                yield _sl_row(r, group)


def _sl_txt_line(r, mode, norm):
    if mode == 1:
        rep_txt = "x%d (%s .. %s)" % (r[0], r[1], r[2]) if r[0] > 1 else r[2]
        line = "%s [%s] %s %s %s: %s" % (rep_txt, r[3], r[4], r[5] or r[6], r[7], r[8])
    elif mode == 2:
        rep_txt = "x%d (%s .. %s)" % (r[0], r[3], r[4]) if r[0] > 1 else r[4]
        line = "%s [%s] %d device(s): %s - %s: %s" % (rep_txt, r[5], r[1], r[2], r[6], r[7])
    else:
        return "%s [%s/%s] %s %s %s: %s" % (r[0], r[2], r[3], r[4], r[5] or r[6], r[7], r[9])
    return line + ("\n    example: %s" % r[-1] if norm else "")


def sl_write_export(fh_path, fmt, rows_iter, p, group, cov=None, nrows=None):
    """Write an export file, coverage first. Return the number of rows.
    cov: sl_coverage(); nrows: number of lines, needed for xlsx only (text formats count while writing)."""
    import shutil
    import tempfile
    mode, norm = sl_gmode(group)
    cols = sl_cols(group)
    head = "NetCmd syslog export - %s - %s - %s" % (now(), sl_describe(p), sl_gmode_label(group))
    n = 0
    if fmt == "xlsx":
        from openpyxl import Workbook
        wb = Workbook(write_only=True)
        ws = wb.create_sheet("syslog")
        ws.append([head])
        if cov is not None:
            ws.append(["Coverage: " + sl_coverage_text(cov, nrows)])
        ws.append(list(cols))
        for r in rows_iter:
            ws.append([("'" + v) if isinstance(v, str) and v[:1] in "=+-@" else v for v in r])
            n += 1
        ws.append([])
        ws.append([EXPORT_MARK])
        wb.save(fh_path)
        return n
    fd, body = tempfile.mkstemp(suffix=".part", dir=os.path.dirname(fh_path) or None)
    os.close(fd)
    try:
        with open(body, "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh) if fmt == "csv" else None
            for r in rows_iter:
                if fmt == "csv":
                    w.writerow(r)
                elif fmt == "jsonl":
                    fh.write(json.dumps(dict(zip(cols, r)), ensure_ascii=False) + "\n")
                else:
                    fh.write(_sl_txt_line(r, mode, norm) + "\n")
                n += 1
        cov_txt = sl_coverage_text(cov, n) if cov is not None else ""
        with open(fh_path, "w", encoding="utf-8", newline="") as out:
            if fmt == "csv":
                out.write("\ufeff# " + head + "\n")
                if cov_txt:
                    out.write("# Coverage: " + cov_txt + "\n")
                csv.writer(out).writerow(cols)
            elif fmt == "jsonl":
                out.write(json.dumps({"summary": dict(cov or {}, lines=n, filter=sl_describe(p), grouping=sl_gmode_label(group),
                                                      generated=now())}, ensure_ascii=False) + "\n")
            else:
                out.write("# " + head + "\n")
                if cov_txt:
                    out.write("# Coverage: " + cov_txt + "\n")
            with open(body, "r", encoding="utf-8", newline="") as fi:
                shutil.copyfileobj(fi, out)
            if fmt != "jsonl":
                out.write("# " + EXPORT_MARK + "\n")
    finally:
        os.remove(body)
    return n


def sl_export_threshold(st=None):
    st = st or get_settings()
    try:
        return max(1000, min(1000000, int(st.get("sl_export_threshold") or 10000)))
    except ValueError:
        return 10000


def sl_export_recommended():
    """Advised direct-export threshold from the memory of the server."""
    try:
        mem = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / (1024 ** 3)
    except (ValueError, OSError):
        mem = 4
    cpu = os.cpu_count() or 1
    rec = 10000 if mem < 8 else (25000 if mem < 16 else 50000)
    return rec, "%.0f GB RAM, %d CPU" % (mem, cpu)


def sl_job_run(job):
    """Run one background export job (netcmd-syslog service). Return (status, rows, file, size, error)."""
    import gzip
    import shutil
    p = sl_params_load(job["params"])
    os.makedirs(EXPORT_DIR, exist_ok=True)
    path = os.path.join(EXPORT_DIR, "syslog-%d-%s.%s" % (job["id"], datetime.now().strftime("%Y%m%d-%H%M%S"), job["fmt"]))
    conn = sl_db()
    try:
        cov = sl_coverage(conn, p)
        nrows = sl_count(conn, p, group=job["grp"]) if job["fmt"] == "xlsx" else None
        n = sl_write_export(path, job["fmt"], sl_export_rows(conn, p, job["grp"]), p, job["grp"], cov=cov, nrows=nrows)
    finally:
        conn.close()
    if os.path.getsize(path) > SL_GZIP_ABOVE:
        with open(path, "rb") as fi, gzip.open(path + ".gz", "wb", compresslevel=6) as fo:
            shutil.copyfileobj(fi, fo)
        os.remove(path)
        path += ".gz"
    return n, path, os.path.getsize(path), cov


def sl_jobs_loop():
    """netcmd-syslog: background exports, export cleanup."""
    try:
        os.nice(10)
    except OSError:
        pass
    while True:
        try:
            with db() as conn:
                job = conn.execute("SELECT * FROM export_jobs WHERE status = 'queued' ORDER BY id LIMIT 1").fetchone()
                job = dict(job) if job else None
            if job:
                with db_lock, db() as conn:
                    conn.execute("UPDATE export_jobs SET status = 'running' WHERE id = ?", (job["id"],))
                try:
                    n, path, size, cov = sl_job_run(job)
                    with db_lock, db() as conn:
                        conn.execute("UPDATE export_jobs SET status = 'done', rows = ?, file = ?, size = ?, finished = ? WHERE id = ?",
                                     (n, path, size, now(), job["id"]))
                    to, _bad = parse_recipients(job["mail_to"])
                    if to:
                        link = job["base_url"].rstrip("/") + "/syslog/exports/%d/download" % job["id"]
                        mail_send(to, "NetCmd syslog export #%d ready" % job["id"],
                                  "Your syslog export #%d is ready: %d line(s), %s, format %s.\n\nCoverage: %s\n\n"
                                  "Download (NetCmd admin sign-in): %s\n"
                                  "Kept %s days.\n\nFilter: %s\n\n-- \n%s" % (
                                      job["id"], n, human_bytes(size), job["fmt"], sl_coverage_text(cov, n, job["grp"]), link,
                                      get_settings().get("sl_export_keep_days", "7"),
                                      sl_describe(sl_params_load(job["params"])), EXPORT_MARK), source="syslog export")
                except Exception as e:
                    with db_lock, db() as conn:
                        conn.execute("UPDATE export_jobs SET status = 'error', error = ?, finished = ? WHERE id = ?",
                                     (str(e)[:500], now(), job["id"]))
                continue
            # cleanup of old export files
            try:
                keep = max(1, int(get_settings().get("sl_export_keep_days") or 7))
            except ValueError:
                keep = 7
            with db_lock, db() as conn:
                for r in conn.execute("SELECT id, file FROM export_jobs WHERE created < ?", (ts_minus(keep * 1440),)).fetchall():
                    if r["file"] and os.path.exists(r["file"]):
                        os.remove(r["file"])
                    conn.execute("DELETE FROM export_jobs WHERE id = ?", (r["id"],))
        except Exception as e:
            sys.stderr.write("netcmd-syslog: export job error: %s\n" % e)
        time.sleep(10)


def sl_rules_check():
    """Evaluate the enabled syslog alert rules (every minute, netcmd-syslog)."""
    with db() as conn:
        rules = [dict(r) for r in conn.execute("SELECT * FROM syslog_rules WHERE enabled = 1").fetchall()]
    if not rules:
        return
    c = sl_db()
    try:
        for r in rules:
            p = sl_params_load(r["params"])
            since = datetime.now() - timedelta(minutes=max(1, r["window_min"]))
            where, a = sl_where(p, since=since)
            with c.cursor() as cur:
                cur.execute("SELECT COUNT(*) AS n FROM syslog_msgs m JOIN syslog_sources s ON s.id = m.source_id WHERE " + where, a)
                n = int(cur.fetchone()["n"])
                fire = n >= max(1, r["min_count"])
                if fire and r["last_fired"]:
                    fire = r["last_fired"] < ts_minus(max(0, r["cooldown_min"]))
                if fire:
                    cur.execute(SL_SELECT + where + " ORDER BY m.received DESC LIMIT 20", a)
                    sample = cur.fetchall()
            with db_lock, db() as conn:
                conn.execute("UPDATE syslog_rules SET last_check = ?, last_count = ? WHERE id = ?", (now(), n, r["id"]))
            if not fire:
                continue
            to, _bad = parse_recipients(r["recipients"] or get_settings().get("notify_to", ""))
            lines = ["Syslog alert rule: %s" % r["name"], "%d message(s) in the last %d minute(s) (threshold %d)." % (
                n, r["window_min"], r["min_count"]), "Filter: %s" % sl_describe(dict(p, **{"from": since, "to": None})), "",
                "Latest messages:"]
            for m in sample:
                lines.append("%s [%s] %s %s %s: %s" % (str(m["received"])[:19], SEVERITIES[m["sev"]], m["ip"],
                                                      m["device"] or m["host"], m["program"], m["msg"][:500]))
            lines += ["", "-- ", EXPORT_MARK]
            subject = "%s Syslog: %s (%d)" % (get_settings().get("notify_prefix", "").strip(), r["name"], n)
            ok, _e = mail_send(to, subject.strip(), "\n".join(lines), source="syslog rule")
            with db_lock, db() as conn:
                conn.execute("UPDATE syslog_rules SET last_fired = ?, fired = fired + 1 WHERE id = ?", (now(), r["id"]))
    finally:
        c.close()


def sl_rules_loop():
    while True:
        try:
            sl_rules_check()
        except Exception as e:
            sys.stderr.write("netcmd-syslog: alert rules error: %s\n" % e)
        time.sleep(60)


# ---- LibreNMS alert transport, created by NetCmd ----------------------------
LNMS_TRANSPORT_NAME = "NetCmd mail"
LNMS_OPERATION_NAME = "NetCmd mail"


def notify_token_ensure():
    """Return the notify token, creating one if needed."""
    st = get_settings()
    tok = _dec(st.get("notify_token_enc", "")) if st.get("notify_token_enc") else ""
    if tok and hashlib.sha256(tok.encode()).hexdigest() == st.get("notify_token"):
        return tok
    tok = secrets.token_urlsafe(32)
    save_settings({"notify_token": hashlib.sha256(tok.encode()).hexdigest(), "notify_token_enc": cred_enc(tok)})
    return tok


def lnms_transport_config(token):
    return {"api-method": "POST", "api-as-form": None, "api-url": "http://127.0.0.1:%s/api/notify" % PORT,
            "api-options": None, "api-headers": "X-NetCmd-Token=" + token,
            "api-body": NOTIFY_BODY_TEMPLATE, "api-auth-username": None, "api-auth-password": None}


def _is_netcmd_transport(row):
    try:
        cfg = json.loads(row.get("transport_config") or "{}")
    except ValueError:
        return False
    return row.get("transport_type") == "api" and "/api/notify" in str(cfg.get("api-url", "")) \
        and ":%s/" % PORT in str(cfg.get("api-url", ""))


def lnms_transport_status():
    """(transport row or None, operation id or None, rules without notification, error)."""
    try:
        conn = lnms_db()
    except Exception as e:
        return None, None, None, "LibreNMS database not reachable: %s" % e
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT transport_id, transport_name, transport_type, is_default, transport_config FROM alert_transports")
            tr = next((r for r in cur.fetchall() if _is_netcmd_transport(r)), None)
            op_id, free = None, None
            cur.execute("SHOW TABLES LIKE 'alert_operations'")
            if cur.fetchone() and tr:
                cur.execute("SELECT DISTINCT s.alert_operation_id AS id FROM alert_operation_segments s "
                            "JOIN alert_operation_transport_map m ON m.segment_id = s.id "
                            "WHERE m.target_type = 'single' AND m.transport_or_group_id = %s", (tr["transport_id"],))
                r = cur.fetchone()
                op_id = r["id"] if r else None
                try:
                    cur.execute("SELECT COUNT(*) AS n FROM alert_rules WHERE alert_operation_id IS NULL AND disabled = 0")
                    free = cur.fetchone()["n"]
                except Exception:
                    free = None
        return tr, op_id, free, ""
    except Exception as e:
        return None, None, None, "LibreNMS database: %s" % e
    finally:
        conn.close()


def lnms_transport_create(attach_rules=False):
    """Create or update the NetCmd API transport (default transport) and, on LibreNMS versions with
    alert operations, an operation 'NetCmd mail' that sends through it. Return (message, error)."""
    token = notify_token_ensure()
    cfg = json.dumps(lnms_transport_config(token))
    done = []
    try:
        conn = lnms_db()
    except Exception as e:
        return "", "LibreNMS database not reachable: %s" % e
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT transport_id, transport_name, transport_type, transport_config FROM alert_transports")
            tr = next((r for r in cur.fetchall() if _is_netcmd_transport(r)), None)
            if tr:
                tid = tr["transport_id"]
                cur.execute("UPDATE alert_transports SET transport_config = %s, is_default = 1 WHERE transport_id = %s",
                            (cfg, tid))
                done.append("transport '%s' updated" % tr["transport_name"])
            else:
                cur.execute("INSERT INTO alert_transports (transport_name, transport_type, is_default, transport_config) "
                            "VALUES (%s, 'api', 1, %s)", (LNMS_TRANSPORT_NAME, cfg))
                tid = cur.lastrowid
                done.append("transport '%s' created" % LNMS_TRANSPORT_NAME)
            cur.execute("SHOW TABLES LIKE 'alert_operations'")
            if cur.fetchone():
                cur.execute("SELECT DISTINCT s.alert_operation_id AS id FROM alert_operation_segments s "
                            "JOIN alert_operation_transport_map m ON m.segment_id = s.id "
                            "WHERE m.target_type = 'single' AND m.transport_or_group_id = %s", (tid,))
                r = cur.fetchone()
                if r:
                    op_id = r["id"]
                else:
                    cur.execute("INSERT INTO alert_operations (name, default_operation_step_duration_seconds, "
                                "notifications_suppressed) VALUES (%s, NULL, 0)", (LNMS_OPERATION_NAME,))
                    op_id = cur.lastrowid
                    cur.execute("INSERT INTO alert_operation_segments (alert_operation_id, position, operation_phase, "
                                "escalation_step_from, escalation_step_to, start_in_seconds, step_duration_seconds) "
                                "VALUES (%s, 0, 'problem', 1, NULL, 0, 0)", (op_id,))
                    seg = cur.lastrowid
                    cur.execute("INSERT INTO alert_operation_transport_map (segment_id, transport_or_group_id, target_type) "
                                "VALUES (%s, %s, 'single')", (seg, tid))
                    done.append("operation '%s' created" % LNMS_OPERATION_NAME)
                if attach_rules:
                    n = cur.execute("UPDATE alert_rules SET alert_operation_id = %s WHERE alert_operation_id IS NULL", (op_id,))
                    done.append("%d alert rule(s) now notify through it" % n)
        conn.commit()
    except Exception as e:
        conn.rollback()
        return "", "LibreNMS not updated (%s). Run the NetCmd installer again to grant the rights, or use the manual setup below." % e
    finally:
        conn.close()
    return "LibreNMS: " + ", ".join(done) + ".", ""


ALERT_STATES = {"0": "RECOVERED", "1": "ALERT", "2": "ACKNOWLEDGED", "3": "WORSE", "4": "BETTER"}


def parse_notify_body(raw):
    """LibreNMS API transport body: 'key=value' lines, a line '---', then the alert message as is."""
    fields, msg = {}, ""
    head, sep, rest = raw.partition("\n---\n") if "\n---\n" in raw else (raw, "", "")
    if raw.startswith("---\n"):
        head, rest = "", raw[4:]
    for ln in head.splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            fields[k.strip().lower()] = v.strip()
        elif ln.strip() and not sep:
            msg += ln + "\n"
    msg = (rest if sep or raw.startswith("---\n") else msg).strip("\n")
    return fields, msg


def notify_mail(fields, msg):
    """Subject and plain-text body of a LibreNMS alert."""
    st = get_settings()
    state = ALERT_STATES.get(fields.get("state", ""), fields.get("state", ""))
    title = fields.get("title") or "LibreNMS alert"
    subject = ("%s %s" % (st.get("notify_prefix", "").strip(), title)).strip()
    dev = fields.get("sysname") or fields.get("hostname") or ""
    if fields.get("sysname") and fields.get("hostname") and fields["sysname"] != fields["hostname"]:
        dev = "%s (%s)" % (fields["sysname"], fields["hostname"])
    lines = [title, ""]
    for label, val in (("Device", dev), ("State", state), ("Severity", fields.get("severity", "")),
                       ("Rule", fields.get("rule", "")), ("Time", fields.get("timestamp", ""))):
        if val:
            lines.append("%-9s %s" % (label + ":", val))
    if msg:
        lines += ["", msg]
    lines += ["", "-- ", EXPORT_MARK]
    return subject, "\n".join(lines)


def oxidized_config():
    import yaml

    class _Loader(yaml.SafeLoader):
        pass

    def _any_tag(loader, _suffix, node):
        if isinstance(node, yaml.ScalarNode):
            return loader.construct_scalar(node)
        if isinstance(node, yaml.SequenceNode):
            return loader.construct_sequence(node)
        return loader.construct_mapping(node)

    _Loader.add_multi_constructor("!", _any_tag)
    with open(OXIDIZED_CONFIG, encoding="utf-8") as fh:
        return yaml.load(fh, Loader=_Loader) or {}


OX_MODEL_MAP = {"iosxe": "ios", "iosxr": "iosxr", "nxos": "nxos", "pfsense": "pfsense"}


def oxidized_auth(os_name):
    """Account and SSH port of an Oxidized model (LibreNMS OS name), top-level values as default."""
    cfg = oxidized_config()
    models = cfg.get("models") or {}
    model = models.get(os_name) or models.get(OX_MODEL_MAP.get(os_name, "")) or {}
    variables = dict(cfg.get("vars") or {})
    variables.update(model.get("vars") or {})
    enable = variables.get("enable")
    auth = {
        "user": str(model.get("username") or cfg.get("username") or ""),
        "password": str(model.get("password") or cfg.get("password") or ""),
        "enable_mode": bool(enable),
        "enable_password": enable if isinstance(enable, str) else "",
    }
    port = variables.get("ssh_port")
    try:
        port = int(port) if port else None
    except (TypeError, ValueError):
        port = None
    return auth, port


_lnms_ports = {"time": 0.0, "map": {}}


def lnms_ssh_ports():
    """Per-device SSH port set in LibreNMS (as sent to Oxidized): {ip or hostname: port}."""
    if time.time() - _lnms_ports["time"] < 600:
        return _lnms_ports["map"]
    ports = {}
    try:
        r = requests.get(LIBRENMS_URL + "/api/v0/oxidized", headers={"X-Auth-Token": LIBRENMS_TOKEN}, timeout=15)
        if r.status_code == 200:
            for n in r.json() if isinstance(r.json(), list) else []:
                p = n.get("ssh_port")
                if p:
                    for k in (n.get("ip"), n.get("hostname")):
                        if k:
                            ports[k] = int(p)
    except Exception:
        pass
    _lnms_ports.update(time=time.time(), map=ports)
    return ports


def collector_access(col):
    """(auth, ssh port, account label) of a collector: stored account or Oxidized account."""
    if col.get("cred_id"):
        with db() as conn:
            row = conn.execute("SELECT * FROM ipm_credentials WHERE id=?", (col["cred_id"],)).fetchone()
        if row is None:
            raise TraceError("Stored account #%s not found" % col["cred_id"])
        auth = {"user": row["username"], "password": cred_dec(row["secret"]),
                "enable_mode": bool(row["enable_mode"]), "enable_password": cred_dec(row["enable_secret"])}
        label, ox_port = row["label"], None
        try:
            _a, ox_port = oxidized_auth(col.get("os") or "")
        except Exception:
            ox_port = None
    else:
        auth, ox_port = oxidized_auth(col.get("os") or "")
        label = "Oxidized (%s)" % auth["user"]
        if not auth["user"]:
            raise TraceError("No account in the Oxidized configuration")
    port = col.get("port") or lnms_ssh_ports().get(col["ip"]) or ox_port or 22
    return auth, int(port), label


# ---- Collection on one device ---------------------------------------------
def _cli_ok(out):
    return not any(m in out for m in ERR_MARKERS)


def parse_arp_all(output, vrf):
    """'show ip arp [vrf X]' -> [{vrf, ip, mac, intf, local}] (Incomplete entries skipped)."""
    rows = []
    for ln in output.splitlines():
        m = IPM_ARP_RE.match(ln)
        if m:
            rows.append({"vrf": vrf, "ip": m.group(1), "mac": mac12(m.group(3)), "intf": m.group(4),
                         "local": m.group(2) == "-"})
    return rows


def parse_mac_table_all(output):
    """MAC address table -> [{vlan, mac, type, port}] without CPU / multi-port entries."""
    rows = []
    for ln in output.splitlines():
        m = IPM_MACTAB_RE.match(ln)
        if not m:
            continue
        vlan, mac, typ, rest = m.group(1), mac12(m.group(2)), m.group(3), m.group(4)
        if not re.search(r"dynamic|static|secure|learned", typ + " " + rest, re.IGNORECASE):
            continue
        tokens = rest.split()
        port = tokens[-1] if tokens else ""
        if "," in rest or port.upper() in IPM_NON_PORTS or not re.match(r"^[A-Za-z]", port):
            continue
        rows.append({"vlan": vlan if vlan.isdigit() else "", "mac": mac, "type": typ.lower(), "port": if_key(port)})
    return rows


def detect_vrfs(conn, prompt, parts, col_ovr, st):
    """VRF list with the fallback chain; return (command used or 'none', [vrf names])."""
    excluded = {v.strip() for v in (col_ovr.get("vrf_exclude") or "").split(",") if v.strip()}
    if col_ovr.get("vrf_mode") == "none":
        return "none", []
    if col_ovr.get("vrf_mode") == "manual":
        return "manual", [v.strip() for v in (col_ovr.get("vrf_list") or "").split(",")
                          if v.strip() and VRF_NAME_RE.match(v.strip()) and v.strip() not in excluded]
    field = (col_ovr.get("vrf_field") or st.get("vrf_field") or "Name").strip()
    cmds = [col_ovr.get("vrf_cmd") or st.get("vrf_cmd") or "show vrf brief", st.get("ipm_vrf_fallback") or "show ip vrf brief"]
    for cmd in dict.fromkeys(c.strip() for c in cmds if c and c.strip()):
        out = _show(conn, cmd, prompt, parts)
        if _cli_ok(out):
            return cmd, [v for v in parse_vrf_list(out, field) if v not in excluded]
    return "none", []


PO_LINE_RE = re.compile(r"^\s*\d+\s+(Po\d+)\(")
PO_MEMBER_RE = re.compile(r"\b([A-Za-z][A-Za-z\-]*\d+(?:/\d+)*)\([A-Za-z]+\)")


def parse_etherchannel_summary(output):
    """'show etherchannel summary' -> {Po: [member interfaces]} (continuation lines included)."""
    groups, cur = {}, None
    for ln in output.splitlines():
        m = PO_LINE_RE.match(ln)
        if m:
            cur = if_key(m.group(1))
            groups[cur] = [if_key(x) for x in PO_MEMBER_RE.findall(ln[m.end():])]
        elif cur and ln[:1].isspace() and PO_MEMBER_RE.search(ln):
            groups[cur] += [if_key(x) for x in PO_MEMBER_RE.findall(ln)]
        elif ln.strip():
            cur = None
    return groups


def short_name(name):
    return re.split(r"[.(\s]", (name or "").strip().lower())[0]


def name_matches(nbr_name, names):
    """CDP / LLDP device id against known switch names (LLDP truncates the id to about 20 characters)."""
    n = short_name(nbr_name)
    if not n:
        return False
    if n in names:
        return True
    return len(n) >= 12 and any(x.startswith(n) for x in names)


def ipm_l2_sources(conn):
    """(IPs, short names) of the devices whose MAC table is known: L2 collectors and LibreNMS FDB devices."""
    ips, names = set(), set()
    for r in conn.execute("SELECT ip, name FROM ipm_collectors WHERE enabled=1 AND role_l2=1").fetchall():
        ips.add(r["ip"])
        names.add(short_name(r["name"]))
    try:
        for ident in json.loads(get_setting_db(conn, "ipm_lnms_fdb_devs") or "[]"):
            (ips if is_ipv4(ident) else names).add(ident if is_ipv4(ident) else short_name(ident))
    except ValueError:
        pass
    names.discard("")
    return ips, names


def nbr_is_switch(n, src_ips, src_names):
    """
    Neighbor leading to other MAC addresses: a device whose MAC table is collected (L2 collector, LibreNMS FDB),
    or a Cisco switch / router announced by CDP. An ESXi host announces itself as 'Switch' too (platform
    'VMware ESXi'): it stays a possible final location, as an IP phone or an access point.
    """
    if (n.get("ip") and n["ip"] in src_ips) or name_matches(n.get("name"), src_names):
        return True
    plat, caps = (n.get("platform") or "").lower(), (n.get("caps") or "").lower()
    return plat.startswith("cisco") and ("switch" in caps or "router" in caps) and "phone" not in caps


def port_is_transit(port, detect, src_ips, src_names):
    """True when the port (or one of its Port-channel members) leads to another switch (nbr_is_switch)."""
    nbr = detect.get("nbr") or {}
    ports = [port] + list((detect.get("po") or {}).get(port, []))
    return any(nbr.get(p) and nbr_is_switch(nbr[p], src_ips, src_names) for p in ports)


def collect_cisco(col, want_l3, want_l2, st):
    """One SSH/Telnet session: ARP tables (L3) and/or MAC table (L2). Return a result dict."""
    res = {"ip": col["ip"], "ok": False, "error": "", "name": col.get("name") or col["ip"], "arp": [], "mac": [],
           "trunks": [], "local": set(), "detect": dict(col.get("detect") or {}), "output": "", "out_l3": "", "out_l2": "", "l3": want_l3,
           "l2": want_l2}
    ovr = col.get("ovr") or {}
    try:
        auth, port, _label = collector_access(col)
    except Exception as exc:
        res["error"] = "Account: %s" % exc
        return res
    conn, _proto, err = _connect_any(col["ip"], auth, col.get("transport") or "auto", port=port,
                                     family=os_family(col.get("os") or ""))
    if conn is None:
        res["error"] = err
        return res
    parts, split = [], None
    try:
        res["name"] = device_name(conn) or res["name"]
        try:
            err = enter_enable(conn, auth, parts)
        except ReadTimeout:
            err = "Enable failed: no prompt received"
        if err:
            res["error"] = err
            return res
        prompt = conn.find_prompt().strip()
        fam = getattr(conn, "nc_family", "ios")
        if fam != "ios":
            split = _collect_other(conn, fam, res, parts, prompt, want_l3, want_l2, st)
            res["ok"] = True
            return res
        _show(conn, "terminal length 0", prompt, parts)
        det = res["detect"]
        if want_l3:
            age = ts_age_min(det.get("vrf_ts"))
            if age is None or age > 60 * ipm_settings_int(st, "ipm_detect_hours") or det.get("vrf_error"):
                det["vrf_cmd"], det["vrfs"] = detect_vrfs(conn, prompt, parts, ovr, st)
                det["vrf_ts"], det["vrf_error"] = now(), ""
            arp_cmd = (ovr.get("arp_cmd") or st.get("ipm_arp_cmd") or "show ip arp").strip()
            arp_vrf_cmd = (ovr.get("arp_vrf_cmd") or st.get("ipm_arp_vrf_cmd") or "show ip arp vrf {vrf}").strip()
            out = _show(conn, arp_cmd, prompt, parts)
            if not _cli_ok(out):
                raise TraceError("ARP command rejected: " + arp_cmd)
            res["arp"] += parse_arp_all(out, "")
            for v in det.get("vrfs") or []:
                out = _show(conn, arp_vrf_cmd.replace("{vrf}", v), prompt, parts)
                if _cli_ok(out):
                    res["arp"] += parse_arp_all(out, v)
                else:
                    det["vrf_error"] = "ARP rejected for VRF %s" % v
            res["local"] |= {a["mac"] for a in res["arp"] if a["local"]}
        split = len(parts)
        if want_l2:
            mac_cmd = (ovr.get("mac_cmd") or st.get("ipm_mac_cmd") or "show mac address-table").strip()
            out = _show(conn, mac_cmd, prompt, parts)
            if not _cli_ok(out) and mac_cmd == "show mac address-table":
                out = _show(conn, "show mac-address-table", prompt, parts)
            if not _cli_ok(out):
                raise TraceError("MAC table command rejected: " + mac_cmd)
            res["mac"] = parse_mac_table_all(out)
            res["trunks"] = sorted(parse_trunks(_show(conn, "show interfaces trunk", prompt, parts)))
            age = ts_age_min(det.get("nbr_ts"))
            if age is None or age > 60 * ipm_settings_int(st, "ipm_nbr_hours") or "nbr" not in det:
                nbr = {}
                cdp_out = _show(conn, "show cdp neighbors detail", prompt, parts)
                if _cli_ok(cdp_out):
                    for p, n in parse_cdp_detail(cdp_out).items():
                        nbr[p] = {"ip": n["ip"], "name": n["device"], "platform": n["platform"], "caps": n["capabilities"]}
                lldp_out = _show(conn, "show lldp neighbors", prompt, parts)
                if _cli_ok(lldp_out):
                    for p, name in parse_lldp_table(lldp_out).items():
                        nbr.setdefault(p, {"ip": "", "name": name, "platform": "lldp"})
                po_out = _show(conn, "show etherchannel summary", prompt, parts)
                det["po"] = parse_etherchannel_summary(po_out) if _cli_ok(po_out) else {}
                det["nbr"], det["nbr_ports"], det["nbr_ts"] = nbr, sorted(nbr), now()
            out = _show(conn, "show interfaces | include bia", prompt, parts)
            for m in IPM_BIA_RE.finditer(out):
                for bia in m.groups():
                    if bia:
                        res["local"].add(mac12(bia))
        res["ok"] = True
        return res
    except TraceError as exc:
        res["error"] = str(exc)
        return res
    except Exception as exc:
        res["error"] = "Session error: %s" % _last_line(exc)
        return res
    finally:
        cut = split if split is not None else len(parts)
        res["out_l3"] = "\n".join(parts[:cut]) if want_l3 else ""
        res["out_l2"] = "\n".join(parts[cut:] if want_l3 else parts) if want_l2 else ""
        res["output"] = res["out_l3"] or res["out_l2"]
        try:
            conn.disconnect()
        except Exception:
            pass


def collect_pfsense(col, st):
    """pfSense ARP table over SSH (exec, no shell menu): arp --libxo json -an."""
    res = {"ip": col["ip"], "ok": False, "error": "", "name": col.get("name") or col["ip"], "arp": [], "mac": [],
           "trunks": [], "local": set(), "detect": dict(col.get("detect") or {}), "output": "", "out_l3": "", "out_l2": "",
           "l3": True, "l2": False}
    try:
        auth, port, _label = collector_access(col)
        import paramiko
        cli = paramiko.SSHClient()
        cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        cli.connect(col["ip"], port=port, username=auth["user"], password=auth["password"], timeout=CONN_TIMEOUT,
                    auth_timeout=CONN_TIMEOUT, banner_timeout=CONN_TIMEOUT, look_for_keys=False, allow_agent=False)
        try:
            _i, out, _e = cli.exec_command("arp --libxo json -an", timeout=CMD_TIMEOUT)
            data = out.read().decode("utf-8", "replace")
        finally:
            cli.close()
        entries = json.loads(data).get("arp", {}).get("arp-cache", [])
        for e in entries:
            mac = mac12(e.get("mac-address"))
            if not mac or not is_ipv4(e.get("ip-address")):
                continue
            local = bool(e.get("permanent"))
            res["arp"].append({"vrf": "", "ip": e["ip-address"], "mac": mac, "intf": e.get("interface", ""), "local": local})
            if local:
                res["local"].add(mac)
        res["detect"].update(vrf_cmd="none", vrfs=[], vrf_ts=now(), vrf_error="")
        res["output"] = res["out_l3"] = "$ arp --libxo json -an  (%d entries)\n%s" % (len(res["arp"]), data)
        res["ok"] = True
    except Exception as exc:
        res["error"] = _last_line(exc)
    return res


# ---- LibreNMS import ------------------------------------------------------
def lnms_ap_names():
    """(short names of the LibreNMS devices of type wireless, {"switch ip|port": AP name} from the LibreNMS
    CDP / LLDP links towards these access points)."""
    names, ports = set(), {}
    with lnms_db() as c, c.cursor() as cur:
        cur.execute("SELECT sysName, hostname, display FROM devices WHERE type='wireless' AND disabled=0")
        for r in cur.fetchall():
            names.update(short_name(x) for x in (r["sysName"], r["hostname"], r["display"]) if x)
        cur.execute("SELECT d.hostname, p.ifName, r.sysName, r.hostname AS rhost FROM links l "
                    "JOIN ports p ON p.port_id=l.local_port_id JOIN devices d ON d.device_id=p.device_id "
                    "JOIN devices r ON r.device_id=l.remote_device_id WHERE r.type='wireless'")
        for r in cur.fetchall():
            if r["ifName"]:
                ports["%s|%s" % (r["hostname"], if_key(r["ifName"]))] = short_name(r["sysName"] or r["rhost"])
    names.discard("")
    return sorted(names), ports


def lnms_import():
    """ARP (ipv4_mac) and FDB (ports_fdb) known by LibreNMS. Return (arp rows, mac rows, vendors, FDB devices, error)."""
    arp, macs, vendors, fdb_devs = [], [], {}, set()
    try:
        with lnms_db() as c, c.cursor() as cur:
            cur.execute("SELECT i.ipv4_address AS ip, i.mac_address AS mac, i.context_name AS vrf, d.device_id, d.os, d.type, "
                        "d.hostname, d.sysName, p.ifName FROM ipv4_mac i JOIN devices d ON d.device_id=i.device_id "
                        "LEFT JOIN ports p ON p.port_id=i.port_id WHERE d.disabled=0")
            net_os = set(OS_FILTER) | {"pfsense"}
            for r in cur.fetchall():
                mac = mac12(r["mac"])
                if mac and is_ipv4(r["ip"]) and mac != "000000000000":
                    arp.append({"vrf": r["vrf"] or "", "ip": r["ip"], "mac": mac, "intf": r["ifName"] or "",
                                "local": False, "src_ip": r["hostname"], "src_name": r["sysName"] or r["hostname"],
                                "device_id": str(r["device_id"]), "prio": 0 if r["os"] in net_os else 1,
                                "ap": 1 if (r["os"] == "unifi" and r["type"] == "wireless") else 0})
            # LibreNMS >= 2026-11: ports_fdb.vlan = VLAN number; before: ports_fdb.vlan_id -> vlans.vlan_id
            cur.execute("SHOW COLUMNS FROM ports_fdb LIKE 'vlan'")
            if cur.fetchone():
                vlan_sql, vlan_join = "f.vlan AS vlan_vlan", ""
            else:
                vlan_sql = "v.vlan_vlan"
                vlan_join = " LEFT JOIN vlans v ON v.vlan_id=f.vlan_id AND v.device_id=f.device_id"
            cur.execute("SELECT f.mac_address AS mac, %s, f.updated_at, d.device_id, d.hostname, d.sysName, p.port_id, p.ifName, "
                        "p.ifTrunk FROM ports_fdb f JOIN devices d ON d.device_id=f.device_id "
                        "JOIN ports p ON p.port_id=f.port_id%s WHERE d.disabled=0" % (vlan_sql, vlan_join))
            rows = cur.fetchall()
            cur.execute("SELECT DISTINCT local_port_id FROM links WHERE local_port_id IS NOT NULL")
            linked = {r["local_port_id"] for r in cur.fetchall()}
            # ports leading to a device whose own FDB is known: the MAC is located further on that device
            cur.execute("SELECT DISTINCT l.local_port_id FROM links l WHERE l.local_port_id IS NOT NULL AND "
                        "l.remote_device_id IN (SELECT DISTINCT device_id FROM ports_fdb)")
            to_fdb = {r["local_port_id"] for r in cur.fetchall()}
            cur.execute("SELECT DISTINCT d.hostname, d.sysName FROM devices d JOIN ports_fdb f ON f.device_id=d.device_id")
            for r in cur.fetchall():
                fdb_devs.update(x for x in (r["hostname"], r["sysName"]) if x)
            for r in rows:
                mac = mac12(r["mac"])
                if not mac or mac_is_multicast(mac):
                    continue
                seen = r["updated_at"].strftime("%Y-%m-%d %H:%M:%S") if r["updated_at"] else now()
                macs.append({"mac": mac, "vlan": str(r["vlan_vlan"] or ""), "port": if_key(r["ifName"] or ""),
                             "edge": not r["ifTrunk"] and r["port_id"] not in linked, "seen": seen,
                             "transit": r["port_id"] in to_fdb,
                             "dev_ip": r["hostname"], "dev_name": r["sysName"] or r["hostname"],
                             "device_id": str(r["device_id"])})
            try:
                cur.execute("SELECT oui, vendor FROM vendor_ouis")
                vendors = {mac12(r["oui"] + "000000")[:6]: r["vendor"] for r in cur.fetchall() if r["oui"]}
            except Exception:
                vendors = {}
        return arp, macs, vendors, sorted(fdb_devs), ""
    except Exception as exc:
        return arp, macs, vendors, sorted(fdb_devs), "LibreNMS import: %s" % _last_line(exc)


# ---- Storage --------------------------------------------------------------
def ipm_event(conn, t, typ, **kw):
    conn.execute("INSERT INTO ipm_events(ts, type, vrf, ip, mac, old_mac, device, port, vlan, source, detail) "
                 "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                 (t, typ, kw.get("vrf"), kw.get("ip"), kw.get("mac"), kw.get("old_mac"), kw.get("device"),
                  kw.get("port"), kw.get("vlan"), kw.get("source"), kw.get("detail")))


def ipm_apply_l3(conn, sightings, t, src_type, live_keys=None, grace=240, stats=None):
    """
    sightings: [{vrf, ip, mac, intf, local, src_ip, src_name, st?, prio?}]. Same IP + MAC: last seen only; IP with
    another MAC: previous episode closed as 'replaced'. LibreNMS rows never override a recent live observation;
    for one IP, only the rows of the best device class are used (prio 0: network devices, 1: others), and an IP
    on which end devices disagree is not stored.
    """
    by_key, skipped = {}, []
    for s in sightings:
        if s["mac"] and not mac_is_multicast(s["mac"]) and s["mac"] != "000000000000":
            by_key.setdefault((s["vrf"], s["ip"]), []).append(s)
    recent = ts_minus(grace)
    for (vrf, ip), lst in by_key.items():
        if live_keys is not None and (vrf, ip) in live_keys:
            continue
        open_rows = conn.execute("SELECT * FROM ipm_ip WHERE vrf=? AND ip=? AND state IN ('active','absent') "
                                 "ORDER BY last_seen DESC", (vrf, ip)).fetchall()
        if src_type == "lnms" and any(r["src_type"] != "lnms" and r["last_seen"] >= recent for r in open_rows):
            continue
        hosts = [s for s in lst if not mac_is_virtual(s["mac"])] or lst
        best = min(s.get("prio", 0) for s in hosts)
        hosts = [s for s in hosts if s.get("prio", 0) == best]
        macs = list(dict.fromkeys(s["mac"] for s in hosts))
        if len(macs) > 1 and best > 0:
            skipped.append((vrf, ip))  # LibreNMS ARP of end devices (APs, printers...) that disagree: not stored
            continue
        if len(macs) > 1:
            last = conn.execute("SELECT ts FROM ipm_events WHERE type='conflict' AND vrf=? AND ip=? ORDER BY id DESC LIMIT 1",
                                (vrf, ip)).fetchone()
            if not last or last["ts"] < ts_minus(60 * 24):
                ipm_event(conn, t, "conflict", vrf=vrf, ip=ip, mac=",".join(macs), source=src_type,
                          detail="%d MAC addresses: %s" % (len(macs), ", ".join(sorted({x["src_name"] or "" for x in hosts}))))
        for mac in macs:
            s = next(x for x in hosts if x["mac"] == mac)
            st_type = s.get("st") or src_type
            ap = 1 if all(x.get("ap") for x in hosts if x["mac"] == mac) else 0
            row = next((r for r in open_rows if r["mac"] == mac), None)
            if not row and ap and conn.execute("SELECT 1 FROM ipm_ip WHERE vrf=? AND ip=? AND mac=? AND state='superseded' "
                                               "LIMIT 1", (vrf, ip, mac)).fetchone():
                continue  # older IP of this MAC, still in the ARP caches of the access points: not revived
            if row:
                conn.execute("UPDATE ipm_ip SET last_seen=?, state='active', src_type=?, src_ip=?, src_name=?, intf=?, "
                             "local=?, ap=? WHERE id=?", (t, st_type, s["src_ip"], s["src_name"], s["intf"],
                                                          1 if s["local"] else 0, ap, row["id"]))
                if row["state"] == "absent":
                    ipm_event(conn, t, "back", vrf=vrf, ip=ip, mac=mac, device=s["src_name"], source=st_type)
            else:
                old = [r for r in open_rows if r["mac"] not in macs]
                conn.execute("INSERT INTO ipm_ip(vrf, ip, mac, first_seen, last_seen, state, src_type, src_ip, src_name, "
                             "intf, local, ap) VALUES(?,?,?,?,?,'active',?,?,?,?,?,?)",
                             (vrf, ip, mac, t, t, st_type, s["src_ip"], s["src_name"], s["intf"], 1 if s["local"] else 0, ap))
                ipm_event(conn, t, "replaced" if old else "new", vrf=vrf, ip=ip, mac=mac,
                          old_mac=old[0]["mac"] if old else None, device=s["src_name"], source=st_type)
        for r in open_rows:
            if r["mac"] not in macs:
                conn.execute("UPDATE ipm_ip SET state='replaced', ended=? WHERE id=?", (t, r["id"]))

    if stats is not None:
        stats["ambiguous"] = len(skipped)
    return set(by_key) - set(skipped)


def ipm_supersede_ap(conn, t, hours=8):
    """
    A MAC read in the ARP caches of UniFi access points keeps every IP it ever had there (the caches of all the
    APs of a VLAN hold it, LibreNMS keeps the rows without date). Per MAC, the IP learned last stays active;
    an older AP-only IP ends ('superseded') once that newer IP is known for 'hours'.
    """
    limit = ts_minus(60 * hours)
    rows = conn.execute("SELECT * FROM ipm_ip WHERE ap=1 AND state IN ('active','absent') AND mac IN "
                        "(SELECT mac FROM ipm_ip WHERE ap=1 AND state IN ('active','absent') GROUP BY mac "
                        "HAVING COUNT(DISTINCT vrf || '|' || ip) > 1) ORDER BY mac").fetchall()
    by_mac = collections.defaultdict(list)
    for r in rows:
        by_mac[r["mac"]].append(r)
    n = 0
    for mac, lst in by_mac.items():
        newest = max(r["first_seen"] for r in lst)
        if newest > limit:
            continue
        keep = [r for r in lst if r["first_seen"] == newest]
        for r in lst:
            if r["first_seen"] < newest and (r["vrf"], r["ip"]) not in {(k["vrf"], k["ip"]) for k in keep}:
                conn.execute("UPDATE ipm_ip SET state='superseded', ended=? WHERE id=?", (t, r["id"]))
                ipm_event(conn, t, "superseded", vrf=r["vrf"], ip=r["ip"], mac=mac, device=r["src_name"], source=r["src_type"],
                          detail="newer IP %s learned %s (UniFi AP ARP caches)" % (keep[0]["ip"], newest))
                n += 1
    return n


def ipm_apply_l2(conn, sightings, t, src_type, local_macs, skip_devices=(), grace=120):
    """
    sightings: [{mac, vlan, port, edge, transit, seen?, dev_ip, dev_name}] -> episodes per MAC, VLAN, device
    and port. Episodes are never closed here: a port where the MAC is not seen any more becomes absent
    (ipm_absence); the location of a MAC and its moves are decided by ipm_correlate.
    """
    valid = [s for s in sightings if s["mac"] and s["mac"] not in local_macs and not mac_is_multicast(s["mac"])
             and s["dev_ip"] not in skip_devices and s["port"]]
    old_limit = ts_minus(grace)
    for s in valid:
        mac = s["mac"]
        seen = s.get("seen") or t
        row = conn.execute("SELECT * FROM ipm_l2 WHERE mac=? AND device_ip=? AND port=? AND vlan=? "
                           "AND state IN ('active','absent') ORDER BY id DESC LIMIT 1",
                           (mac, s["dev_ip"], s["port"], s["vlan"])).fetchone()
        transit = 1 if s.get("transit") else 0
        if row:
            if seen > row["last_seen"]:
                conn.execute("UPDATE ipm_l2 SET last_seen=?, state='active', edge=?, transit=?, src_type=?, device_name=? "
                             "WHERE id=?", (seen, 1 if s["edge"] else 0, transit, src_type, s["dev_name"], row["id"]))
            continue
        conn.execute("INSERT INTO ipm_l2(mac, vlan, device_ip, device_name, port, edge, transit, first_seen, last_seen, state, "
                     "src_type) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                     (mac, s["vlan"], s["dev_ip"], s["dev_name"], s["port"], 1 if s["edge"] else 0, transit, seen, seen,
                      "active" if seen >= old_limit else "absent", src_type))


def ipm_absence(conn, t, st):
    """Episodes not seen during the grace delay while their source was collected successfully -> absent."""
    grace3, grace2 = ipm_grace(st)
    # collector removed, disabled or without the role any more: nothing will refresh its rows, they become
    # absent after the grace delay unless another source sees them ('9' = checked)
    ok3 = {r["ip"]: r["ok_l3"] or "" for r in conn.execute(
        "SELECT ip, ok_l3 FROM ipm_collectors WHERE enabled=1 AND role_l3=1").fetchall()}
    ok2 = {r["ip"]: r["ok_l2"] or "" for r in conn.execute(
        "SELECT ip, ok_l2 FROM ipm_collectors WHERE enabled=1 AND role_l2=1").fetchall()}
    ok3 = collections.defaultdict(lambda: "9", ok3)
    ok2 = collections.defaultdict(lambda: "9", ok2)
    lnms_ok = get_setting_db(conn, "ipm_lnms_ok") if st.get("ipm_lnms_import") == "1" else "9"
    for r in conn.execute("SELECT * FROM ipm_ip WHERE state='active' AND last_seen<?", (ts_minus(grace3),)).fetchall():
        ok = lnms_ok if r["src_type"] == "lnms" else ("9" if r["src_type"] == "trace" else ok3[r["src_ip"] or ""])
        if ok > r["last_seen"]:
            conn.execute("UPDATE ipm_ip SET state='absent' WHERE id=?", (r["id"],))
            ipm_event(conn, t, "absent", vrf=r["vrf"], ip=r["ip"], mac=r["mac"], device=r["src_name"], source=r["src_type"],
                      detail="last seen %s" % r["last_seen"])
    for r in conn.execute("SELECT * FROM ipm_l2 WHERE state='active' AND last_seen<?", (ts_minus(grace2),)).fetchall():
        ok = lnms_ok if r["src_type"] == "lnms" else ("9" if r["src_type"] == "trace" else ok2[r["device_ip"]])
        if ok > r["last_seen"]:
            conn.execute("UPDATE ipm_l2 SET state='absent' WHERE id=?", (r["id"],))


def ipm_l2_candidates(conn, grace2, keep_days=7):
    """
    Per MAC: the latest active sighting on each device, with the number of MACs on that port in the same
    pass (a MAC table only shows active hosts: a MAC aged out of the last pass keeps its previous sightings
    until they become absent). LibreNMS rows older than the L2 grace delay are ignored.
    Second result, per MAC: absent access-port sightings of a switch collector or of a live trace seen during
    the last keep_days days, with the number of MACs on that port in the pass where the MAC was last seen
    (fallback of ipm_pick_location when only probable uplinks still see the MAC).
    """
    ok2 = {r["ip"]: r["ok_l2"] or "" for r in conn.execute("SELECT ip, ok_l2 FROM ipm_collectors").fetchall()}
    limit = ts_minus(grace2)
    # ports whose CDP / LLDP neighbor is a host (access point, ESXi, phone...): access ports whatever their MAC count
    src_ips, src_names = ipm_l2_sources(conn)
    host_ports = set()
    for r in conn.execute("SELECT ip, detect FROM ipm_collectors").fetchall():
        try:
            nbr = (json.loads(r["detect"] or "{}").get("nbr") or {})
        except ValueError:
            nbr = {}
        host_ports |= {(r["ip"], p_) for p_, n in nbr.items() if not nbr_is_switch(n, src_ips, src_names)}
    rows = [dict(r) for r in conn.execute("SELECT * FROM ipm_l2 WHERE state='active'").fetchall()]
    for r in rows:
        r["host_nbr"] = (r["device_ip"], r["port"]) in host_ports
    by_pass, by_lnms = {}, {}
    for r in rows:
        if r["src_type"] == "lnms":
            by_lnms.setdefault((r["device_ip"], r["port"]), set()).add(r["mac"])
        else:
            by_pass.setdefault((r["device_ip"], r["port"], r["last_seen"]), set()).add(r["mac"])
    newest = {}
    for r in rows:
        if r["src_type"] == "lnms" and r["last_seen"] < limit:
            continue
        k = (r["mac"], r["device_ip"])
        if r["last_seen"] > newest.get(k, ""):
            newest[k] = r["last_seen"]
    by_mac = {}
    for r in rows:
        k = (r["mac"], r["device_ip"])
        if k not in newest or r["last_seen"] != newest[k]:
            continue
        dev, port = r["device_ip"], r["port"]
        if r["src_type"] == "lnms":
            r["n"] = len(by_lnms.get((dev, port), ())) or 1
            r["current"] = True
        else:
            # MACs on this port in the last pass of the device (plus this one when it aged out since)
            r["n"] = len(by_pass.get((dev, port, ok2.get(dev, "")), set()) | {r["mac"]})
            r["current"] = r["last_seen"] >= (limit if r["src_type"] == "trace" else ok2.get(dev, "9"))
        by_mac.setdefault(r["mac"], []).append(r)
    old = {}
    if keep_days > 0:
        absent = [dict(r) for r in conn.execute(
            "SELECT * FROM ipm_l2 WHERE state='absent' AND transit=0 AND last_seen>=? AND "
            "((src_type IN ('cli','trace') AND edge=1) OR src_type='lnms')", (ts_minus(60 * 24 * keep_days),)).fetchall()]
        if absent:
            seen_at, lnms_port = {}, {}
            for r in conn.execute("SELECT device_ip, port, last_seen, mac, src_type FROM ipm_l2 WHERE last_seen>=?",
                                  (ts_minus(60 * 24 * keep_days),)).fetchall():
                if r["src_type"] == "lnms":
                    lnms_port.setdefault((r["device_ip"], r["port"]), set()).add(r["mac"])
                else:
                    seen_at.setdefault((r["device_ip"], r["port"], r["last_seen"]), set()).add(r["mac"])
            for r in absent:
                r["host_nbr"] = (r["device_ip"], r["port"]) in host_ports
                if r["src_type"] == "lnms":
                    r["n"] = len(lnms_port.get((r["device_ip"], r["port"]), set()) | {r["mac"]})
                else:
                    r["n"] = len(seen_at.get((r["device_ip"], r["port"], r["last_seen"]), set()) | {r["mac"]})
                r["current"] = False
                old.setdefault(r["mac"], []).append(r)
    return by_mac, old


def ipm_pick_location(rows, prev=None, old=None, uplink_macs=10):
    """
    Location of one MAC among its sightings (ipm_l2_candidates): ports leading to another switch whose MAC
    table is known (transit) are ignored; a recent live trace result wins; then the port with the fewest MAC
    addresses (in a switched tree, a port towards the MAC carries at least the MACs of the final port);
    then the most recent sighting; same count and date: the previous location is kept.
    A port with at least uplink_macs MACs is a probable uplink (even without CDP / LLDP neighbor): when every
    active sighting is on such a port, the latest absent access-port sighting (old, fewer MACs) is kept as
    the location, since quiet hosts age out of the access switch while an uplink switch may keep them longer.
    Return (row, reason).
    """
    # a LibreNMS FDB row (discovery, hours old) is only used when no switch sees the MAC any more
    access_old = [r for r in (old or []) if (r["n"] < uplink_macs or r.get("host_nbr"))
                  and not (rows and r["src_type"] == "lnms")]
    active_ok = [r for r in rows if not r["transit"] and (r["n"] < uplink_macs or r.get("host_nbr"))]
    if access_old and not active_ok:
        last = max(access_old, key=lambda r: (r["last_seen"], -r["n"]))
        last["port_macs"] = last["n"]
        src = {"trace": "live MAC Trace", "lnms": "LibreNMS FDB table"}.get(last["src_type"], "switch MAC table")
        if rows:
            now_txt = "now seen only on probable uplinks (at least %d MAC addresses on the port or link to a known switch)" % uplink_macs
        else:
            now_txt = "not in any MAC table at the last pass (quiet host: switches forget it after their aging time)"
        reason = "last access port, MAC not seen there since %s (%s); %s" % (last["last_seen"], src, now_txt)
        return last, reason
    if not rows:
        return None, ""
    cands = [r for r in rows if not r["transit"]] or rows
    cands = sorted(cands, key=lambda r: r["last_seen"], reverse=True)
    cands.sort(key=lambda r: (0 if r["src_type"] == "trace" and r["current"] else 1, r["n"]))
    top = cands[0]
    keep = [r for r in cands if prev and (r["device_ip"], r["port"]) == prev and r["n"] == top["n"]
            and r["last_seen"] == top["last_seen"] and r["src_type"] == top["src_type"]]
    pick = keep[0] if keep else top
    skipped = len(rows) - len([r for r in rows if not r["transit"]])
    if pick["src_type"] == "trace" and pick["current"]:
        reason = "live MAC Trace of %s" % pick["last_seen"]
    else:
        reason = "fewest MAC addresses on the port: %d (seen on %d switch(es)%s)" % (
            pick["n"], len(rows), (", %d uplink(s) to known switches ignored" % skipped) if skipped and len(cands) < len(rows) else "")
    if not pick["current"]:
        reason += ", not in the last pass of this switch (last seen %s, MAC aged out or host idle)" % pick["last_seen"]
    if pick["src_type"] == "lnms":
        reason += ", from the LibreNMS FDB table"
    if pick["n"] >= uplink_macs and not pick.get("host_nbr"):
        reason += "; probable uplink (at least %d MAC addresses on the port)" % uplink_macs
    pick["port_macs"] = pick["n"]
    return pick, reason


def ipm_correlate(conn, t, vendors, grace2=120):
    """Per MAC: current IP, or 'IP unknown since'; location (ipm_pick_location), 'moved' when it changes; vendor."""
    uplink_macs = ipm_settings_int({"ipm_uplink_macs": get_setting_db(conn, "ipm_uplink_macs")}, "ipm_uplink_macs", 2)
    keep_days = ipm_settings_int({"ipm_keep_access": get_setting_db(conn, "ipm_keep_access")}, "ipm_keep_access", 0)
    by_mac, old = ipm_l2_candidates(conn, grace2, keep_days)
    nbrs = {}
    for r in conn.execute("SELECT ip, detect FROM ipm_collectors").fetchall():
        try:
            nbrs[r["ip"]] = json.loads(r["detect"] or "{}").get("nbr") or {}
        except ValueError:
            nbrs[r["ip"]] = {}
    ips = {}
    for r in conn.execute("SELECT mac, vrf, ip, last_seen FROM ipm_ip WHERE state='active' AND local=0 ORDER BY last_seen").fetchall():
        ips[r["mac"]] = r
    known = {r["mac"]: r for r in conn.execute("SELECT * FROM ipm_mac").fetchall()}
    try:
        ap_names = json.loads(get_setting_db(conn, "ipm_ap_names") or "[]")
        ap_ports = json.loads(get_setting_db(conn, "ipm_ap_ports") or "{}")
    except ValueError:
        ap_names, ap_ports = [], {}

    def _via_ap(dev_ip, port):
        if ap_ports.get("%s|%s" % (dev_ip, port)):
            return ap_ports["%s|%s" % (dev_ip, port)]
        nb = nbrs.get(dev_ip, {}).get(port)
        if nb and ap_names and name_matches(nb.get("name"), ap_names):
            return short_name(nb.get("name")) or nb.get("ip")
        return None
    for mac in set(by_mac) | set(ips) | set(old):
        k, ipr = known.get(mac), ips.get(mac)
        prev = (k["device"].split("|")[0], k["port"]) if k and k["device"] else None
        loc, reason = ipm_pick_location(by_mac.get(mac, []), prev, old.get(mac), uplink_macs)
        cur = loc is not None and loc["current"]
        via_ap = None
        if loc is None and k and k["device"] and k["port"]:
            via_ap = _via_ap(k["device"].split("|")[0], k["port"])
        if loc is not None:
            nb = nbrs.get(loc["device_ip"], {}).get(loc["port"])
            via_ap = _via_ap(loc["device_ip"], loc["port"])
            if nb:
                reason += "; neighbor on the port: %s%s" % (short_name(nb.get("name")) or nb.get("ip"),
                                                           (" (%s)" % nb["platform"]) if nb.get("platform") else "")
            elif loc["port_macs"] > 5 and loc["current"]:
                reason += "; no CDP / LLDP neighbor: probably behind a switch or a device that is not collected"
        vendor = vendors.get(mac[:6]) or (k["vendor"] if k else None)
        first = k["first_seen"] if k else t
        if ipr:
            ip_state, unknown_since, ip, vrf = "known", None, ipr["ip"], ipr["vrf"]
        else:
            ip, vrf = (k["ip"], k["vrf"]) if k else (None, None)
            if k and k["ip_state"] == "unknown":
                unknown_since = k["unknown_since"]
            else:
                lost = conn.execute("SELECT MAX(COALESCE(ended, last_seen)) AS d FROM ipm_ip WHERE mac=?", (mac,)).fetchone()["d"]
                unknown_since = lost or first
                if lost:
                    ipm_event(conn, t, "ip_unknown", mac=mac, ip=ip, vrf=vrf,
                              device=loc["device_name"] if loc else None, port=loc["port"] if loc else None)
            ip_state = "unknown"
        if loc is None:
            dev, port, vlan = (k["device"], k["port"], k["vlan"]) if k else (None, None, None)
            reason, pmacs, nsee, lseen = ((k["loc_reason"], k["port_macs"], k["sightings"], k["loc_seen"]) if k
                                          else ("", None, 0, None))
        else:
            dev = "%s|%s" % (loc["device_ip"], loc["device_name"] or "")
            port, vlan = loc["port"], loc["vlan"]
            pmacs, nsee, lseen = loc["port_macs"], len(by_mac.get(mac, [])), loc["last_seen"]
            if prev and prev != (loc["device_ip"], loc["port"]) and cur:
                old_name = (k["device"].split("|", 1) + [""])[1] or prev[0]
                ipm_event(conn, t, "moved", mac=mac, ip=ip, vrf=vrf, device=loc["device_name"] or loc["device_ip"],
                          port=port, vlan=vlan, source=loc["src_type"], detail="from %s %s" % (old_name, prev[1]))
        conn.execute("INSERT INTO ipm_mac(mac, first_seen, last_seen, ip, vrf, ip_state, unknown_since, device, port, vlan, vendor, "
                     "loc_reason, port_macs, sightings, loc_seen, via_ap) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                     "ON CONFLICT(mac) DO UPDATE SET last_seen=excluded.last_seen, ip=excluded.ip, "
                     "vrf=excluded.vrf, ip_state=excluded.ip_state, unknown_since=excluded.unknown_since, "
                     "device=excluded.device, port=excluded.port, vlan=excluded.vlan, vendor=excluded.vendor, "
                     "loc_reason=excluded.loc_reason, port_macs=excluded.port_macs, sightings=excluded.sightings, "
                     "loc_seen=excluded.loc_seen, via_ap=excluded.via_ap",
                     (mac, first, t, ip, vrf, ip_state, unknown_since, dev, port, vlan, vendor, reason, pmacs, nsee, lseen, via_ap))


def ipm_purge(conn, st):
    cutoff = ts_minus(60 * 24 * ipm_settings_int(st, "ipm_retention"))
    conn.execute("DELETE FROM ipm_ip WHERE state IN ('replaced','superseded') AND ended<?", (cutoff,))
    conn.execute("DELETE FROM ipm_ip WHERE state='absent' AND last_seen<?", (cutoff,))
    conn.execute("DELETE FROM ipm_l2 WHERE state IN ('moved','absent') AND COALESCE(ended, last_seen)<?", (cutoff,))
    conn.execute("DELETE FROM ipm_events WHERE ts<?", (cutoff,))
    conn.execute("DELETE FROM ipm_runs WHERE started<?", (ts_minus(60 * 24 * 30),))


def get_setting_db(conn, key):
    row = conn.execute("SELECT v FROM settings WHERE k=?", (key,)).fetchone()
    return row["v"] if row else DEFAULT_SETTINGS.get(key, "")


def set_setting_db(conn, key, value):
    conn.execute("INSERT INTO settings(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, str(value)))


def ipm_grace(st):
    i3, i2 = ipm_settings_int(st, "ipm_interval_l3"), ipm_settings_int(st, "ipm_interval_l2")
    return max(ipm_settings_int(st, "ipm_grace_l3"), 2 * i3), max(ipm_settings_int(st, "ipm_grace_l2"), 2 * i2)


def ipm_min_seconds(cols=None):
    """Minimum interval: 60 s per L3 collector + 30 s per L2 collector (enabled ones)."""
    if cols is None:
        with db() as conn:
            cols = [dict(r) for r in conn.execute("SELECT role_l3, role_l2, enabled FROM ipm_collectors").fetchall()]
    n3 = sum(1 for c in cols if c["enabled"] and c["role_l3"])
    n2 = sum(1 for c in cols if c["enabled"] and c["role_l2"])
    return 60 * n3 + 30 * n2, n3, n2


def load_collectors(only_enabled=True):
    with db() as conn:
        rows = conn.execute("SELECT ip, device_id, name, os, kind, role_l3, role_l2, cred_id, port, transport, enabled, ovr, detect, "
                            "last_l3, ok_l3, err_l3, last_l2, ok_l2, err_l2, refresh, created, updated, auto_roles, sync_note FROM ipm_collectors" +
                            (" WHERE enabled=1" if only_enabled else "") +
                            " ORDER BY LOWER(name), ip").fetchall()
    cols = []
    for r in rows:
        c = dict(r)
        for k in ("ovr", "detect"):
            try:
                c[k] = json.loads(c.get(k) or "{}")
            except ValueError:
                c[k] = {}
        cols.append(c)
    return cols


def _due(last, interval_min, forced):
    if forced:
        return True
    age = ts_age_min(last)
    return age is None or age >= interval_min - 0.5


def lnms_devices():
    """LibreNMS devices (database): [{id, ip, name, os, disabled}]; ip as the LibreNMS API gives it."""
    import socket
    out = []
    with lnms_db() as c, c.cursor() as cur:
        cur.execute("SELECT device_id, hostname, sysName, os, disabled, ip FROM devices")
        for r in cur.fetchall():
            ip = ""
            raw = r["ip"]
            if isinstance(raw, (bytes, bytearray)) and len(raw) in (4, 16):
                ip = socket.inet_ntop(socket.AF_INET if len(raw) == 4 else socket.AF_INET6, bytes(raw))
            out.append({"id": str(r["device_id"]), "ip": ip or r["hostname"], "name": r["sysName"] or r["hostname"],
                        "os": r["os"] or "", "disabled": bool(r["disabled"])})
            _OS_BY_IP[ip or r["hostname"]] = r["os"] or ""
    return out


def ipm_sync_collectors(conn, st, t):
    """
    Collectors against the LibreNMS device list (every ipm_sync_minutes):
      device removed or disabled in LibreNMS -> collector disabled (its data becomes absent after the grace delay);
      device back -> collector enabled again if it had been disabled by this check;
      new device of the OS filter (and pfSense if chosen) -> collector added, roles chosen automatically;
      name, OS or IP changed in LibreNMS -> collector updated.
    Return a short summary.
    """
    devs = lnms_devices()
    by_id = {d["id"]: d for d in devs}
    routers = _routing_devices()
    try:
        ignored = set(json.loads(st.get("ipm_ignored") or "[]"))
    except ValueError:
        ignored = set()
    cols = [dict(r) for r in conn.execute("SELECT ip, device_id, name, os, kind, role_l3, role_l2, enabled, auto_roles, sync_note "
                                          "FROM ipm_collectors").fetchall()]
    known_ids = {c["device_id"] for c in cols if c["device_id"]}
    known_ips = {c["ip"] for c in cols}
    done = []
    for c in cols:
        d = by_id.get(c["device_id"] or "")
        if d is None or d["disabled"]:
            if c["enabled"]:
                why = "removed from LibreNMS" if d is None else "disabled in LibreNMS"
                conn.execute("UPDATE ipm_collectors SET enabled=0, sync_note=?, updated=? WHERE ip=?",
                             ("Disabled automatically on %s: device %s" % (t[:16], why), t, c["ip"]))
                ipm_event(conn, t, "collector", device=c["name"] or c["ip"], source="sync", detail="disabled: device %s" % why)
                done.append("%s disabled" % c["name"])
            continue
        sets, args = [], []
        if not c["enabled"] and (c["sync_note"] or "").startswith("Disabled automatically"):
            sets += ["enabled=1", "sync_note=NULL"]
            ipm_event(conn, t, "collector", device=c["name"] or c["ip"], source="sync", detail="enabled again: device back in LibreNMS")
            done.append("%s enabled again" % c["name"])
        if d["name"] and d["name"] != c["name"]:
            sets.append("name=?")
            args.append(d["name"])
        if d["os"] and d["os"] != c["os"]:
            sets.append("os=?")
            args.append(d["os"])
        if c["auto_roles"] and c["kind"] == "cisco" and not c["role_l3"] and d["id"] in routers:
            sets.append("role_l3=1")
            ipm_event(conn, t, "collector", device=d["name"], source="sync", detail="L3 role added: the device routes (ARP on several interfaces)")
        if d["ip"] and d["ip"] != c["ip"] and d["ip"] not in known_ips:
            sets.append("ip=?")
            args.append(d["ip"])
            ipm_event(conn, t, "collector", device=d["name"], source="sync", detail="IP changed in LibreNMS: %s -> %s" % (c["ip"], d["ip"]))
            done.append("%s IP changed" % d["name"])
        if sets:
            conn.execute("UPDATE ipm_collectors SET %s, updated=? WHERE ip=?" % ", ".join(sets), args + [t, c["ip"]])
    auto_cisco, auto_pf = st.get("ipm_auto_cisco") == "1", st.get("ipm_auto_pfsense") == "1"
    for d in devs:
        if d["disabled"] or d["id"] in known_ids or d["ip"] in known_ips or d["id"] in ignored:
            continue
        if d["os"] == "pfsense":
            if not auto_pf:
                continue
            kind, l3, l2 = "pfsense", 1, 0
        elif d["os"] in OS_FILTER and auto_cisco:
            kind, l3, l2 = "cisco", (1 if d["id"] in routers else 0), 1
        else:
            continue
        conn.execute("INSERT INTO ipm_collectors(ip, device_id, name, os, kind, role_l3, role_l2, enabled, auto_roles, created, updated) "
                     "VALUES(?,?,?,?,?,?,?,1,1,?,?)", (d["ip"], d["id"], d["name"], d["os"], kind, l3, l2, t, t))
        ipm_event(conn, t, "collector", device=d["name"], source="sync",
                  detail="added automatically (%s)" % ("L3" if l3 and not l2 else ("L3 + L2" if l3 else "L2")))
        known_ips.add(d["ip"])
        done.append("%s added" % d["name"])
    set_setting_db(conn, "ipm_sync_last", t)
    return ", ".join(done)


def collect_pass(force=False, only_ip=None):
    """One collection pass (run every minute by netcmd-collect.timer). Return a short summary."""
    import fcntl
    lock = open(IPM_LOCK, "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return "another pass is running"
    try:
        st = get_settings()
        sync_msg = ""
        if not only_ip and (force or _due(st.get("ipm_sync_last"), ipm_settings_int(st, "ipm_sync_minutes"), False)):
            try:
                with db_lock, db() as conn:
                    sync_msg = ipm_sync_collectors(conn, st, now())
                    set_setting_db(conn, "ipm_sync_error", "")
            except Exception as exc:
                with db_lock, db() as conn:
                    set_setting_db(conn, "ipm_sync_error", "LibreNMS device check: %s" % _last_line(exc))
        i3, i2 = ipm_settings_int(st, "ipm_interval_l3"), ipm_settings_int(st, "ipm_interval_l2")
        global_req = st.get("ipm_refresh_req") or ""
        global_forced = bool(global_req) and global_req > (st.get("ipm_refresh_done") or "")
        jobs = []
        for c in load_collectors():
            if only_ip and c["ip"] != only_ip:
                continue
            forced = force or global_forced or bool(c["refresh"])
            l3 = bool(c["role_l3"]) and _due(c["last_l3"], i3, forced)
            l2 = bool(c["role_l2"]) and c["kind"] == "cisco" and _due(c["last_l2"], i2, forced)
            if l3 or l2:
                jobs.append((c, l3, l2))
        results = []
        if jobs:
            with ThreadPoolExecutor(max_workers=max(1, min(WORKERS, len(jobs)))) as pool:
                futs = []
                for c, l3, l2 in jobs:
                    t0 = time.time()
                    f = pool.submit(collect_pfsense, c, st) if c["kind"] == "pfsense" else pool.submit(collect_cisco, c, l3, l2, st)
                    futs.append((c, l3, l2, t0, f))
                for c, l3, l2, t0, f in futs:
                    try:
                        r = f.result()
                    except Exception as exc:
                        r = {"ip": c["ip"], "ok": False, "error": "Internal error: %s" % exc, "arp": [], "mac": [],
                             "trunks": [], "local": set(), "detect": c.get("detect") or {}, "output": "", "out_l3": "", "out_l2": "",
                             "name": c["name"], "l3": l3, "l2": l2}
                    r["duration"] = round(time.time() - t0, 1)
                    results.append((c, l3, l2, r))
        t = now()
        lnms_due = st.get("ipm_lnms_import") == "1" and not only_ip and (
            force or global_forced or _due(st.get("ipm_lnms_last"), min(i3, i2), False))
        lnms_rows = ([], [], {}, [], "")
        if lnms_due:
            lnms_rows = lnms_import()
        with db_lock, db() as conn:
            local_macs = {r["mac"] for r in conn.execute("SELECT mac FROM ipm_local").fetchall()}
            for c, l3, l2, r in results:
                if r["local"]:
                    for m in r["local"]:
                        conn.execute("INSERT INTO ipm_local(device, mac, updated) VALUES(?,?,?) "
                                     "ON CONFLICT(device, mac) DO UPDATE SET updated=excluded.updated", (c["ip"], m, t))
                    local_macs |= r["local"]
            grace3, grace2 = ipm_grace(st)
            l3_sights, l2_sights = [], []
            if lnms_due and not lnms_rows[4]:
                set_setting_db(conn, "ipm_lnms_fdb_devs", json.dumps(lnms_rows[3]))
                try:
                    ap_n, ap_p = lnms_ap_names()
                    set_setting_db(conn, "ipm_ap_names", json.dumps(ap_n))
                    set_setting_db(conn, "ipm_ap_ports", json.dumps(ap_p))
                except Exception:
                    pass
            src_ips, src_names = ipm_l2_sources(conn)
            for c, l3, l2, r in results:
                fields = {"refresh": 0, "detect": json.dumps(r["detect"]), "name": r["name"] or c["name"]}
                if l3:
                    fields.update(last_l3=t, err_l3=r["error"] if not r["ok"] else "",
                                  out_l3="%s  %s - %s\n%s" % (t, "ok" if r["ok"] else "ERROR", r["error"] or "%d ARP entries" % len(r["arp"]),
                                                             r.get("out_l3") or r["output"]))
                if l2:
                    fields.update(last_l2=t, err_l2=r["error"] if not r["ok"] else "",
                                  out_l2="%s  %s - %s\n%s" % (t, "ok" if r["ok"] else "ERROR", r["error"] or "%d MAC entries" % len(r["mac"]),
                                                             r.get("out_l2") or ""))
                if r["ok"]:
                    if l3:
                        for a in r["arp"]:
                            a.update(src_ip=c["ip"], src_name=r["name"], st="pfsense" if c["kind"] == "pfsense" else "cli")
                        l3_sights += r["arp"]
                        fields["ok_l3"] = t
                    if l2:
                        trunks, nbr = set(r["trunks"]), set(r["detect"].get("nbr_ports") or [])
                        tcache = {}
                        for m in r["mac"]:
                            if m["port"] not in tcache:
                                tcache[m["port"]] = port_is_transit(m["port"], r["detect"], src_ips, src_names)
                            l2_sights.append({"mac": m["mac"], "vlan": m["vlan"], "port": m["port"],
                                              "edge": m["port"] not in trunks and m["port"] not in nbr and not m["port"].startswith("Vl"),
                                              "transit": tcache[m["port"]], "dev_ip": c["ip"], "dev_name": r["name"]})
                        fields["ok_l2"] = t
                sets = ", ".join("%s=?" % k for k in fields)
                conn.execute("UPDATE ipm_collectors SET %s WHERE ip=?" % sets, list(fields.values()) + [c["ip"]])
                for role, on in (("L3", l3), ("L2", l2)):
                    if on:
                        n = len(r["arp"]) if role == "L3" else len(r["mac"])
                        conn.execute("INSERT INTO ipm_runs(started, finished, collector, role, status, entries, error, duration) "
                                     "VALUES(?,?,?,?,?,?,?,?)", (t, now(), c["ip"], role, "ok" if r["ok"] else "error", n,
                                                                  r["error"], r["duration"]))
            live_l3 = ipm_apply_l3(conn, l3_sights, t, "cli") if l3_sights else set()
            if l2_sights:
                ipm_apply_l2(conn, l2_sights, t, "cli", local_macs, grace=grace2)
            vendors = {}
            if lnms_due:
                arp, macs, vendors, _fdb_devs, err = lnms_rows
                stats = {"ambiguous": 0}
                if not err:
                    # devices collected live are not imported; an IP seen live (any VRF) is not imported either,
                    # LibreNMS often has no VRF (context) for its ARP entries
                    l3_ids = {r["device_id"] for r in conn.execute(
                        "SELECT device_id FROM ipm_collectors WHERE enabled=1 AND role_l3=1 AND device_id IS NOT NULL").fetchall()}
                    l2_ids = {r["device_id"] for r in conn.execute(
                        "SELECT device_id FROM ipm_collectors WHERE enabled=1 AND role_l2=1 AND device_id IS NOT NULL").fetchall()}
                    live_ips = {k[1] for k in live_l3} | {r["ip"] for r in conn.execute(
                        "SELECT DISTINCT ip FROM ipm_ip WHERE state='active' AND src_type IN ('cli','pfsense') AND last_seen>=?",
                        (ts_minus(grace3),)).fetchall()}
                    arp = [a for a in arp if a["device_id"] not in l3_ids and a["ip"] not in live_ips]
                    macs = [m for m in macs if m["device_id"] not in l2_ids]
                    ipm_apply_l3(conn, arp, t, "lnms", live_keys=live_l3, grace=grace3, stats=stats)
                    ipm_apply_l2(conn, macs, t, "lnms", local_macs, grace=grace2)
                    set_setting_db(conn, "ipm_lnms_ok", t)
                set_setting_db(conn, "ipm_lnms_last", t)
                set_setting_db(conn, "ipm_lnms_error", err)
                set_setting_db(conn, "ipm_lnms_count", "%d ARP, %d FDB imported, %d ambiguous IP(s) skipped" % (
                    len(arp), len(macs), stats["ambiguous"]))
            if global_forced and not only_ip:
                set_setting_db(conn, "ipm_refresh_done", t)
            ipm_absence(conn, t, st)
            ipm_supersede_ap(conn, t, ipm_settings_int(st, "ipm_ap_ip_hours", 1))
            if results or lnms_due:
                ipm_correlate(conn, t, vendors, grace2)
            if (st.get("ipm_last_purge") or "")[:10] != t[:10]:
                ipm_purge(conn, st)
                set_setting_db(conn, "ipm_last_purge", t)
        return "%d collector job(s)%s%s" % (len(results), ", LibreNMS import" if lnms_due else "",
                                             ("; collectors: " + sync_msg) if sync_msg else "")
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()


def ipm_from_trace(order, arps):
    """Live MAC Trace results feed the database (source 'trace')."""
    t = now()
    sights = [{"mac": mac12(r["mac"]), "vlan": r.get("vlan") or "", "port": r["port"], "edge": True,
               "dev_ip": r["switch_ip"], "dev_name": r["switch"]} for r in order if r.get("status") == "found"]
    l3 = [{"vrf": "" if v[1] == "global" else v[1], "ip": v[0], "mac": mac12(mac), "intf": "", "local": False,
           "src_ip": "", "src_name": v[2]} for mac, v in (arps or {}).items()]
    try:
        with db_lock, db() as conn:
            local_macs = {r["mac"] for r in conn.execute("SELECT mac FROM ipm_local").fetchall()}
            if l3:
                ipm_apply_l3(conn, l3, t, "trace")
            if sights:
                ipm_apply_l2(conn, sights, t, "trace", local_macs)
            if l3 or sights:
                ipm_correlate(conn, t, {})
    except Exception:
        pass


def ipm_lookup(q, at=None, vrf=None):
    """Database answer for an IP, a MAC (prefix) or a subnet. Return dict(kind, rows, l2, macs, error)."""
    q = (q or "").strip()
    out = {"kind": "", "rows": [], "l2": [], "macs": {}, "error": ""}
    with db() as conn:
        if is_ipv4(q):
            out["kind"] = "ip"
            sql, args = "SELECT * FROM ipm_ip WHERE ip=?", [q]
            if vrf is not None and vrf != "*":
                sql += " AND vrf=?"
                args.append(vrf)
            rows = [dict(r) for r in conn.execute(sql + " ORDER BY first_seen DESC LIMIT 500", args).fetchall()]
            if at:
                rows = [r for r in rows if r["first_seen"] <= at and (r["state"] in ("active", "absent")
                                                                     or (r["ended"] or "") > at)]
            out["rows"] = rows
            macs = list(dict.fromkeys(r["mac"] for r in rows))
        elif "/" in q:
            out["kind"] = "subnet"
            try:
                net = ipaddress.IPv4Network(q, strict=False)
            except ValueError:
                out["error"] = "Invalid subnet."
                return out
            rows = []
            for r in conn.execute("SELECT * FROM ipm_ip WHERE state IN ('active','absent') ORDER BY ip").fetchall():
                try:
                    if ipaddress.IPv4Address(r["ip"]) in net and (vrf in (None, "*") or r["vrf"] == vrf):
                        rows.append(dict(r))
                except ValueError:
                    continue
            rows.sort(key=lambda r: (r["vrf"], ipaddress.IPv4Address(r["ip"])))
            out["rows"] = rows[:5000]
            macs = list(dict.fromkeys(r["mac"] for r in out["rows"]))
        else:
            p = normalize_prefix(q)
            if not p:
                out["error"] = "Input: IPv4 address, subnet (a.b.c.d/nn) or beginning of a MAC address."
                return out
            out["kind"] = "mac"
            rows = [dict(r) for r in conn.execute("SELECT * FROM ipm_ip WHERE mac LIKE ? ORDER BY first_seen DESC LIMIT 1000",
                                                    (p + "%",)).fetchall()]
            if at:
                rows = [r for r in rows if r["first_seen"] <= at and (r["state"] in ("active", "absent") or (r["ended"] or "") > at)]
            out["rows"] = rows
            out["l2"] = [dict(r) for r in conn.execute(
                "SELECT * FROM ipm_l2 WHERE mac LIKE ? ORDER BY last_seen DESC LIMIT 1000", (p + "%",)).fetchall()]
            if out["l2"]:
                keys = {(r["device_ip"], r["port"]) for r in out["l2"]}
                ports = sorted({k[1] for k in keys})
                cnt = {}
                for i in range(0, len(ports), 500):
                    chunk = ports[i:i + 500]
                    for r in conn.execute("SELECT device_ip, port, COUNT(DISTINCT mac) AS n FROM ipm_l2 WHERE state='active' "
                                          "AND port IN (%s) GROUP BY device_ip, port" % ",".join("?" * len(chunk)), chunk).fetchall():
                        cnt[(r["device_ip"], r["port"])] = r["n"]
                for r in out["l2"]:
                    r["port_macs"] = cnt.get((r["device_ip"], r["port"])) if r["state"] == "active" else None
            macs = [r["mac"] for r in conn.execute("SELECT mac FROM ipm_mac WHERE mac LIKE ? LIMIT 1000", (p + "%",)).fetchall()]
        if macs:
            marks = ",".join("?" * len(macs[:900]))
            out["macs"] = {r["mac"]: dict(r) for r in conn.execute(
                "SELECT * FROM ipm_mac WHERE mac IN (%s)" % marks, macs[:900]).fetchall()}
        else:
            out["macs"] = {}
        for r in out["l2"]:
            m = out["macs"].get(r["mac"]) or {}
            r["chosen"] = bool(m.get("device")) and m["device"].split("|")[0] == r["device_ip"] and m.get("port") == r["port"]
        out["l2"].sort(key=lambda r: (r["mac"], not r["chosen"], r["state"] != "active", r["port_macs"] or 10 ** 6))
    return out


# ---------------------------------------------------------------------------
# Templates
# ---------------------------------------------------------------------------
BASE = """<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetCmd - {{ title }}</title>
<meta name="author" content="Walyu PTE LTD">
<link rel="icon" href="{{ url_for('logo', v=logo_ver) }}">
<style>
:root{--bg:#f6f7f9;--fg:#1d2330;--mut:#667085;--card:#fff;--line:#d9dde3;--ok:#1a7f37;--warn:#b26b00;--err:#c62828;--acc:#1f5fbf}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,Segoe UI,Arial,sans-serif;background:var(--bg);color:var(--fg)}
header{background:#1d2330;color:#fff;padding:10px 16px;display:flex;gap:18px;align-items:center}
header a{color:#cfd8e6;text-decoration:none}header a:hover{color:#fff}header b{font-size:16px}
header .brand{display:flex;align-items:center;gap:8px}header .brand img{width:26px;height:26px;object-fit:contain;border-radius:4px}
header .right{margin-left:auto}
nav.mn{display:flex;gap:6px}.dd{position:relative}.dd .top{display:flex;align-items:center;gap:6px;padding:4px 8px;border-radius:4px}
.dd .top:hover,.dd.open .top{background:#2c3446;color:#fff}
.dd .menu{display:none;position:absolute;top:100%;left:0;min-width:220px;background:#1d2330;border:1px solid #2c3446;border-radius:0 0 6px 6px;padding:6px 0;z-index:60;box-shadow:0 6px 18px rgba(0,0,0,.25)}
.dd .menu a{display:flex;align-items:center;gap:8px;padding:7px 14px;white-space:nowrap}.dd .menu .mi{flex:none;opacity:.8}.dd .menu a:hover{background:#2c3446}
@media(hover:hover){.dd:hover .menu{display:block}}.dd.open .menu{display:block}
header .gear{display:flex;align-items:center}
@media(max-width:760px){header{flex-wrap:wrap}nav.mn{order:3;width:100%}}
.cli{font-size:11px;border:1px solid var(--line);border-radius:3px;padding:0 4px;color:var(--acc);text-decoration:none}
.cli:hover{background:#e3ecfb}.dname{color:inherit}
main{padding:16px;max-width:1400px;margin:0 auto}
.card{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:14px;margin-bottom:14px}
.grid{display:grid;grid-template-columns:minmax(320px,1fr) minmax(320px,1fr);gap:14px}
@media(max-width:900px){.grid{grid-template-columns:1fr}}
label{display:block;font-weight:600;margin:8px 0 4px}
input[type=text],input[type=password],select,textarea{width:100%;padding:7px;border:1px solid var(--line);border-radius:4px;font:inherit}
textarea{font-family:Consolas,monospace;min-height:220px}
.devlist{max-height:430px;overflow:auto;border:1px solid var(--line);border-radius:4px}
.devlist label{font-weight:400;margin:0;padding:4px 8px;border-bottom:1px solid #eef0f3;display:flex;gap:8px;align-items:center}
.devlist label:hover{background:#f0f4fb}.ip{color:var(--mut);font-family:Consolas,monospace;margin-left:auto}
button,.btn{background:var(--acc);color:#fff;border:0;border-radius:4px;padding:8px 14px;font:inherit;cursor:pointer;text-decoration:none;display:inline-block}
button.sec,.btn.sec{background:#e8ecf2;color:var(--fg)}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #eef0f3;vertical-align:top}
th{background:#f0f2f5;font-weight:600}
.s-ok{color:var(--ok);font-weight:600}.s-cmd_error{color:var(--warn);font-weight:600}.s-conn_error{color:var(--err);font-weight:600}
.s-potential_error{color:#8e44ad;font-weight:600}
.s-pending,.s-running{color:var(--mut);font-weight:600}
.s-found{color:var(--ok);font-weight:700}.s-transit{color:var(--acc);font-weight:600}.s-not_found{color:var(--warn);font-weight:600}.s-resolved{color:var(--acc);font-weight:600}
.big{font-size:16px;font-weight:600}
pre{background:#11161f;color:#d8dee9;padding:10px;border-radius:4px;overflow:auto;max-height:520px;margin:6px 0 0;font:12.5px/1.4 Consolas,monospace;white-space:pre}
details summary{cursor:pointer}.mut{color:var(--mut)}.err{color:var(--err)}
.bar{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:6px 0}
footer{max-width:1400px;margin:8px auto 18px;padding:0 16px;color:var(--mut);font-size:12px;text-align:center}footer a{color:var(--mut)}
.tag{background:#e3ecfb;color:#1f4f99;border-radius:10px;padding:0 7px;font-size:12px}
button:disabled{opacity:.55;cursor:not-allowed}
.picker{position:absolute;left:0;right:0;top:100%;z-index:20;background:#fff;border:1px solid var(--line);border-radius:4px;max-height:320px;overflow:auto;box-shadow:0 4px 14px rgba(0,0,0,.12)}
.picker>div{padding:5px 9px;border-bottom:1px solid #eef0f3}.picker .it{cursor:pointer}.picker .it:hover,.picker .it.on{background:#e3ecfb}
.st-active,.st-new,.st-back{color:var(--ok);font-weight:600}.st-absent,.st-ip_unknown{color:var(--warn);font-weight:600}
.st-replaced,.st-moved,.st-superseded{color:var(--acc);font-weight:600}.st-conflict{color:var(--err);font-weight:600}
header .user{color:#9fb0c8;font-size:13px}
table.sx th.so{cursor:pointer;user-select:none;white-space:nowrap}table.sx th.so:hover{background:#e3e8ef}
table.sx th .ar{color:var(--acc);font-size:11px;margin-left:4px}
table.msum td:first-child{width:190px;color:var(--mut)}
</style></head><body>
<header><span class="brand"><img src="{{ url_for('logo', v=logo_ver) }}" alt=""><b>NetCmd</b></span>
<nav class="mn">
 <div class="dd"><a class="top" href="{{ url_for('index') }}"><svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 17l6-5-6-5"/><path d="M12 19h8"/></svg> Scripting</a><div class="menu"><a href="{{ url_for('index') }}"><svg class="mi" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 17l6-5-6-5"/><path d="M12 19h8"/></svg> Common Scripting</a>{% if user and user.role == 'admin' %}<a href="{{ url_for('multi_page') }}"><svg class="mi" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="8.5" y="14" width="7" height="7" rx="1"/><path d="M6.5 10v2h11v-2M12 12v2"/></svg> Multi Scripting</a>{% endif %}<a href="{{ url_for('scripts_page') }}"><svg class="mi" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20V3H6.5A2.5 2.5 0 0 0 4 5.5z"/><path d="M4 19.5A2.5 2.5 0 0 0 6.5 22H20v-5"/></svg> Scripts Library</a><a href="{{ url_for('history', kind='scripting') }}"><svg class="mi" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5M12 7v5l3 2"/></svg> History</a><a href="{{ url_for('devices_page') }}"><svg class="mi" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="6" width="20" height="8" rx="1"/><path d="M6 10h.01M10 10h.01M6 18h12"/></svg> Devices</a><a href="{{ url_for('settings_page') }}"><svg class="mi" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M4.2 4.2l2.1 2.1M17.7 17.7l2.1 2.1M2 12h3M19 12h3M4.2 19.8l2.1-2.1M17.7 6.3l2.1-2.1"/></svg> Settings</a></div></div>
 <div class="dd"><a class="top" href="{{ url_for('mactrace') }}"><svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="10" r="3"/><path d="M12 21s-7-6.5-7-11a7 7 0 0 1 14 0c0 4.5-7 11-7 11z"/></svg> MAC/IP-Locate</a><div class="menu"><a href="{{ url_for('mactrace') }}"><svg class="mi" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="10" r="3"/><path d="M12 21s-7-6.5-7-11a7 7 0 0 1 14 0c0 4.5-7 11-7 11z"/></svg> Trace</a><a href="{{ url_for('ipm_search') }}"><svg class="mi" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3"/></svg> IP-MAC search</a><a href="{{ url_for('ipm_changes') }}"><svg class="mi" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v6c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 11v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"/></svg> List / DB</a><a href="{{ url_for('ipm_conflicts') }}"><svg class="mi" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/></svg> Conflicts</a><a href="{{ url_for('ipm_noip') }}"><svg class="mi" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/></svg> MACs without IP</a>{% if user and user.role == 'admin' %}<a href="{{ url_for('ipm_collectors') }}"><svg class="mi" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3v12M7 10l5 5 5-5"/><path d="M4 17v3h16v-3"/></svg> Collectors</a>{% endif %}<a href="{{ url_for('history', kind='locate') }}"><svg class="mi" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5M12 7v5l3 2"/></svg> History</a><a href="{{ url_for('settings_page') }}#locate"><svg class="mi" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M4.2 4.2l2.1 2.1M17.7 17.7l2.1 2.1M2 12h3M19 12h3M4.2 19.8l2.1-2.1M17.7 6.3l2.1-2.1"/></svg> Settings</a></div></div>
 <div class="dd"><a class="top" href="{{ url_for('syslog_last') }}"><svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 6h16M4 10h16M4 14h10M4 18h7"/></svg> Syslog</a><div class="menu"><a href="{{ url_for('syslog_last') }}"><svg class="mi" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/></svg> Last Messages</a><a href="{{ url_for('syslog_messages') }}"><svg class="mi" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 4h18l-7 8v6l-4 2v-8z"/></svg> View and Export</a>{% if user and user.role == 'admin' %}<a href="{{ url_for('syslog_rules') }}"><svg class="mi" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.7 21a2 2 0 0 1-3.4 0"/></svg> Alerts</a>{% endif %}<a href="{{ url_for('syslog_page') }}"><svg class="mi" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg> Status</a>{% if user and user.role == 'admin' %}<a href="{{ url_for('syslog_setup') }}"><svg class="mi" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 2v6M15 2v6M6 8h12v4a6 6 0 0 1-12 0zM12 18v4"/></svg> Setup your devices</a><a href="{{ url_for('syslog_exports') }}"><svg class="mi" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 15V3M7 8l5-5 5 5"/><path d="M4 15v5h16v-5"/></svg> Exports</a><a href="{{ url_for('syslog_settings') }}"><svg class="mi" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M4.2 4.2l2.1 2.1M17.7 17.7l2.1 2.1M2 12h3M19 12h3M4.2 19.8l2.1-2.1M17.7 6.3l2.1-2.1"/></svg> Settings</a>{% endif %}</div></div>
</nav>
<span class="right"></span>{% if user and user.name != '-' %}<span class="user">{{ user.name }}{% if user.role != 'admin' %} (read only){% endif %}</span>{% endif %}<a class="gear" title="Settings" href="{{ url_for('settings_page') }}"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/></svg></a>{% if user and user.name != '-' %}<a href="{{ url_for('logout') }}">Logout</a>{% endif %}</header>
<main>{{ body|safe }}</main>
<script>
(function(){if(window.matchMedia('(hover:hover)').matches)return;
 document.querySelectorAll('.dd>.top').forEach(a=>a.addEventListener('click',e=>{const d=a.parentNode;
  if(!d.classList.contains('open')){e.preventDefault();document.querySelectorAll('.dd.open').forEach(x=>x.classList.remove('open'));d.classList.add('open')}}));
 document.addEventListener('click',e=>{if(!e.target.closest('.dd'))document.querySelectorAll('.dd.open').forEach(x=>x.classList.remove('open'))});})();
</script>
<script>
/* Sortable tables (click a column title: ascending, again: descending) and CSV export of the rows shown */
(function(){
 const coll=new Intl.Collator(undefined,{numeric:true,sensitivity:'base'});
 const mark={{ export_mark|tojson }};
 function cellVal(td){if(!td)return '';if(td.dataset.v!==undefined)return td.dataset.v;
  const b=td.querySelector('input[type=checkbox]');if(b&&!td.textContent.trim())return b.checked?'1':'0';
  return td.textContent.replace(/\\s+/g,' ').trim()}
 function groups(tb){const rows=[...tb.rows].slice(1),g=[];rows.forEach(r=>{
  if(r.classList.contains('cerr')&&g.length){g[g.length-1].push(r);return}
  if(r.cells.length===1&&r.cells[0].colSpan>1){g.push([r]);g[g.length-1].fixed=true;return}
  g.push([r])});return g}
 function csvCell(v){v=String(v);return /[;"\\n]/.test(v)?'"'+v.replace(/"/g,'""')+'"':v}
 document.querySelectorAll('table.sx').forEach(tb=>{
  const head=tb.rows[0];if(!head)return;const ths=[...head.cells];
  ths.forEach((th,i)=>{if(!th.textContent.trim())return;th.classList.add('so');th.title='Sort';
   const ar=document.createElement('span');ar.className='ar';th.appendChild(ar);
   th.addEventListener('click',()=>{const dir=th.dataset.d==='asc'?'desc':'asc';
    ths.forEach(h=>{delete h.dataset.d;const a=h.querySelector('.ar');if(a)a.innerHTML=''});
    th.dataset.d=dir;ar.innerHTML=dir==='asc'?'&#9650;':'&#9660;';
    const g=groups(tb),fixed=g.filter(x=>x.fixed),mov=g.filter(x=>!x.fixed);
    mov.sort((a,b)=>{const x=cellVal(a[0].cells[i]),y=cellVal(b[0].cells[i]);
     if(x===''&&y!=='')return 1;if(y===''&&x!=='')return -1;const c=coll.compare(x,y);return dir==='asc'?c:-c});
    const body=head.parentNode;mov.concat(fixed).forEach(x=>x.forEach(r=>body.appendChild(r)))})});
  const bar=document.createElement('div');bar.className='bar';
  const btn=document.createElement('button');btn.type='button';btn.className='sec';btn.textContent='Export view (CSV)';
  const cnt=document.createElement('span');cnt.className='mut';bar.appendChild(btn);bar.appendChild(cnt);
  tb.parentNode.insertBefore(bar,tb);
  function shown(){return groups(tb).filter(x=>!x.fixed&&x[0].style.display!=='none')}
  function upd(){cnt.textContent=shown().length+' row(s) shown'}upd();
  new MutationObserver(upd).observe(tb,{subtree:true,attributes:true,attributeFilter:['style']});
  btn.addEventListener('click',()=>{const cols=ths.map((h,i)=>i).filter(i=>ths[i].textContent.trim());
   const name=h=>h.textContent.replace(/[\\u25B2\\u25BC]/g,'').trim();
   const lines=[cols.map(i=>csvCell(name(ths[i]))).join(';')];
   shown().forEach(x=>{let line=cols.map(i=>csvCell(cellVal(x[0].cells[i]))).join(';');
    const extra=x.slice(1).map(r=>r.textContent.replace(/\\s+/g,' ').trim()).filter(Boolean);
    lines.push(line+(extra.length?';'+csvCell(extra.join(' | ')):''))});
   lines.push(csvCell(mark));
   const d=new Date(),pad=n=>String(n).padStart(2,'0');
   const fn=(tb.dataset.x||'table')+'-'+d.getFullYear()+pad(d.getMonth()+1)+pad(d.getDate())+'-'+pad(d.getHours())+pad(d.getMinutes())+'.csv';
   const blob=new Blob(['\\ufeff'+lines.join('\\r\\n')+'\\r\\n'],{type:'text/csv;charset=utf-8'});
   const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=fn;document.body.appendChild(a);a.click();
   setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove()},500)})});
})();
</script>
<footer>NetCmd v{{ app_version }} - developed by <a href="https://www.walyu.com" target="_blank" rel="noopener">Walyu PTE LTD</a> - IT research department - (C) 2026 Walyu PTE LTD - Apache License 2.0 - source: <a href="{{ source_url }}" target="_blank" rel="noopener">{{ source_url|replace('https://', '') }}</a></footer></body></html>"""

DEVCARD = """
 <div class="card">
  <div class="bar"><b>{{ devtitle }}</b><span class="mut">({{ devices|length }}, OS: {{ os_filter }})</span>
   <span id="cnt" class="mut"></span></div>
  <input type="text" id="flt" placeholder="Filter by name or IP">
  <div class="bar"><select id="grp" style="width:auto">
   <option value="">All groups (tags)</option>
   {% for g in groups %}<option value="{{ g }}">{{ g }}</option>{% endfor %}</select>
   <select id="srt" style="width:auto"><option value="name">Sort by name</option><option value="ip">Sort by IP</option></select></div>
  <div class="bar">
   <button type="button" class="sec" onclick="sel(true)">Select visible</button>
   <button type="button" class="sec" onclick="sel(false)">Clear visible</button>
   <a class="btn sec" href="{{ request.path }}?refresh=1">Reload list</a></div>
  <div class="devlist" id="dl">
   {% for d in devices %}
   <label data-k="{{ (d.name ~ ' ' ~ d.ip)|lower }}" data-n="{{ d.name|lower }}" data-ip="{{ d.ip }}" data-g="|{{ d.groups|join('|') }}|"><input type="checkbox" name="dev" value="{{ d.ip }}|{{ d.name }}">
    {% if st.link_librenms == '1' and d.id %}<a class="dname" href="{{ lnms_url }}device/{{ d.id }}" target="_blank" rel="noopener" title="Open in LibreNMS">{{ d.name }}</a>{% else %}<span>{{ d.name }}</span>{% endif %}
    {% if st.show_groups == '1' %}{% for g in d.groups %}<span class="tag">{{ g }}</span>{% endfor %}{% endif %}{% if not d.up %}<span class="err">down</span>{% endif %}<span class="ip">{{ d.ip }}</span>
    {% if st.link_telnet == '1' %}<a class="cli" href="telnet://{{ d.ip }}" title="Telnet {{ d.ip }}">Telnet</a>{% endif %}{% if st.link_ssh == '1' %}<a class="cli" href="ssh://{{ d.ip }}" title="SSH {{ d.ip }}">SSH</a>{% endif %}<a class="cli" href="{{ url_for('devices_page', ip=d.ip) }}" title="NetCmd history of {{ d.name }}">History</a></label>
   {% endfor %}
  </div>
 </div>
"""

DEVJS = """<script>
const f=document.getElementById('flt'),g=document.getElementById('grp'),rows=[...document.querySelectorAll('#dl label')],c=document.getElementById('cnt');
function upd(){c.textContent=document.querySelectorAll('#dl input:checked').length+' selected'}
function vis(){const q=f.value.toLowerCase(),gv=g.value;rows.forEach(r=>r.style.display=(r.dataset.k.includes(q)&&(!gv||r.dataset.g.includes('|'+gv+'|')))?'':'none')}
f.addEventListener('input',vis);g.addEventListener('change',vis);
const s=document.getElementById('srt'),dl=document.getElementById('dl');
function ipk(v){const p=v.split('.');return p.length===4&&p.every(x=>/^\\d+$/.test(x))?p.map(x=>x.padStart(3,'0')).join('.'):'~'+v}
function srt(){const by=s.value;rows.sort((a,b)=>{const ka=by==='ip'?ipk(a.dataset.ip):a.dataset.n,kb=by==='ip'?ipk(b.dataset.ip):b.dataset.n;return ka<kb?-1:ka>kb?1:0});
 rows.forEach(r=>dl.appendChild(r));try{localStorage.setItem('netcmd_sort',by)}catch(e){}}
s.addEventListener('change',srt);try{const v=localStorage.getItem('netcmd_sort');if(v){s.value=v;srt()}}catch(e){}
function sel(v){rows.forEach(r=>{if(r.style.display!=='none')r.querySelector('input').checked=v});upd()}
document.getElementById('dl').addEventListener('change',upd);upd();
// preselection from a link: /?ip=192.0.2.10 (repeatable), e.g. from the LibreNMS device page
try{const pre=new URLSearchParams(location.search).getAll('ip');if(pre.length){let first=null;
 rows.forEach(r=>{if(pre.includes(r.dataset.ip)){r.querySelector('input').checked=true;if(!first)first=r}});upd();
 if(first)first.scrollIntoView({block:'center'})}}catch(e){}
</script>"""

SETTINGS_TABS = """<div class="bar tabs" style="margin-bottom:10px">
 <a class="btn {{ '' if tab == 'general' else 'sec' }}" href="{{ url_for('settings_page') }}">General and Scripting</a>
 <a class="btn sec" href="{{ url_for('settings_page') }}#locate">MAC/IP-Locate</a>
 {% if user and user.role == 'admin' %}<a class="btn {{ '' if tab == 'syslog' else 'sec' }}" href="{{ url_for('syslog_settings') }}">Syslog</a>
 <a class="btn {{ '' if tab == 'mail' else 'sec' }}" href="{{ url_for('mail_page') }}">Mail</a>
 <a class="btn sec" href="{{ url_for('ipm_collectors') }}">Collectors</a>{% endif %}
</div>"""

AUTHFORM = """
  <label>Login</label><input type="text" name="login" required>
  <label>Password</label><input type="password" name="password" required>
  <label style="font-weight:400"><input type="checkbox" name="enable_mode" value="1" checked> Enable mode (send 'enable' when the prompt ends with '&gt;')</label>
  <label>Enable password (if empty, the login password is used)</label><input type="password" name="enable_password">
  <label>Protocol</label>
  <select name="protocol"><option value="auto">SSH, then Telnet if SSH fails</option>
   <option value="ssh">SSH only</option><option value="telnet">Telnet only</option></select>
"""

INDEX = ("""
{% if error %}<div class="card err">{{ error }}</div>{% endif %}
<form method="post" action="{{ url_for('start_run') }}" class="grid" autocomplete="off">
""" + DEVCARD + """ <div class="card">
""" + AUTHFORM + """  <label>Commands (one per line, sent as typed, in enable mode - an empty line sends Enter, e.g. to answer a [confirm] question)</label>
  <div class="bar" style="position:relative">
   <input type="text" id="scrq" placeholder="Load a saved script: type part of its name or description" autocomplete="off" style="flex:1;min-width:260px">
   <a class="mut" href="{{ url_for('scripts_page') }}">Manage scripts</a>
   <div id="scrl" class="picker" hidden></div></div>
  <div id="scrcur" class="mut">{% if script_name %}Loaded script: <b>{{ script_name }}</b>{% endif %}</div>
  <textarea name="commands" id="cmds" required placeholder="show clock&#10;show version | include uptime">{{ commands }}</textarea>
  <div class="bar"><button type="submit" name="action" value="run">Run</button>
   <input type="text" name="script_name" id="scrname" value="" placeholder="Script name (to save)" style="width:220px">
   <button type="submit" name="action" value="saverun" id="saverun" class="sec" disabled>Save and Run</button>
   <span class="mut">Passwords are not stored.</span></div>
  <div class="mut">Save and Run: saves the commands as a new script, then runs them. If the name is already used, an index is added: "name (2)".</div>
 </div>
</form>
""" + DEVJS + """
<script>
const SCRIPTS={{ scripts_json|safe }};
(function(){
 const q=document.getElementById('scrq'),l=document.getElementById('scrl'),cur=document.getElementById('scrcur'),
       nm=document.getElementById('scrname'),sv=document.getElementById('saverun');
 let hits=[],pos=-1;
 function esc(t){return String(t).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
 function show(){const v=q.value.trim().toLowerCase();
  hits=SCRIPTS.filter(sc=>!v||sc.name.toLowerCase().includes(v)||sc.desc.toLowerCase().includes(v));
  const total=hits.length;hits=hits.slice(0,50);pos=-1;
  if(!SCRIPTS.length){l.innerHTML='<div class="mut">No script saved yet.</div>'}
  else if(!total){l.innerHTML='<div class="mut">No match.</div>'}
  else{l.innerHTML=hits.map((sc,i)=>'<div class="it" data-i="'+i+'"><b>'+esc(sc.name)+'</b>'+(sc.desc?' <span class="mut">'+esc(sc.desc.split(String.fromCharCode(10))[0])+'</span>':'')+'</div>').join('')+
   (total>hits.length?'<div class="mut">'+(total-hits.length)+' more: type more characters</div>':'')}
  l.hidden=false}
 function pick(i){const sc=hits[i];if(!sc)return;document.getElementById('cmds').value=sc.body;
  cur.innerHTML='Loaded script: <b>'+esc(sc.name)+'</b>';q.value='';l.hidden=true}
 function hl(){l.querySelectorAll('.it').forEach((e,i)=>e.classList.toggle('on',i===pos))}
 q.addEventListener('input',show);q.addEventListener('focus',show);
 q.addEventListener('keydown',e=>{if(l.hidden)return;
  if(e.key==='ArrowDown'){pos=Math.min(pos+1,hits.length-1);hl();e.preventDefault()}
  else if(e.key==='ArrowUp'){pos=Math.max(pos-1,0);hl();e.preventDefault()}
  else if(e.key==='Enter'){e.preventDefault();pick(pos<0?0:pos)}
  else if(e.key==='Escape'){l.hidden=true}});
 l.addEventListener('mousedown',e=>{const it=e.target.closest('.it');if(it){e.preventDefault();pick(+it.dataset.i)}});
 q.addEventListener('blur',()=>setTimeout(()=>{l.hidden=true},150));
 function st(){const on=nm.value.trim()!=='';sv.disabled=!on;sv.classList.toggle('sec',!on)}
 nm.addEventListener('input',st);st();
})();
</script>""")

MS_HELP = """<details class="card"><summary><b>Syntax</b></summary><table>
 <tr><td><code>{Conn SW-CORE}</code> or <code>{Conn 192.0.2.10}</code></td><td>Block for this device, run after the previous block (sequential)</td></tr>
 <tr><td><code>{1Conn SW-A}</code> <code>{1Conn SW-B}</code> <code>{2Conn SW-C}</code></td><td>Stage number: the blocks of a stage run at the same time, stages in ascending order (not mixed with <code>{Conn}</code>)</td></tr>
 <tr><td><code>{Wait 30}</code></td><td>Pause in seconds (max 3600): inside a block, in the session; at the end of a block, after it (e.g. after a reload)</td></tr>
 <tr><td><code>{Set vlan=20}</code> then <code>{vlan}</code></td><td>Variable used in commands and device names; its value is asked before each run (empty default = must be filled)</td></tr>
 <tr><td>Device names</td><td>LibreNMS name or display name; type <code>{Conn </code> to pick from the list</td></tr>
 <tr><td>Errors</td><td>After a stage with an error, 5 seconds to cancel, then the script continues</td></tr>
</table></details>"""

MULTI = """
{% if msg %}<div class="card {{ 'err' if err else 'ok' }}">{{ msg }}</div>{% endif %}
<form method="post" action="{{ url_for('multi_preview') }}" class="card" autocomplete="off">
 <div class="bar"><b>Multi Scripting</b><span class="mut">one script, several devices</span></div>
 <div class="bar" style="position:relative">
  <input type="text" id="scrq" placeholder="Load a saved script: type part of its name or description" autocomplete="off" style="flex:1;min-width:260px">
  <a class="mut" href="{{ url_for('scripts_page') }}">Scripts Library</a>
  <div id="scrl" class="picker" hidden></div></div>
 <div id="scrcur" class="mut">{% if script_name %}Loaded script: <b>{{ script_name }}</b>{% endif %}</div>
 <div style="position:relative">
  <textarea name="script" id="ms" required spellcheck="false" style="min-height:360px" placeholder="{Set vlan=20}&#10;{1Conn SW-ACCESS-1}&#10;configure terminal&#10;vlan {vlan}&#10;end&#10;{1Conn SW-ACCESS-2}&#10;...">{{ script }}</textarea>
  <div id="devl" class="picker" hidden style="position:absolute;left:0;right:0;max-height:260px;overflow:auto"></div>
 </div>
 <div class="bar"><button type="submit">Preview</button>
  <input type="text" name="script_name" value="{{ script_name }}" placeholder="Script name (to save)" style="width:240px">
  <button type="submit" class="sec" formaction="{{ url_for('multi_page') }}" name="action" value="save">Save to library</button></div>
</form>
""" + MS_HELP + """
<script>
const SCRIPTS={{ scripts_json|safe }};const DEVS={{ devs_json|safe }};
(function(){
 function esc(t){return String(t).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
 const q=document.getElementById('scrq'),l=document.getElementById('scrl'),cur=document.getElementById('scrcur'),ta=document.getElementById('ms');
 let hits=[];
 function show(){const v=q.value.trim().toLowerCase();hits=SCRIPTS.filter(s=>!v||s.name.toLowerCase().includes(v)||s.desc.toLowerCase().includes(v)).slice(0,50);
  l.innerHTML=hits.length?hits.map((s,i)=>'<div class="it" data-i="'+i+'"><b>'+esc(s.name)+'</b>'+(s.multi?' <span class="mut">[multi]</span>':'')+'</div>').join(''):'<div class="mut">No match.</div>';l.hidden=false}
 q.addEventListener('input',show);q.addEventListener('focus',show);q.addEventListener('blur',()=>setTimeout(()=>{l.hidden=true},150));
 l.addEventListener('mousedown',e=>{const it=e.target.closest('.it');if(!it)return;e.preventDefault();const s=hits[+it.dataset.i];
  ta.value=s.body;document.querySelector('[name=script_name]').value=s.name;cur.innerHTML='Loaded script: <b>'+esc(s.name)+'</b>';l.hidden=true});
 // {Conn picker
 const dl=document.getElementById('devl');let dh=[],dp=0,ctx=null;
 function lineCtx(){const p=ta.selectionStart,b=ta.value.lastIndexOf('\\n',p-1)+1,t=ta.value.slice(b,p);const m=t.match(/^\\s*\\{\\s*\\d*\\s*conn\\s+([^}]*)$/i);
  return m?{start:p-m[1].length,end:p,q:m[1].toLowerCase()}:null}
 function dshow(){ctx=lineCtx();if(!ctx){dl.hidden=true;return}
  dh=DEVS.filter(d=>!ctx.q||(d.label+' '+d.ip).toLowerCase().includes(ctx.q)).slice(0,40);dp=0;
  if(!dh.length){dl.hidden=true;return}
  dl.innerHTML=dh.map((d,i)=>'<div class="it'+(i===0?' on':'')+'" data-i="'+i+'"><b>'+esc(d.label)+'</b> <span class="mut">'+esc(d.ip)+' '+esc(d.os)+'</span></div>').join('');dl.hidden=false}
 function dpick(i){const d=dh[i];if(!d||!ctx)return;const v=ta.value,after=v.slice(ctx.end);const close=after.startsWith('}')?'':'}';
  ta.value=v.slice(0,ctx.start)+d.label+close+after;const pos=ctx.start+d.label.length+1;ta.setSelectionRange(pos,pos);dl.hidden=true;ta.focus()}
 ta.addEventListener('input',dshow);ta.addEventListener('click',dshow);
 ta.addEventListener('keydown',e=>{if(dl.hidden)return;
  if(e.key==='ArrowDown'){dp=Math.min(dp+1,dh.length-1);e.preventDefault()}else if(e.key==='ArrowUp'){dp=Math.max(dp-1,0);e.preventDefault()}
  else if(e.key==='Enter'||e.key==='Tab'){e.preventDefault();dpick(dp);return}else if(e.key==='Escape'){dl.hidden=true;return}else{return}
  dl.querySelectorAll('.it').forEach((x,i)=>x.classList.toggle('on',i===dp))});
 dl.addEventListener('mousedown',e=>{const it=e.target.closest('.it');if(it){e.preventDefault();dpick(+it.dataset.i)}});
 ta.addEventListener('blur',()=>setTimeout(()=>{dl.hidden=true},150));
})();
</script>"""

MULTI_PREVIEW = """
<form method="post" action="{{ url_for('multi_run') }}" class="grid" autocomplete="off">
 <div class="card">
  <div class="bar"><b>Preview</b><span class="mut">{{ nblocks }} block(s), {{ stages|length }} stage(s)</span></div>
  {% if errors %}<div class="card err"><b>Script refused, nothing will be sent:</b><ul>{% for e in errors %}<li>{{ e }}</li>{% endfor %}</ul></div>{% endif %}
  <table><tr><th>Stage</th><th>Device</th><th>IP</th><th>Commands</th><th>Wait after</th></tr>
  {% for no, blocks in stages %}{% for b in blocks %}<tr><td>{{ no }}{% if blocks|length > 1 %} <span class="mut">(parallel)</span>{% endif %}</td>
   <td>{{ b.name }}</td><td class="mut">{{ b.ip or '?' }}</td>
   <td><details><summary>{{ b.commands|length }} line(s)</summary><pre>{{ b.shown }}</pre></details></td>
   <td>{{ (b.wait_after ~ ' s') if b.wait_after else '' }}</td></tr>{% endfor %}{% endfor %}
  </table>
  <textarea name="script" hidden>{{ script }}</textarea>
  <input type="hidden" name="script_name" value="{{ script_name }}">
  <div class="bar"><a class="btn sec" href="{{ url_for('multi_page', edit=1) }}" onclick="this.closest('form').action='{{ url_for('multi_page') }}';this.closest('form').submit();return false">Back to the editor</a></div>
 </div>
 <div class="card">
  {% if variables %}<b>Variables</b>
  {% for name, val in variables %}<label>{{ '{' ~ name ~ '}' }}</label><input type="text" name="var_{{ name }}" value="{{ val }}" required>{% endfor %}
  <div class="bar"><button type="submit" class="sec" formaction="{{ url_for('multi_preview') }}" formnovalidate>Update preview</button></div>{% endif %}
  <b>Credentials (same for every device)</b>
""" + AUTHFORM + """
  <label style="font-weight:400"><input type="checkbox" name="confirm" value="1" required> I have checked the preview</label>
  <div class="bar"><button type="submit" {{ 'disabled' if errors }}>Run</button><span class="mut">Passwords are not stored.</span></div>
 </div>
</form>"""

MRUN = """
<div class="card">
 <div class="bar"><b>Multi run #{{ run.id }}</b><span class="mut">{{ run.started }} - login {{ run.login }} - {{ run.protocol }} - from {{ run.client_ip }}</span>
  <span id="state" class="mut"></span>
  {% if user and user.role == 'admin' %}<form method="post" action="{{ url_for('run_cancel', run_id=run.id) }}" style="margin:0" id="cf"><button type="submit" class="sec" id="cbtn">Cancel the script</button></form>{% endif %}
  <a class="btn sec" href="{{ url_for('export_run', run_id=run.id) }}">Export .txt</a></div>
 <div id="pause" class="card err" hidden></div>
 <details><summary>Script</summary><pre>{{ run.commands }}</pre></details>
</div>
<div class="card"><div id="sum" class="bar"></div><table><thead><tr><th>Stage</th><th>Device</th><th>IP</th><th>Status</th><th>Detail</th><th>Proto</th><th>Time</th></tr></thead>
<tbody id="tb"></tbody></table></div>
<script>
const open=new Set();
function esc(s){return (s||'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
function draw(d){
 const cnt={};let h='';
 d.results.forEach(r=>{cnt[r.status]=(cnt[r.status]||0)+1;const o=open.has(r.id)?' open':'';const x=r.extra||{};
  h+='<tr><td>'+(x.stage||'')+'</td><td><a href="{{ url_for("devices_page") }}?ip='+encodeURIComponent(r.ip)+'">'+esc(r.name)+'</a></td><td class="mut">'+esc(r.ip)+'</td>'+
   '<td class="s-'+r.status+'">'+r.status.replace('_',' ')+'</td><td>'+
   (r.output?'<details data-id="'+r.id+'"'+o+'><summary>'+(esc(r.error)||'output')+'</summary><pre>'+esc(r.output)+'</pre></details>':esc(r.error))+
   '</td><td>'+esc(r.protocol_used)+'</td><td>'+(r.duration!=null?r.duration+'s':'')+'</td></tr>'});
 document.getElementById('tb').innerHTML=h;
 document.querySelectorAll('#tb details').forEach(e=>e.addEventListener('toggle',()=>{const i=+e.dataset.id;e.open?open.add(i):open.delete(i)}));
 document.getElementById('sum').innerHTML=Object.keys(cnt).map(k=>'<span class="s-'+k+'">'+cnt[k]+' '+k.replace('_',' ')+'</span>').join('');
 const ms=d.run.ms||{},pz=document.getElementById('pause'),left=Math.ceil((ms.pause_until||0)-Date.now()/1000);
 if(left>0){pz.hidden=false;pz.innerHTML='<b>Error in stage '+ms.stage+'</b> ('+ms.errors+' device(s)): the script continues in '+left+' s unless cancelled.'}else{pz.hidden=true}
 const fin=['done','cancelled'].includes(d.run.status);
 document.getElementById('state').textContent=fin?(d.run.status+' '+(d.run.finished||'')):(d.run.status==='cancelling'?'cancelling...':'running stage '+(ms.stage||'')+'...');
 const cf=document.getElementById('cf');if(cf&&fin)cf.hidden=true;
 return fin;
}
async function poll(){const r=await fetch('{{ url_for("api_run", run_id=run.id) }}');const d=await r.json();if(!draw(d))setTimeout(poll,700)}
poll();
</script>"""

RUN = """
<div class="card">
 <div class="bar"><b>Run #{{ run.id }}</b><span class="mut">{{ run.started }} - login {{ run.login }} - {{ run.protocol }} - enable {{ 'on' if run.enable_mode else 'off' }} - from {{ run.client_ip }}</span>
  <span id="state" class="mut"></span>
  <a class="btn sec" href="{{ url_for('export_run', run_id=run.id) }}">Export .txt</a></div>
 <details><summary>Commands</summary><pre>{{ run.commands }}</pre></details>
</div>
<div class="card"><div id="sum" class="bar"></div><table><thead><tr><th>Device</th><th>IP</th><th>Status</th><th>Detail</th><th>Proto</th><th>Time</th></tr></thead>
<tbody id="tb"></tbody></table></div>
<script>
const rid={{ run.id }};const open=new Set();
function esc(s){return (s||'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
function draw(d){
 const cnt={ok:0,potential_error:0,cmd_error:0,conn_error:0,pending:0,running:0};
 let h='';d.results.forEach(r=>{cnt[r.status]=(cnt[r.status]||0)+1;
  const o=open.has(r.id)?' open':'';
  h+='<tr><td><a href="{{ url_for("devices_page") }}?ip='+encodeURIComponent(r.ip)+'">'+esc(r.name)+'</a></td><td class="mut">'+esc(r.ip)+'</td>'+
   '<td class="s-'+r.status+'">'+r.status.replace('_',' ')+'</td><td>'+
   (r.output?'<details data-id="'+r.id+'"'+o+'><summary>'+(esc(r.error)||'output')+'</summary><pre>'+esc(r.output)+'</pre></details>':esc(r.error))+
   '</td><td>'+esc(r.protocol_used)+'</td><td>'+(r.duration!=null?r.duration+'s':'')+'</td></tr>'});
 document.getElementById('tb').innerHTML=h;
 document.querySelectorAll('#tb details').forEach(e=>e.addEventListener('toggle',()=>{const i=+e.dataset.id;e.open?open.add(i):open.delete(i)}));
 document.getElementById('sum').innerHTML='<span class="s-ok">'+cnt.ok+' ok</span><span class="s-potential_error">'+cnt.potential_error+' potential error</span><span class="s-cmd_error">'+cnt.cmd_error+' command error</span>'+
  '<span class="s-conn_error">'+cnt.conn_error+' connection error</span><span class="mut">'+(cnt.pending+cnt.running)+' pending</span>';
 document.getElementById('state').textContent=d.run.status==='done'?'finished '+d.run.finished:'running...';
 return d.run.status==='done';
}
async function poll(){const r=await fetch('{{ url_for("api_run", run_id=run.id) }}');const d=await r.json();if(!draw(d))setTimeout(poll,2000)}
poll();
</script>"""

MACTRACE = ("""
{% if error %}<div class="card err">{{ error }}</div>{% endif %}
{% if dbans %}<div class="card"><div class="bar"><b>IP-MAC database</b><span class="mut">last known answer, before any live search</span>
 <a class="btn sec" href="{{ url_for('ipm_search', q=mac) }}">History</a></div>
 {% for a in dbans %}<div>{{ a.ip or '?' }}{% if a.vrf %} (VRF {{ a.vrf }}){% endif %} = <code>{{ disp(a.mac) }}</code>{% if a.vendor %} <span class="mut">{{ a.vendor }}</span>{% endif %}
  {% if a.port %} - {{ a.switch }} port {{ a.port }}{% if a.vlan %} VLAN {{ a.vlan }}{% endif %}{% endif %}
  <span class="mut">(IP seen {{ a.ip_seen or '-' }}, port seen {{ a.port_seen or '-' }})</span></div>{% endfor %}</div>{% endif %}
<form method="post" action="{{ url_for('mactrace') }}" class="grid" autocomplete="off">
""" + DEVCARD + """ <div class="card">
  <label>MAC address (full or beginning) or IP address</label>
  <input type="text" name="mac" required value="{{ mac }}" placeholder="0040.8c / 00:40:8C / 0011.2233.4455 / 192.0.2.25">
  <div class="mut">Every MAC address starting with the value is followed to its final port (a full MAC address gives one result).
   Limit: {{ st.mac_limit }} MAC addresses per search (Settings).</div>
  <fieldset style="border:1px solid var(--line);border-radius:4px;margin:10px 0;padding:4px 10px 10px">
   <legend class="mut">Options, on every visited switch</legend>
   <label style="font-weight:400"><input type="checkbox" name="dhcp" value="1" {{ 'checked' if dhcp == '1' }}> Check ALSO DHCP Leases (<code>show ip dhcp binding</code>, all VRFs, switches serving DHCP only): last IP address of a MAC, even when it is no longer connected ("lease only")</label>
   <label style="font-weight:400"><input type="checkbox" name="arp" value="1" {{ 'checked' if arp == '1' }}> Resolve IP by ARP (global table and the VRFs listed by <code>{{ st.vrf_cmd }}</code>)</label>
  </fieldset>
  <fieldset style="border:1px solid var(--line);border-radius:4px;margin:10px 0;padding:4px 10px 10px">
   <legend class="mut">IP address only: ARP lookup</legend>
   <label>Gateway (L3 device holding the ARP table)</label>
   <select name="gw" id="gw" data-sel="{{ gw }}"></select>
   <label>VRF (empty = global table)</label><input type="text" name="vrf" value="{{ vrf }}" placeholder="e.g. USERS">
   <label style="font-weight:400"><input type="checkbox" name="vrf_discover" value="1" {{ 'checked' if vrf_discover == '1' }}> Discover VRFs (VRF empty: global table, then every VRF listed by <code>{{ st.vrf_cmd }}</code>)</label>
   <div class="mut">Only the switches checked on the left are listed. An address not in the gateway ARP table
    (e.g. a gateway on another firewall or router) is reported as not found: use the MAC address.</div>
  </fieldset>
""" + AUTHFORM + """  <label>Max hops</label><input type="text" name="max_hops" value="{{ max_hops }}" style="width:90px">
  <div class="bar"><button type="submit">Trace</button><span class="mut">Passwords are not stored.</span></div>

  <div class="mut" style="margin-top:8px">Each switch is visited once: <code>show mac address-table | include &lt;mac&gt;</code>; a MAC address on a trunk
   with a CDP neighbor (Port-channel: one of its members) is followed on the neighbor management IP, otherwise its port is the final port
   (with the <code>show lldp neighbors</code> line of the port). A trunk without CDP neighbor is reported as "behind uplink".</div>
 </div>
</form>
""" + DEVJS + """
<script>
(function(){const gw=document.getElementById('gw');let keep=gw.dataset.sel||'';
 function fill(){const cur=gw.value||keep;keep='';const opts=[...document.querySelectorAll('#dl input:checked')].map(i=>i.value);
  gw.innerHTML='';const o0=document.createElement('option');o0.value='';o0.textContent=opts.length?'-- choose --':'-- check switches on the left first --';gw.appendChild(o0);
  opts.forEach(v=>{const o=document.createElement('option');const p=v.split('|');o.value=v;o.textContent=(p[1]||p[0])+' ('+p[0]+')';if(v===cur)o.selected=true;gw.appendChild(o)})}
 document.getElementById('dl').addEventListener('change',fill);
 document.querySelectorAll('.bar button').forEach(b=>b.addEventListener('click',()=>setTimeout(fill,0)));
 fill();setTimeout(fill,0);})();
</script>""")

MTRUN = """
<div class="card">
 <div class="bar"><b>MAC trace #{{ run.id }}</b><code class="big">{{ run.mac }}</code><span class="mut">{{ run.started }} - login {{ run.login }} - {{ run.protocol }} - enable {{ 'on' if run.enable_mode else 'off' }} - from {{ run.client_ip }}</span>
  <span id="state" class="mut"></span>
  <a class="btn sec" href="{{ url_for('export_run', run_id=run.id) }}">Export .txt</a>
  <a class="btn sec" href="{{ url_for('mactrace', mac=run.input) }}">New trace</a></div>
 <div id="summary" class="big" style="margin-top:6px"></div>
</div>
<div class="card"><table><thead><tr><th>Try</th><th>Hop</th><th>Switch</th><th>IP</th><th>Result</th><th>Detail</th><th>Proto</th><th>Time</th></tr></thead>
<tbody id="tb"></tbody></table></div>
<script>
const open=new Set();const lnms={{ lnms_url|tojson }};
function esc(s){return (s==null?'':String(s)).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
function dev(name,id){return id&&lnms?'<a href="'+esc(lnms)+'device/'+encodeURIComponent(id)+'" target="_blank" rel="noopener" title="Open in LibreNMS">'+esc(name)+'</a>':esc(name)}
function draw(d){
 let h='';d.results.forEach(r=>{const x=r.extra||{};const o=open.has(r.id)?' open':'';
  let det=esc(r.error);
  if(r.status==='resolved'&&x.macs&&x.macs.length){det=esc(r.error)+'<br>'+x.macs.map(m=>'<a href="{{ url_for("mactrace") }}?mac='+encodeURIComponent(m.mac)+'">Trace '+esc(m.mac)+'</a> <span class="mut">VRF='+esc(m.vrf)+(m.intf?', '+esc(m.intf):'')+'</span>').join(' &nbsp; ')}
  if(r.status==='transit'&&x.next_ip){det='VLAN '+esc(x.vlan||'-')+' - '+esc(x.intf)+(x.via&&x.via!==x.intf?' via '+esc(x.via):'')+' trunk to '+dev(x.next_name||x.next_ip,x.next_lnms_id)+' ('+esc(x.next_ip)+')'}
  if(r.output)det='<details data-id="'+r.id+'"'+o+'><summary>'+det+'</summary><pre>'+esc(r.output)+'</pre></details>';
  h+='<tr><td>'+esc(x.attempt)+'</td><td>'+esc(x.hop)+'</td><td>'+dev(r.name,r.lnms_id)+'</td><td class="mut">'+esc(r.ip)+'</td>'+
   '<td class="s-'+r.status+'">'+r.status.replace('_',' ')+'</td><td>'+det+'</td><td>'+esc(r.protocol_used)+'</td><td>'+(r.duration!=null?r.duration+'s':'')+'</td></tr>'});
 document.getElementById('tb').innerHTML=h;
 document.querySelectorAll('#tb details').forEach(e=>e.addEventListener('toggle',()=>{const i=+e.dataset.id;e.open?open.add(i):open.delete(i)}));
 const sm=document.getElementById('summary');const fin=d.results.find(r=>r.status==='found');
 if(d.run.status==='done'){sm.className='big '+(fin?'s-found':'s-not_found');
  sm.innerHTML=fin?'Found: '+dev(fin.name,fin.lnms_id)+' ('+esc(fin.ip)+') port '+esc((fin.extra||{}).intf)+', VLAN '+esc((fin.extra||{}).vlan||'-')+
   ((fin.extra||{}).lldp?'<pre style="max-height:160px">'+esc(fin.extra.lldp)+'</pre>':''):esc(d.run.summary)}
 else{sm.className='big mut';sm.textContent='Tracing...'}
 document.getElementById('state').textContent=d.run.status==='done'?'finished '+d.run.finished:'running...';
 return d.run.status==='done';
}
async function poll(){const r=await fetch('{{ url_for("api_run", run_id=run.id) }}');const d=await r.json();if(!draw(d))setTimeout(poll,1500)}
poll();
</script>"""

SCRIPTS = """
{% if msg %}<div class="card {{ 'err' if err else '' }}">{{ msg }}</div>{% endif %}
<div class="card"><div class="bar"><b>Scripts Library</b><span class="mut">({{ scripts|length }})</span>
 <a class="btn" href="{{ url_for('script_edit', script_id=0) }}">New script</a>
 <input type="text" id="sflt" placeholder="Filter by name, description or command" style="flex:1;min-width:240px"></div>
<table><thead><tr><th>Name</th><th>Description</th><th>Commands</th><th>Created</th><th>Modified</th><th></th></tr></thead><tbody id="stb">
{% for sc in scripts %}<tr data-k="{{ (sc.name ~ ' ' ~ (sc.description or '') ~ ' ' ~ sc.body)|lower }}"><td><a href="{{ url_for('script_edit', script_id=sc.id) }}">{{ sc.name }}</a>{% if sc.multi %} <span class="tag">multi</span>{% endif %}</td>
<td style="white-space:pre-line;max-width:360px">{{ sc.description or '' }}</td>
<td><details><summary><code>{{ sc.body.splitlines()[0] if sc.body else '' }}</code>{% if sc.body.splitlines()|length > 1 %} <span class="mut">(+{{ sc.body.splitlines()|length - 1 }} lines)</span>{% endif %}</summary><pre>{{ sc.body }}</pre></details></td>
<td class="mut" style="white-space:nowrap">{{ sc.created or '' }}</td><td class="mut" style="white-space:nowrap">{{ sc.updated or '' }}</td>
<td style="white-space:nowrap">{% if sc.multi %}<a class="btn sec" href="{{ url_for('multi_page', script=sc.id) }}">Use in Multi Scripting</a>{% else %}<a class="btn sec" href="{{ url_for('index', script=sc.id) }}">Use in Common Scripting</a>{% endif %}
 <a class="btn sec" href="{{ url_for('script_edit', script_id=sc.id) }}">Edit / rename</a>
 <form method="post" action="{{ url_for('script_delete', script_id=sc.id) }}" style="display:inline" data-name="{{ sc.name }}" onsubmit="return confirm('Delete script ' + this.dataset.name + ' ?')">
  <button type="submit" class="sec" style="color:var(--err)">Delete</button></form></td></tr>
{% else %}<tr><td colspan="6" class="mut">No script yet. Create one here, or use "Save and Run" on the New run page.</td></tr>{% endfor %}
</tbody></table></div>
<script>
const sf=document.getElementById('sflt'),sr=[...document.querySelectorAll('#stb tr[data-k]')];
sf.addEventListener('input',()=>{const v=sf.value.toLowerCase();sr.forEach(r=>r.style.display=r.dataset.k.includes(v)?'':'none')});
</script>"""

SCRIPT_EDIT = """
{% if msg %}<div class="card err">{{ msg }}</div>{% endif %}
<form method="post" class="card" style="max-width:900px" autocomplete="off">
 <div class="bar"><b>{{ 'Edit script' if script_id else 'New script' }}</b>
  {% if script_id %}<span class="mut">created {{ created or '-' }} - modified {{ updated or '-' }}</span>{% endif %}</div>
 <label>Name</label><input type="text" name="name" value="{{ name }}" required maxlength="80">
 <label>Description</label><textarea name="description" style="min-height:70px;font-family:inherit" maxlength="2000">{{ description }}</textarea>
 <label>Commands (one per line, sent as typed - an empty line sends Enter)</label>
 <textarea name="body" required>{{ body }}</textarea>
 <div class="bar"><button type="submit">Save</button><a class="btn sec" href="{{ url_for('scripts_page') }}">Cancel</a></div>
</form>"""

MPRUN = """
<div class="card">
 <div class="bar"><b>MAC trace #{{ run.id }}</b><code class="big">{{ run.mac }}</code><span class="mut">{{ run.started }} - login {{ run.login }} - {{ run.protocol }} - from {{ run.client_ip }}</span>
  <span id="state" class="mut"></span>
  <a class="btn sec" href="{{ url_for('export_run', run_id=run.id) }}">Export .txt</a>
  <a class="btn sec" href="{{ url_for('export_run_csv', run_id=run.id) }}">Export .csv</a>
  <a class="btn sec" href="{{ url_for('mactrace', mac=run.input) }}">New trace</a></div>
 <div id="summary" class="big" style="margin-top:6px"></div>
</div>
<div class="card"><div class="bar"><b>MAC addresses</b><input type="text" id="mflt" placeholder="Filter (MAC, switch, port, VLAN, LLDP, IP...)" style="flex:1;min-width:220px"></div>
<table><thead><tr><th>MAC</th><th>Status</th><th>Switch</th><th>Port</th><th>VLAN</th><th>LLDP neighbor</th><th>IP (ARP)</th><th>DHCP lease</th><th>Path</th></tr></thead>
<tbody id="mt"></tbody></table></div>
<div class="card"><div class="bar"><b>Switches visited</b></div><table><thead><tr><th>Depth</th><th>Switch</th><th>IP</th><th>Result</th><th>Detail</th><th>Proto</th><th>Time</th></tr></thead>
<tbody id="tb"></tbody></table></div>
<script>
const open=new Set();const lnms={{ lnms_url|tojson }};let rows=[];
const ST={found:'s-found',behind_uplink:'s-transit',lease_only:'s-pending',lost:'s-not_found',loop:'s-cmd_error',unreachable:'s-conn_error',not_visited:'s-cmd_error'};
function esc(s){return (s==null?'':String(s)).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
function dev(name,id){return id&&lnms?'<a href="'+esc(lnms)+'device/'+encodeURIComponent(id)+'" target="_blank" rel="noopener" title="Open in LibreNMS">'+esc(name)+'</a>':esc(name)}
function drawRows(){const q=document.getElementById('mflt').value.toLowerCase();let h='';
 rows.forEach(r=>{const k=[r.mac,r.status,r.switch,r.port,r.vlan,r.lldp,r.arp_ip,r.lease_ip].join(' ').toLowerCase();if(q&&!k.includes(q))return;
  h+='<tr><td><code>'+esc(r.mac)+'</code></td><td class="'+(ST[r.status]||'')+'" title="'+esc(r.detail)+'">'+esc(r.status.replace('_',' '))+'</td><td>'+dev(r.switch,r.lnms_id)+'</td><td>'+esc(r.port)+'</td><td>'+esc(r.vlan)+'</td><td>'+esc(r.lldp)+'</td><td>'+esc(r.arp_ip)+'</td><td title="'+esc(r.lease_exp)+'">'+esc(r.lease_ip)+'</td><td class="mut">'+esc((r.path_names||[]).join(' > '))+'</td></tr>'});
 document.getElementById('mt').innerHTML=h||'<tr><td colspan="9" class="mut">'+(rows.length?'No match.':'No result yet.')+'</td></tr>'}
document.getElementById('mflt').addEventListener('input',drawRows);
function draw(d){
 let h='';d.results.forEach(r=>{const x=r.extra||{};const o=open.has(r.id)?' open':'';let det=esc(r.error);
  if(r.status==='resolved'&&x.macs&&x.macs.length>1){det=esc(r.error)+'<br>'+x.macs.map(m=>'<a href="{{ url_for("mactrace") }}?mac='+encodeURIComponent(m.mac)+'">Trace '+esc(m.mac)+'</a> <span class="mut">VRF='+esc(m.vrf)+'</span>').join(' &nbsp; ')}
  if(r.output)det='<details data-id="'+r.id+'"'+o+'><summary>'+det+'</summary><pre>'+esc(r.output)+'</pre></details>';
  h+='<tr><td>'+esc(x.hop)+'</td><td>'+dev(r.name,r.lnms_id)+'</td><td class="mut">'+esc(r.ip)+'</td><td class="s-'+r.status+'">'+r.status.replace('_',' ')+'</td><td>'+det+'</td><td>'+esc(r.protocol_used)+'</td><td>'+(r.duration!=null?r.duration+'s':'')+'</td></tr>'});
 document.getElementById('tb').innerHTML=h;
 document.querySelectorAll('#tb details').forEach(e=>e.addEventListener('toggle',()=>{const i=+e.dataset.id;e.open?open.add(i):open.delete(i)}));
 rows=d.run.rows||[];drawRows();
 const sm=document.getElementById('summary');
 if(d.run.status==='done'){sm.className='big';sm.textContent=d.run.summary||''}else{sm.className='big mut';sm.textContent='Tracing... ('+d.results.length+' switch(es) so far)'}
 document.getElementById('state').textContent=d.run.status==='done'?'finished '+d.run.finished:'running...';
 return d.run.status==='done';
}
async function poll(){const r=await fetch('{{ url_for("api_run", run_id=run.id) }}');const d=await r.json();if(!draw(d))setTimeout(poll,2000)}
poll();
</script>"""

HISTORY = """
<div class="card"><div class="bar"><b>Runs</b><span class="mut">(last {{ runs|length }})</span></div>
<table><thead><tr><th>#</th><th>Started</th><th>Login</th><th>From</th><th>Proto</th><th>Devices</th><th title="ok / potential error / command error / connection error (MAC trace: result)">Results</th><th>Commands</th></tr></thead><tbody>
{% for r in runs %}<tr><td><a href="{{ url_for('show_run', run_id=r.id) }}">{{ r.id }}</a></td><td>{{ r.started }}</td><td>{{ r.login }}</td>
<td class="mut">{{ r.client_ip }}</td><td>{{ r.protocol }}</td><td>{{ r.device_count }}</td>
{% if r.kind == 'macprefix' %}<td>{% if r.status != 'done' %}<span class="mut">running</span>{% else %}<span class="{{ 's-not_found' if (r.summary or '').startswith(('Internal', 'Interrupted', '0 MAC')) else 's-found' }}">{{ r.summary }}</span>{% endif %}</td>
<td><b>MAC trace</b> <code>{{ r.commands }}</code></td></tr>
{% elif r.kind == 'mactrace' %}<td>{% if r.status != 'done' %}<span class="mut">running</span>{% else %}<span class="{{ 's-found' if (r.summary or '').startswith('Found') else 's-not_found' }}">{{ r.summary }}</span>{% endif %}</td>
<td><b>MAC trace</b> <code>{{ r.commands }}</code></td></tr>
{% else %}<td><span class="s-ok">{{ r.ok }}</span> / <span class="s-potential_error">{{ r.pot }}</span> / <span class="s-cmd_error">{{ r.cmd }}</span> / <span class="s-conn_error">{{ r.conn }}</span>{% if r.status != 'done' %} <span class="mut">running</span>{% endif %}</td>
<td><code>{{ r.commands.splitlines()[0] if r.commands else '' }}{% if r.commands and r.commands.splitlines()|length > 1 %} (+{{ r.commands.splitlines()|length - 1 }}){% endif %}</code></td></tr>{% endif %}
{% endfor %}</tbody></table></div>"""

DEVICES = """
<div class="card"><form class="bar" method="get"><b>Device history</b>
<select name="ip" onchange="this.form.submit()"><option value="">-- choose a device --</option>
{% for d in known %}<option value="{{ d.ip }}" {% if d.ip == ip %}selected{% endif %}>{{ d.name }} ({{ d.ip }})</option>{% endfor %}</select></form></div>
{% if ip %}<div class="card"><div class="bar"><b>{{ name }}</b><span class="mut">{{ ip }} - {{ rows|length }} execution(s)</span></div>
<table><thead><tr><th>Run</th><th>Date</th><th>Login</th><th>Status</th><th>Output</th></tr></thead><tbody>
{% for r in rows %}<tr><td><a href="{{ url_for('show_run', run_id=r.run_id) }}">#{{ r.run_id }}</a></td><td>{{ r.started or r.run_started }}</td><td>{{ r.login }}</td>
<td class="s-{{ r.status }}">{{ r.status|replace('_', ' ') }}</td>
<td><details><summary>{{ r.error or 'output' }}</summary><pre>{{ r.output or '' }}</pre></details></td></tr>
{% endfor %}</tbody></table></div>{% endif %}"""


MAIL_PAGE = """
""" + SETTINGS_TABS + """
<h2>Mail</h2>
{% if msg %}<div class="card {{ 'err' if err else 'ok' }}">{{ msg }}</div>{% endif %}
<div class="card" style="max-width:900px">
 <h3>Current configuration</h3>
 <p>Status: {% if missing %}<b style="color:var(--err)">not configured</b> - missing: {{ missing|join(', ') }}{% else %}<b style="color:var(--ok)">ready</b> ({{ provider_label }}){% endif %}</p>
 <table class="msum">{% for lbl, val, ok in summary %}<tr><td>{{ lbl }}</td><td{% if not ok %} style="color:var(--err);font-weight:600"{% endif %}>{{ val }}</td></tr>{% endfor %}
  <tr><td>Last test</td><td>{% if last_test %}{{ last_test.ts }} to {{ last_test.recipients }}: {% if last_test.status == 'sent' %}<b style="color:var(--ok)">sent</b>{% else %}<b style="color:var(--err)">{{ last_test.status }}</b> <span style="color:var(--err)">{{ last_test.error }}</span>{% endif %}{% else %}<span class="mut">never tested</span>{% endif %}</td></tr>
  <tr><td>Last mail</td><td>{% if last_mail %}{{ last_mail.ts }} ({{ last_mail.source }}): {% if last_mail.status == 'sent' %}<span style="color:var(--ok)">sent</span>{% else %}<span style="color:var(--err)">{{ last_mail.status }} - {{ last_mail.error }}</span>{% endif %}{% else %}<span class="mut">none</span>{% endif %}</td></tr>
 </table>
 <form method="post" class="bar" style="margin-top:10px">
  <input type="hidden" name="action" value="test">
  <input type="text" name="test_to" value="{{ test_to or st.notify_to }}" placeholder="recipient@domain.com" style="min-width:320px"><button type="submit">Test this configuration</button>
 </form>
</div>
<div class="card" style="max-width:900px">
 <h3>1. Sending</h3>
 <form method="post" autocomplete="off">
  <input type="hidden" name="action" value="save">
  <label>Send with</label>
  <select name="mail_provider" id="mprov" onchange="mprovShow()">
   {% for k, lbl in providers %}<option value="{{ k }}" {{ 'selected' if st.mail_provider == k }}>{{ lbl }}</option>{% endfor %}
  </select>
  <div class="mp" data-p="m365">
   <div class="card" style="background:var(--bg);margin:8px 0">
    <b>Microsoft 365 setup script</b> - <a href="{{ url_for('mail_m365_script') }}" download>download netcmd-m365-setup.ps1</a>
    <ol style="margin:6px 0 0 18px;padding:0">
     <li>On a Windows PC, as a Microsoft 365 administrator (Application Administrator in Entra ID and Organization Management in Exchange), open PowerShell 7 or Windows PowerShell 5.1.</li>
     <li>Go to the download folder and unblock the file: <code>Unblock-File .\netcmd-m365-setup.ps1</code> (if needed for this window only: <code>Set-ExecutionPolicy -Scope Process Bypass</code>).</li>
     <li>Run it with the sender address to create: <code>.\netcmd-m365-setup.ps1 -Sender netcmd@yourdomain.com -Name "NetCmd - {{ host_name }}"</code></li>
     <li>Sign in when asked (a code in the browser for Graph, then Exchange Online). Missing PowerShell modules are installed for the current user after confirmation. If Windows proposes "Stay signed in to all your apps", untick "Allow my organization to manage my device" and choose "No, sign in to this app only".</li>
     <li>The script creates the application, its secret, the shared mailbox and the restriction "send only from this mailbox", checks it, then prints a configuration block (also copied to the clipboard).</li>
     <li>Paste that block below, Save, then "Test this configuration". Exchange can take 30 minutes to 2 hours to apply the restriction: a first test may fail with ErrorAccessDenied.</li>
    </ol>
   </div>
   <label>Paste the configuration block printed by netcmd-m365-setup.ps1</label>
   <textarea name="m365_block" rows="3" style="min-height:0" placeholder='{"tenant":"...","client":"...","sender":"...","secret":"..."}'></textarea>
   <details style="margin-top:8px"><summary>Or enter the values one by one</summary>
    <div class="grid">
     <div><label>Tenant ID</label><input type="text" name="m365_tenant" value="{{ st.m365_tenant }}"></div>
     <div><label>Client ID (application ID)</label><input type="text" name="m365_client" value="{{ st.m365_client }}"></div>
     <div><label>Sender mailbox</label><input type="text" name="m365_sender" value="{{ st.m365_sender }}"></div>
     <div><label>Authentication</label><select name="m365_auth"><option value="secret" {{ 'selected' if st.m365_auth != 'cert' }}>Client secret</option><option value="cert" {{ 'selected' if st.m365_auth == 'cert' }}>Certificate</option></select></div>
     <div><label>Client secret value {% if st.m365_secret %}(stored, empty = keep){% endif %}</label><input type="password" name="m365_secret" value="" autocomplete="new-password"></div>
    </div>
    <label>Certificate (PEM)</label><textarea name="m365_cert" rows="3" style="min-height:0">{{ st.m365_cert }}</textarea>
    <label>Private key (PEM, unencrypted) {% if st.m365_key %}(stored, empty = keep){% endif %}</label><textarea name="m365_key" rows="2" style="min-height:0"></textarea>
   </details>
  </div>
  <div class="mp" data-p="smtp">
   <div class="grid">
    <div><label>SMTP server</label><input type="text" name="smtp_host" value="{{ st.smtp_host }}" placeholder="mail.domain.com"></div>
    <div><label>Security / port</label><select name="smtp_security">
      <option value="starttls" {{ 'selected' if st.smtp_security == 'starttls' }}>STARTTLS (587)</option>
      <option value="ssl" {{ 'selected' if st.smtp_security == 'ssl' }}>SSL/TLS (465)</option>
      <option value="none" {{ 'selected' if st.smtp_security == 'none' }}>None (25, internal relay)</option></select></div>
    <div><label>Port (empty = default of the security)</label><input type="text" name="smtp_port" value="{{ st.smtp_port }}"></div>
    <div><label>From address</label><input type="text" name="smtp_from" value="{{ st.smtp_from }}" placeholder="netcmd@domain.com"></div>
    <div><label>User (empty = no authentication)</label><input type="text" name="smtp_user" value="{{ st.smtp_user }}"></div>
    <div><label>Password {% if st.smtp_pass %}(stored, empty = keep){% endif %}</label><input type="password" name="smtp_pass" value="" autocomplete="new-password"></div>
   </div>
  </div>
  <div class="mp" data-p="gmail">
   <p class="mut">Gmail account with 2-Step Verification, app password created in the Google account (Security > App passwords). Server smtp.gmail.com:587 STARTTLS.</p>
   <div class="grid">
    <div><label>Gmail address</label><input type="text" name="gmail_user" value="{{ st.gmail_user }}"></div>
    <div><label>App password (16 letters) {% if st.gmail_pass %}(stored, empty = keep){% endif %}</label><input type="password" name="gmail_pass" value="" autocomplete="new-password"></div>
   </div>
  </div>
  <div class="grid">
   <div><label>Default recipients (separated by ; or ,)</label><input type="text" name="notify_to" value="{{ st.notify_to }}"></div>
   <div><label>Subject prefix</label><input type="text" name="notify_prefix" value="{{ st.notify_prefix }}"></div>
  </div>
  <div class="bar"><button type="submit">Save</button></div>
 </form>
 </div>
<div class="card" style="max-width:900px">
 <h3>2. LibreNMS alerts</h3>
 {% if lnms_err %}<p style="color:var(--err)">{{ lnms_err }}</p>
 {% elif lnms_tr %}<p>Transport <b>{{ lnms_tr.transport_name }}</b> in LibreNMS{% if lnms_tr.is_default %} (default){% endif %}{% if lnms_op %}, operation <b>NetCmd mail</b> (id {{ lnms_op }}): select it in Alerts > Alert Rules > rule > Operation{% endif %}.{% if lnms_free %} {{ lnms_free }} enabled alert rule(s) have no notification yet.{% endif %}</p>
 {% else %}<p>No NetCmd transport in LibreNMS yet.</p>{% endif %}
 <form method="post">
  <input type="hidden" name="action" value="lnms">
  <label style="font-weight:400"><input type="checkbox" name="attach" value="1" {{ 'checked' if not lnms_tr }}> also use it for the alert rules that have no notification yet</label>
  <div class="bar"><button type="submit">{{ 'Update' if lnms_tr else 'Create' }} LibreNMS transport</button></div>
 </form>
 <details style="margin-top:8px"><summary>Manual setup (other LibreNMS server, or no database rights)</summary>
 <table>
  <tr><th>Field</th><th>Value</th></tr>
  <tr><td>Transport type</td><td>API</td></tr>
  <tr><td>API Method</td><td><code>POST</code> (Send as form: unticked)</td></tr>
  <tr><td>API URL</td><td><code style="user-select:all">{{ notify_url }}</code></td></tr>
  <tr><td>Options</td><td>empty = default recipients, or <code>to=a@domain.com;b@domain.com</code></td></tr>
  <tr><td>headers</td><td>{% if notify_header %}<code style="user-select:all">{{ notify_header }}</code>{% else %}created with the first transport or token{% endif %}</td></tr>
  <tr><td>body</td><td><pre style="margin:0;user-select:all">{{ body_template }}</pre></td></tr>
 </table>
 <form method="post" style="margin-top:8px"><input type="hidden" name="action" value="token"><button type="submit" class="sec">Generate a new notify token</button> (then update the transport)</form>
 </details>
</div>
<div class="card">
 <h3>Mail log (last 200)</h3>
 <table class="sx" data-x="mail-log"><tr><th>Date</th><th>Source</th><th>Recipients</th><th>Subject</th><th>Status</th><th>Error</th></tr>
 {% for r in log %}<tr><td>{{ r.ts }}</td><td>{{ r.source }}</td><td>{{ r.recipients }}</td><td>{{ r.subject }}</td>
  <td>{% if r.status == 'sent' %}<span style="color:var(--ok)">sent</span>{% else %}<span style="color:var(--err)">{{ r.status }}</span>{% endif %}</td><td>{{ r.error or '' }}</td></tr>
 {% else %}<tr><td colspan="6" class="mut">No mail sent yet.</td></tr>{% endfor %}
 </table>
</div>
<script>
function mprovShow(){var v=document.getElementById('mprov').value;document.querySelectorAll('.mp').forEach(function(d){d.style.display=d.getAttribute('data-p')===v?'':'none';});}
mprovShow();
</script>
"""

NOTIFY_BODY_TEMPLATE = """title={{ $title }}
severity={{ $severity }}
state={{ $state }}
hostname={{ $hostname }}
sysName={{ $sysName }}
timestamp={{ $timestamp }}
rule={{ $name }}
---
{{ $msg }}"""

SL_NAV_HTML = """<div class="bar" style="margin-bottom:10px">{links}</div>"""

SL_FILTER_FORM = """
<form method="get" action="{{ action }}" class="card" id="slf">
 <div class="grid">
  <div><label>From</label><input type="datetime-local" name="from" value="{{ p['from'].strftime('%Y-%m-%dT%H:%M') }}"></div>
  <div><label>To (empty = now)</label><input type="datetime-local" name="to" value="{{ p['to'].strftime('%Y-%m-%dT%H:%M') if p['to'] else '' }}"></div>
  <div><label>Severity up to</label><select name="sevmax">{% for i in range(8) %}<option value="{{ i }}" {{ 'selected' if p.sevmax == i }}>{{ i }} {{ sev[i] }}{{ ' (all)' if i == 7 }}</option>{% endfor %}</select></div>
  <div><label>Facility</label><select name="fac"><option value="">all</option>{% for f in fac %}<option value="{{ loop.index0 }}" {{ 'selected' if p.fac == loop.index0 }}>{{ f }}</option>{% endfor %}</select></div>
 </div>
 <label>Sources (none selected = all; Ctrl+click for several)</label>
 <select name="src" multiple size="6" style="width:100%">{% for r in sources %}<option value="{{ r.id }}" {{ 'selected' if r.id in p.src }}>{{ label(r) }}</option>{% endfor %}</select>
 <label>Conditions</label>
 <div id="conds">
 {% for c in (p.conds or [['any', 'contains', '']]) + [['any', 'contains', '']] %}
  <div class="bar cond"><select name="cf">{% for k, l in fields %}<option value="{{ k }}" {{ 'selected' if c[0] == k }}>{{ l }}</option>{% endfor %}</select>
  <select name="co">{% for k, l in ops %}<option value="{{ k }}" {{ 'selected' if c[1] == k }}>{{ l }}</option>{% endfor %}</select>
  <input type="text" name="cv" value="{{ c[2] }}" style="min-width:300px"></div>
 {% endfor %}
 </div>
 <div class="bar"><select name="mode"><option value="all" {{ 'selected' if p.mode == 'all' }}>all conditions (AND)</option><option value="any" {{ 'selected' if p.mode == 'any' }}>any condition (OR)</option></select>
 <button type="button" class="sec" onclick="var d=document.querySelector('#conds .cond:last-child').cloneNode(true);d.querySelector('input').value='';document.getElementById('conds').appendChild(d)">+ condition</button>
 <button type="submit">Apply</button> <a class="btn sec" href="{{ action }}">Reset</a></div>
</form>
"""

SYSLOG_MESSAGES = """
<h2>Syslog - View and Export</h2>
{{ sl_nav|safe }}
{% if err %}<div class="card err">{{ err }}</div>{% endif %}
""" + SL_FILTER_FORM + """
<div class="card">
 <div class="bar"><b>{{ total_txt }}</b> message(s){% if pages > 1 %} - page {{ pg }} / {{ pages }}{% endif %}
 {% if pg > 1 %}<a class="btn sec" href="?{{ qs }}&pg={{ pg - 1 }}">Previous</a>{% endif %}
 {% if pg < pages %}<a class="btn sec" href="?{{ qs }}&pg={{ pg + 1 }}">Next</a>{% endif %}
 {% if user and user.role == 'admin' %}<span style="margin-left:auto"></span>
  <form method="post" action="{{ url_for('syslog_export') }}?{{ qs }}" class="bar" style="margin:0">
   <select name="fmt">{% for f in formats %}<option>{{ f }}</option>{% endfor %}</select>
   <select name="grp">{% for k, l in gmodes %}<option value="{{ k }}" {{ 'selected' if k == '1' }}>{{ l }}</option>{% endfor %}</select>
   <label style="font-weight:400;margin:0" title="-12.34 dBm and -9.80 dBm give one line; ports, IP and MAC addresses, times are kept"><input type="checkbox" name="norm" value="1"> merge variable numbers</label>
   <button type="submit">Export</button></form>
  <a class="btn sec" href="{{ url_for('syslog_rules') }}?{{ qs_rule }}">Alert rule from this filter</a>{% endif %}</div>
 {% if cov %}<p class="mut" style="margin:4px 0 8px">Coverage: {{ cov.messages }} message(s) from {{ cov.devices }} device(s), first {{ cov.first or '-' }}, last {{ cov.last or '-' }}</p>{% endif %}
 <table class="sx" data-x="syslog"><tr><th>Received</th><th>Severity</th><th>Source</th><th>Program</th><th>Message</th></tr>
 {% for r in rows %}<tr><td data-v="{{ r.received }}">{{ r.received|string|truncate(19, True, '') }}</td><td class="sev{{ r.sev }}">{{ r.sev }} {{ sev[r.sev] }}</td>
  <td title="{{ r.host }}">{{ r.device or r.host }}<br><span class="mut">{{ r.ip }}</span></td><td>{{ r.program }}</td><td style="white-space:pre-wrap;word-break:break-word">{{ r.msg }}</td></tr>
 {% else %}<tr><td colspan="5" class="mut">No message for this filter.</td></tr>{% endfor %}
 </table>
</div>
<style>.sev0,.sev1,.sev2,.sev3{color:var(--err);font-weight:600}.sev4{color:var(--warn);font-weight:600}.sev5{color:var(--acc)}.sev7{color:var(--mut)}</style>
"""

SYSLOG_EXPORTS = """
<h2>Syslog - Exports</h2>
{{ sl_nav|safe }}
{% if msg %}<div class="card {{ 'err' if err else 'ok' }}">{{ msg }}</div>{% endif %}
<div class="card">
 <p class="mut">Background exports (above {{ threshold }} lines). Files kept {{ keep }} day(s).</p>
 <table><tr><th>#</th><th>Created</th><th>By</th><th>Format</th><th>Status</th><th>Lines</th><th>Size</th><th>Filter</th><th></th></tr>
 {% for j in jobs %}<tr><td>{{ j.id }}</td><td>{{ j.created }}</td><td>{{ j.username }}</td><td>{{ j.fmt }}<br><span class="mut">{{ glabel(j.grp) }}</span></td>
  <td>{{ j.status }}{% if j.error %}: {{ j.error }}{% endif %}</td><td>{{ j.rows }}</td><td>{{ hb(j.size) }}</td><td>{{ j.desc }}</td>
  <td>{% if j.status == 'done' %}<a class="btn" href="{{ url_for('syslog_export_download', jid=j.id) }}">Download</a>{% endif %}
   <form method="post" style="display:inline"><input type="hidden" name="delete" value="{{ j.id }}"><button class="sec" type="submit">Delete</button></form></td></tr>
 {% else %}<tr><td colspan="9" class="mut">No background export.</td></tr>{% endfor %}
 </table>
</div>
"""

SYSLOG_RULES = """
<h2>Syslog - Alerts</h2>
{{ sl_nav|safe }}
{% if msg %}<div class="card {{ 'err' if err else 'ok' }}">{{ msg }}</div>{% endif %}
<div class="card">
 <table><tr><th>Name</th><th>On</th><th>Filter</th><th>Fires when</th><th>Recipients</th><th>Last check</th><th>Last alert</th><th></th></tr>
 {% for r in rules %}<tr><td>{{ r.name }}</td><td>{{ 'yes' if r.enabled else 'no' }}</td><td>{{ r.desc }}</td>
  <td>&ge; {{ r.min_count }} in {{ r.window_min }} min (pause {{ r.cooldown_min }} min)</td><td>{{ r.recipients or 'default' }}</td>
  <td>{{ r.last_check }} ({{ r.last_count }})</td><td>{{ r.last_fired or '-' }} ({{ r.fired }})</td>
  <td><a class="btn sec" href="{{ url_for('syslog_rules', edit=r.id) }}">Edit</a>
   <form method="post" style="display:inline"><input type="hidden" name="delete" value="{{ r.id }}"><button class="sec" type="submit">Delete</button></form></td></tr>
 {% else %}<tr><td colspan="8" class="mut">No rule. Build a filter on the Messages page, then "Alert rule from this filter".</td></tr>{% endfor %}
 </table>
</div>
<form method="post" class="card" style="max-width:1000px">
 <h3>{{ 'Edit rule' if rule.id else 'New rule' }}</h3>
 <input type="hidden" name="id" value="{{ rule.id or '' }}">
 <div class="grid">
  <div><label>Name</label><input type="text" name="name" value="{{ rule.name or '' }}"></div>
  <div><label>Enabled</label><select name="enabled"><option value="1">yes</option><option value="0" {{ 'selected' if rule.id and not rule.enabled }}>no</option></select></div>
  <div><label>Fires at (messages)</label><input type="text" name="min_count" value="{{ rule.min_count or 1 }}"></div>
  <div><label>Within (minutes)</label><input type="text" name="window_min" value="{{ rule.window_min or 5 }}"></div>
  <div><label>Pause after an alert (minutes)</label><input type="text" name="cooldown_min" value="{{ rule.cooldown_min if rule.cooldown_min is not none else 60 }}"></div>
  <div><label>Recipients (empty = default of the Mail page)</label><input type="text" name="recipients" value="{{ rule.recipients or '' }}"></div>
 </div>
 <p class="mut">Filter (the period is ignored: the rule looks at the last minutes):</p>
""" + SL_FILTER_FORM.replace('<form method="get" action="{{ action }}" class="card" id="slf">', '<div>').replace(
    '<button type="submit">Apply</button> <a class="btn sec" href="{{ action }}">Reset</a></div>\n</form>', '</div></div>') + """
 <div class="bar"><button type="submit" name="save" value="1">Save rule</button></div>
</form>
"""

SYSLOG_SETUP = """
<h2>Syslog - Setup your devices</h2>
{{ sl_nav|safe }}
<div class="card" style="max-width:1000px">
 <p>Send the logs to <b>{{ srv }}</b>, UDP or TCP port <b>514</b>. Replace <code>{{ srv }}</code> if the devices reach this server
 through another address. The source is identified by the IP address the messages come from: send from the address
 LibreNMS polls (source interface) so that the source is linked to its LibreNMS device.</p>
 <p><b>Time:</b> configure NTP on every device (same time source as this server, which uses {{ tz }}): the reception time is
 always recorded, the device time is kept as "reported" and is only reliable when the device clock is.</p>
</div>
{% for d in devices %}<div class="card" style="max-width:1000px">
 <h3>{{ d.title }}</h3>
 {% if d.cli %}<pre style="user-select:all">{{ d.cli|replace('SERVER', srv) }}</pre>{% endif %}
 {% if d.steps %}<ol>{% for x in d.steps %}<li>{{ x|replace('SERVER', srv) }}</li>{% endfor %}</ol>{% endif %}
 {% if d.note %}<p class="mut">{{ d.note }}</p>{% endif %}
 <p class="mut">Source: <a href="{{ d.src }}" target="_blank" rel="noopener">{{ d.src }}</a></p>
</div>{% endfor %}
"""

SL_SETUP_DEVICES = [
    {"title": "Cisco IOS / IOS-XE (Catalyst 2960, 3560, 9200...)",
     "cli": "configure terminal\n service timestamps log datetime msec localtime\n"
            " logging source-interface <management interface, for example Vlan1>\n logging trap informational\n"
            " logging discriminator NETCMD facility drops SMART_LIC mnemonics drops CFGLOG_LOGGEDCMD|CONFIG_I\n"
            " logging host SERVER discriminator NETCMD\nend\nwrite memory",
     "note": "The discriminator keeps the Smart Licensing messages, the typed configuration commands (CFGLOG_LOGGEDCMD) and "
             "the 'Configured from' messages (SYS-5-CONFIG_I) on the switch. "
             "logging trap sets the highest severity sent (informational = 0 to 6). Message counter and sequence numbers "
             "can stay on: NetCmd removes them and shows %FACILITY-SEVERITY-MNEMONIC as program. Test: send log 6 netcmd test.",
     "src": "https://www.cisco.com/c/en/us/td/docs/routers/sdwan/command/iosxe/qualified-cli-command-reference-guide/m-logging-commands.html"},
    {"title": "Cisco Catalyst 1300 / CBS 250-350",
     "cli": "configure\n logging host SERVER severity informational description NetCmd\nend\ncopy running-config startup-config",
     "note": "Optional: port (default 514), facility (default local7). show syslog-servers lists the servers.",
     "src": "https://www.cisco.com/c/en/us/td/docs/switches/campus-lan-switches-access/Catalyst-1200-and-1300-Switches/cli/C1300-cli/syslog-commands.html"},
    {"title": "MikroTik RouterOS 6",
     "cli": "/system logging action set remote remote=SERVER remote-port=514 bsd-syslog=yes\n"
            "/system logging add topics=info action=remote\n/system logging add topics=warning action=remote\n"
            "/system logging add topics=error action=remote\n/system logging add topics=critical action=remote",
     "note": "Optional: src-address=<router address known to LibreNMS> on the remote action.",
     "src": "https://wiki.mikrotik.com/wiki/Log"},
    {"title": "MikroTik RouterOS 7",
     "cli": "/system/logging/action/set remote remote=SERVER remote-log-format=syslog\n"
            "/system/logging/add topics=info action=remote\n/system/logging/add topics=warning action=remote\n"
            "/system/logging/add topics=error action=remote\n/system/logging/add topics=critical action=remote",
     "note": "remote-log-format exists on recent RouterOS 7 versions; on older versions use bsd-syslog=yes instead. "
             "The messages carry the router identity (/system/identity).",
     "src": "https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/log/"},
    {"title": "pfSense",
     "steps": ["Status > System Logs, tab Settings.", "General Logging Options: Log Message Format BSD (RFC 3164).",
               "Remote Logging Options: tick Send log messages to remote syslog server.",
               "Remote log servers: SERVER:514.", "Remote Syslog Contents: Everything (or the categories wanted).", "Save."],
     "note": "The pfSense syslog daemon sends over UDP only. Source Address: the interface on the network of this server.",
     "src": "https://docs.netgate.com/pfsense/en/latest/monitoring/logs/remote.html"},
    {"title": "ESET PROTECT On-Prem",
     "steps": ["Recent versions: More > Settings > Export > Add Syslog server: host SERVER, port 514, enable the toggle, "
               "select the categories (Detection, Audit, Notification).",
               "Older versions: More > Settings > Advanced Settings > Syslog server > Use Syslog server (host SERVER, port 514, "
               "UDP or TCP), then Logging > Export logs to Syslog. Save."],
     "note": "The events of the managed computers (detections, firewall, HIPS, audit) are sent by the ESET PROTECT server, "
             "so the source is the ESET PROTECT server. ESET PROTECT Cloud sends from the Internet: it needs a public, "
             "filtered access to this server and is not covered here.",
     "src": "https://help.eset.com/protect_admin/latest/en-US/admin_server_settings_export_to_syslog.html"},
    {"title": "Linux server (rsyslog)",
     "cli": "# /etc/rsyslog.d/90-netcmd.conf\n*.info @@SERVER:514\n# then: systemctl restart rsyslog",
     "note": "@@ = TCP, @ = UDP.",
     "src": "https://www.rsyslog.com/doc/configuration/actions.html"},
]

SYSLOG_LAST = """
<h2>Syslog - Last {{ n_max }} Messages</h2>
{{ sl_nav|safe }}
{% if err %}<div class="card err">{{ err }}</div>{% endif %}
<form method="get" id="slf" action="{{ url_for('syslog_last') }}" class="card">
 <input type="hidden" name="s" id="sls" value="{{ f.s }}"><input type="hidden" name="o" id="slo" value="{{ f.o }}">
 <div class="bar"><b>{{ rows|length }}</b> message(s){% if rows|length >= n_max %} (the {{ n_max }} newest){% endif %}
  {% if active.values()|select|list %}<span class="mut">matching the filters</span>{% endif %}
  <span class="mut">- funnel: filter the column; click a title: ascending, descending, no sort</span>
  <a class="btn sec" href="{{ url_for('syslog_last') }}">Reset</a> <button type="submit" class="sec">Refresh</button></div>
 <table id="slast"><thead><tr>
  {% macro head(i, t, k) %}<th data-c="{{ i }}"><span class="hd"><span class="tt">{{ t }}</span><span class="so">&#8661;</span><span class="fn{{ ' on' if active[k] }}" title="Filter"><svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 4h18l-7 8v6l-4 2v-8z"/></svg></span></span>
   <div class="fp">{{ caller() }}<div class="fb"><button type="submit">Apply</button> <button type="button" class="sec fc">Clear</button></div></div></th>{% endmacro %}
  {% call head(0, 'Received', 'rec') %}<label>From</label><input type="datetime-local" name="from" value="{{ f['from'] }}"><label>To</label><input type="datetime-local" name="to" value="{{ f.to }}">{% endcall %}
  {% call head(1, 'Severity', 'sev') %}<div class="ck"><label class="sal"><input type="checkbox" class="sa"> <b>Select all</b></label>{% for i in range(8) %}<label><input type="checkbox" name="sev" value="{{ i }}" {{ 'checked' if (not f.sev or i in f.sev) }}> {{ i }} {{ sev[i] }}</label>{% endfor %}</div>{% endcall %}
  {% call head(2, 'Source', 'src') %}<input type="text" class="fs" placeholder="search the list"><div class="ck"><label class="sal"><input type="checkbox" class="sa"> <b>Select all</b></label>{% for r in sources %}<label><input type="checkbox" name="src" value="{{ r.id }}" {{ 'checked' if (not f.src or r.id in f.src) }}> {{ label(r) }}</label>{% endfor %}</div>{% endcall %}
  {% call head(3, 'IP', 'ip') %}<input type="text" class="fs" placeholder="search the list"><div class="ck"><label class="sal"><input type="checkbox" class="sa"> <b>Select all</b></label>{% for ip in ips %}<label><input type="checkbox" name="ip" value="{{ ip }}" {{ 'checked' if (not f.ip or ip in f.ip) }}> {{ ip }}</label>{% endfor %}</div>{% endcall %}
  {% call head(4, 'Program', 'prog') %}<input type="text" class="fs" placeholder="search the list"><div class="ck"><label class="sal"><input type="checkbox" class="sa"> <b>Select all</b></label>{% for pr in progs %}<label><input type="checkbox" name="prog" value="{{ pr }}" {{ 'checked' if (not f.prog or pr in f.prog) }}> {{ pr if pr else '(empty)' }}</label>{% endfor %}</div>{% endcall %}
  {% call head(5, 'Message', 'msg') %}<label>Contains</label><input type="text" name="msg" value="{{ f.msg }}" style="min-width:260px">{% endcall %}
 </tr></thead>
 <tbody>{% for r in rows %}<tr data-i="{{ loop.index0 }}"><td data-v="{{ r.received }}">{{ r.received|truncate(19, True, '') }}</td><td class="sev{{ r.sev }}" data-v="{{ r.sev }}">{{ r.sev }} {{ sev[r.sev] }}</td>
  <td>{{ r.device or r.hostname or r.host }}</td><td class="mut" data-v="{{ r.ip_key }}">{{ r.ip }}</td><td>{{ r.program }}</td><td style="white-space:pre-wrap;word-break:break-word">{{ r.msg }}</td></tr>
 {% else %}<tr><td colspan="6" class="mut">No message.</td></tr>{% endfor %}</tbody></table>
</form>
<style>.sev0,.sev1,.sev2,.sev3{color:var(--err);font-weight:600}.sev4{color:var(--warn);font-weight:600}.sev5{color:var(--acc)}.sev7{color:var(--mut)}
#slast th{vertical-align:top;white-space:nowrap;position:relative}#slast .hd{display:flex;align-items:center;gap:5px}
#slast .tt{cursor:pointer;user-select:none}#slast .so{cursor:pointer;color:var(--mut);font-size:12px;user-select:none}#slast .so.on{color:var(--acc);font-weight:700}
#slast .fn{cursor:pointer;color:var(--mut);display:inline-flex;margin-left:auto;padding:2px}#slast .fn.on{color:#fff;background:var(--acc);border-radius:3px}
#slast .fp{display:none;position:absolute;top:100%;left:0;z-index:50;background:var(--card);border:1px solid var(--line);border-radius:6px;padding:8px;min-width:230px;box-shadow:0 6px 18px rgba(0,0,0,.18);font-weight:400}
#slast th:last-child .fp{left:auto;right:0}#slast .fp.open{display:block}
#slast .fp .ck{max-height:240px;overflow:auto;margin:4px 0}#slast .fp .ck label{display:block;font-weight:400;margin:2px 0;white-space:nowrap}#slast .fp .ck .sal{border-bottom:1px solid var(--line);padding-bottom:3px;margin-bottom:4px}
#slast .fp .fs{width:100%;padding:3px 5px}#slast .fp input[type=datetime-local],#slast .fp input[name=msg]{width:100%;padding:3px 5px}
#slast .fb{margin-top:6px;display:flex;gap:6px}</style>
<script>
(function(){const t=document.getElementById('slast'),tb=t.tBodies[0],ths=[...t.tHead.rows[0].cells],fs=document.getElementById('sls'),fo=document.getElementById('slo');
 const rows=[...tb.querySelectorAll('tr[data-i]')];let sc=fs.value===''?-1:+fs.value,sd=fo.value==='a'?1:(fo.value==='d'?-1:0);
 const val=(tr,c)=>{const td=tr.children[c];return td.dataset.v!==undefined?td.dataset.v:td.textContent.trim().toLowerCase()};
 const num=v=>v!==''&&!isNaN(v);
 function draw(){
  ths.forEach((th,i)=>{const s=th.querySelector('.so');s.textContent=i!==sc||!sd?'\u21D5':(sd>0?'\u25B2':'\u25BC');s.classList.toggle('on',i===sc&&sd!==0)});
  let list=rows.slice();
  if(sc>=0&&sd){list.sort((a,b)=>{const x=val(a,sc),y=val(b,sc);const r=num(x)&&num(y)?x-y:x.localeCompare(y);return r*sd||(a.dataset.i-b.dataset.i)})}
  list.forEach(tr=>tb.appendChild(tr));
  fs.value=sc>=0&&sd?sc:'';fo.value=sd>0?'a':(sd<0?'d':'');}
 const closeAll=x=>document.querySelectorAll('#slast .fp.open').forEach(p=>{if(p!==x)p.classList.remove('open')});
 ths.forEach((th,i)=>{const fp=th.querySelector('.fp');
  const cyc=e=>{e.stopPropagation();if(sc!==i){sc=i;sd=1}else{sd=sd===1?-1:(sd===-1?0:1)}draw()};
  th.querySelector('.tt').addEventListener('click',cyc);th.querySelector('.so').addEventListener('click',cyc);
  th.querySelector('.fn').addEventListener('click',e=>{e.stopPropagation();closeAll(fp);fp.classList.toggle('open');const x=fp.querySelector('input[type=text],input[type=datetime-local]');if(fp.classList.contains('open')&&x)x.focus()});
  fp.addEventListener('click',e=>e.stopPropagation());
  fp.querySelector('.fc').addEventListener('click',()=>{fp.querySelectorAll('input').forEach(x=>{if(x.type==='checkbox')x.checked=false;else x.value=''});document.getElementById('slf').submit()});
  const sa=fp.querySelector('.sa'),items=()=>[...fp.querySelectorAll('.ck label:not(.sal) input')];
  const sync=()=>{if(!sa)return;const it=items(),n=it.filter(x=>x.checked).length;sa.checked=n===it.length;sa.indeterminate=n>0&&n<it.length};
  if(sa){sa.addEventListener('change',()=>{items().forEach(x=>{if(x.closest('label').style.display!=='none')x.checked=sa.checked});sync()});items().forEach(x=>x.addEventListener('change',sync));sync()}
  const q=fp.querySelector('.fs');if(q)q.addEventListener('input',()=>{const v=q.value.toLowerCase();fp.querySelectorAll('.ck label:not(.sal)').forEach(l=>l.style.display=l.textContent.toLowerCase().includes(v)?'':'none')});
  if(q)q.addEventListener('keydown',e=>{if(e.key==='Enter')e.preventDefault()});
  fp.addEventListener('keydown',e=>{if(e.key==='Escape')fp.classList.remove('open')});});
 document.getElementById('slf').addEventListener('submit',()=>{document.querySelectorAll('#slast .fp .ck').forEach(ck=>{const it=[...ck.querySelectorAll('label:not(.sal) input')];
  if(it.length&&it.every(x=>x.checked))it.forEach(x=>x.disabled=true)})});
 document.addEventListener('click',()=>closeAll(null));
 draw();})();
</script>"""

SYSLOG_PAGE = """
<h2>Syslog</h2>
{{ sl_nav|safe }}
{% if s.error %}<div class="card err">{{ s.error }}</div>{% else %}
<div class="card" style="max-width:900px">
 <table>
  <tr><td>Reception</td><td>{% if s.heartbeat %}last write {{ s.heartbeat.split(' ')[0] }} {{ s.heartbeat.split(' ')[1] }}{% else %}<b style="color:var(--err)">netcmd-syslog never wrote: check the service</b>{% endif %}</td></tr>
  <tr><td>Store size</td><td>{{ hb(s.size) }} (limit {{ st.sl_max_disk_pct }}% of the disk = {{ hb(s.disk_total * (st.sl_max_disk_pct|int) // 100) }})</td></tr>
  <tr><td>Days kept</td><td>{{ s.first_day }} to {{ s.last_day }} (partitions)</td></tr>
  <tr><td>Sources</td><td>{{ s.sources }} ({{ s.unknown }} not in LibreNMS)</td></tr>
  <tr><td>Last maintenance</td><td>{{ s.maintenance or '-' }}</td></tr>
 </table>
</div>
<div class="card" style="max-width:900px">
 <h3>Today</h3>
 <table><tr><th>Severity</th><th>Messages</th><th>Volume</th><th>Kept</th></tr>
 {% for i in range(8) %}<tr><td>{{ i }} {{ sev[i] }}</td><td>{{ s.today.get(i, (0, 0))[0] }}</td><td>{{ hb(s.today.get(i, (0, 0))[1]) }}</td><td>{{ keep[i] }} day(s)</td></tr>{% endfor %}
 </table>
</div>
<div class="card">
 <h3>Sources (top 50 today)</h3>
 <table class="sx" data-x="syslog-sources"><tr><th>IP</th><th>Hostname (syslog)</th><th>LibreNMS device</th><th>Messages today</th><th>Last seen</th></tr>
 {% for r in s.top %}<tr><td>{{ r.ip }}</td><td>{{ r.hostname }}</td><td>{% if r.device_id %}{{ r.lnms_name }}{% else %}<span class="mut">unknown</span>{% endif %}</td><td>{{ r.n }}</td><td>{{ r.last_seen }}</td></tr>
 {% else %}<tr><td colspan="5" class="mut">No message received yet. Point the devices to UDP or TCP 514 of this server.</td></tr>{% endfor %}
 </table>
</div>
{% endif %}
"""

SYSLOG_SETTINGS = SETTINGS_TABS + """
<h2>Syslog - Settings</h2>
{{ sl_nav|safe }}
{% if msg %}<div class="card {{ 'err' if err else 'ok' }}">{{ msg }}</div>{% endif %}
<form method="post" class="card" style="max-width:700px">
 <h3>Retention per severity (days)</h3>
 <p class="mut">Messages older than this number of days are deleted (whole days: 1 = today and yesterday). Applied at the next maintenance (every 15 minutes).</p>
 <table><tr><th>Severity</th><th>Days</th><th>Default</th></tr>
 {% for i in range(8) %}<tr><td>{{ i }} {{ sev[i] }}</td><td><input type="text" name="sl_keep_{{ i }}" value="{{ keep[i] }}" style="width:90px"></td><td class="mut">{{ defaults[i] }}</td></tr>{% endfor %}
 </table>
 <label>Maximum size of the syslog store (% of the disk)</label>
 <input type="text" name="sl_max_disk_pct" value="{{ st.sl_max_disk_pct }}" style="width:90px">
 <h3>Exports</h3>
 <label>Direct export up to (lines; above: background export, mail with a download link)</label>
 <input type="text" name="sl_export_threshold" value="{{ st.sl_export_threshold }}" style="width:120px">
 <span class="mut">advised for this server: {{ rec[0] }} ({{ rec[1] }})</span>
 <label>Background export files kept (days)</label>
 <input type="text" name="sl_export_keep_days" value="{{ st.sl_export_keep_days }}" style="width:90px">
 <p class="mut">Above it, the oldest days are deleted first, least severe first (today is never deleted).</p>
 <p class="mut">LibreNMS keeps its own copy of the messages of its devices for {{ lnms_purge }} day(s) (setting syslog_purge).</p>
 <div class="bar"><button type="submit">Save</button></div>
</form>
"""

SETTINGS = """
""" + SETTINGS_TABS + """
{% if msg %}<div class="card {{ 'err' if err else '' }}">{{ msg }}</div>{% endif %}
<form method="post" action="{{ url_for('settings_page') }}" enctype="multipart/form-data" class="card" style="max-width:760px">
 <div class="bar"><b>Settings</b></div>
 <label style="font-weight:400"><input type="checkbox" name="link_librenms" value="1" {{ 'checked' if st.link_librenms == '1' }}> Device names are links to the device in LibreNMS</label>
 <label>LibreNMS URL (as seen from the browser)</label>
 <input type="text" name="librenms_web_url" value="{{ st.librenms_web_url }}" placeholder="{{ default_lnms }}">
 <div class="mut">Empty = {{ default_lnms }}</div>
 <label style="font-weight:400"><input type="checkbox" name="link_telnet" value="1" {{ 'checked' if st.link_telnet == '1' }}> Telnet link right of the device IP (telnet://)</label>
 <label style="font-weight:400"><input type="checkbox" name="link_ssh" value="1" {{ 'checked' if st.link_ssh == '1' }}> SSH link right of the device IP (ssh://)</label>
 <label style="font-weight:400"><input type="checkbox" name="show_groups" value="1" {{ 'checked' if st.show_groups == '1' }}> Display group in device list</label>
 <div class="bar" style="margin-top:14px" id="locate"><b>MAC/IP-Locate - MAC Trace VRF discovery</b></div>
 <label>Command listing the VRFs</label>
 <input type="text" name="vrf_cmd" value="{{ st.vrf_cmd }}" placeholder="show vrf brief">
 <label>Lookup field (column header holding the VRF name)</label>
 <input type="text" name="vrf_field" value="{{ st.vrf_field }}" placeholder="Name" style="max-width:240px">
 <div class="mut">Defaults: <code>show vrf brief</code> / <code>Name</code>. Example for older IOS: <code>show ip vrf</code> / <code>Name</code>.</div>
 <label>MAC Trace - maximum MAC addresses per search (1 to 1000)</label>
 <input type="text" name="mac_limit" value="{{ st.mac_limit }}" style="max-width:120px">
 <div class="mut">When the start switches see more matching MAC addresses, nothing is traced: use a longer MAC prefix. Default 100.</div>
 <div class="bar" style="margin-top:14px"><b>IP-MAC history</b><span class="mut">collectors: IP-MAC &gt; Collectors</span></div>
 <div class="grid" style="grid-template-columns:1fr 1fr">
  <div><label>L3 interval (minutes, ARP tables)</label><input type="text" name="ipm_interval_l3" value="{{ st.ipm_interval_l3 }}"></div>
  <div><label>L2 interval (minutes, MAC tables)</label><input type="text" name="ipm_interval_l2" value="{{ st.ipm_interval_l2 }}"></div>
  <div><label>L3 absence delay (minutes)</label><input type="text" name="ipm_grace_l3" value="{{ st.ipm_grace_l3 }}"></div>
  <div><label>L2 absence delay (minutes)</label><input type="text" name="ipm_grace_l2" value="{{ st.ipm_grace_l2 }}"></div>
  <div><label>Trace: database up to date below (minutes, 0 = interval)</label><input type="text" name="ipm_fresh" value="{{ st.ipm_fresh }}"></div>
  <div><label>History retention (days)</label><input type="text" name="ipm_retention" value="{{ st.ipm_retention }}"></div>
  <div><label>Probable uplink: port with at least (MAC addresses)</label><input type="text" name="ipm_uplink_macs" value="{{ st.ipm_uplink_macs }}"></div>
  <div><label>Keep last access port while only uplinks see the MAC (days, 0 = off)</label><input type="text" name="ipm_keep_access" value="{{ st.ipm_keep_access }}"></div>
  <div><label>UniFi AP ARP: older IP of a MAC ends after (hours; the newest IP stays active)</label><input type="text" name="ipm_ap_ip_hours" value="{{ st.ipm_ap_ip_hours }}"></div>
  <div><label>ARP command (global table)</label><input type="text" name="ipm_arp_cmd" value="{{ st.ipm_arp_cmd }}"></div>
  <div><label>ARP command per VRF ({vrf} = name)</label><input type="text" name="ipm_arp_vrf_cmd" value="{{ st.ipm_arp_vrf_cmd }}"></div>
  <div><label>MAC table command</label><input type="text" name="ipm_mac_cmd" value="{{ st.ipm_mac_cmd }}"></div>
  <div><label>VRF command fallback</label><input type="text" name="ipm_vrf_fallback" value="{{ st.ipm_vrf_fallback }}"></div>
 </div>
 <div class="mut">Advised minimum interval: {{ ipm_min }} (60 s per L3 collector + 30 s per L2 collector). The absence delays are raised to 2 intervals at least.
  Per-device commands: IP-MAC &gt; Collectors &gt; Edit.</div>
 <label style="font-weight:400"><input type="checkbox" name="ipm_confirm" value="1"> I accept an interval below the advised minimum (traffic overload risk)</label>
 <label style="font-weight:400"><input type="checkbox" name="ipm_lnms_import" value="1" {{ 'checked' if st.ipm_lnms_import == '1' }}> Import the ARP and MAC (FDB) tables known by LibreNMS</label>
 <label style="font-weight:400"><input type="checkbox" name="ipm_auto_cisco" value="1" {{ 'checked' if st.ipm_auto_cisco == '1' }}> New LibreNMS devices of the OS filter ({{ os_filter }}) become collectors automatically (L2, plus L3 when they route)</label>
 <label style="font-weight:400"><input type="checkbox" name="ipm_auto_pfsense" value="1" {{ 'checked' if st.ipm_auto_pfsense == '1' }}> New pfSense devices become L3 collectors automatically</label>
 <div class="mut">The LibreNMS device list is checked every {{ st.ipm_sync_minutes }} minutes: a device removed or disabled in LibreNMS disables its collector
  (its data becomes absent after the absence delay, history kept), a device back enables it again, a changed name or IP is updated.
  A collector removed by an administrator is never added back automatically (add it again from Collectors &gt; Add devices).</div>
 <label>Logo (square image, shown in the browser tab and left of the NetCmd title)</label>
 <div class="bar"><img src="{{ url_for('logo', v=logo_ver) }}" alt="" style="width:48px;height:48px;object-fit:contain;border:1px solid var(--line);border-radius:6px">
  <span class="mut">{{ 'Custom logo' if st.logo_ext else 'Built-in logo' }}</span></div>
 <input type="file" name="logo" accept=".png,.jpg,.jpeg,.gif,.webp,.ico,.svg">
 <div class="mut">PNG, JPG, GIF, WEBP, ICO or SVG, 512 KB max. A square image (e.g. 64x64 or 128x128) displays best.</div>
 {% if st.logo_ext %}<label style="font-weight:400"><input type="checkbox" name="logo_reset" value="1"> Remove the custom logo (back to the built-in logo)</label>{% endif %}
 <div class="bar" style="margin-top:12px"><button type="submit">Save</button></div>
</form>"""


def page(title, tpl, **ctx):
    st = ctx.get("st") or get_settings()
    ctx.setdefault("user", g.get("user"))
    body = render_template_string(tpl, **ctx)
    return render_template_string(BASE, title=title, body=body, logo_ver=st.get("logo_ver", "0"),
                                  app_version=APP_VERSION, source_url=SOURCE_URL, user=ctx["user"],
                                  export_mark=EXPORT_MARK)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    devices, error = get_devices(force=bool(request.args.get("refresh")))
    st = get_settings()
    scripts = get_scripts()
    script_id, commands, script_name = None, "", ""
    try:
        sid = int(request.args.get("script", "0"))
    except ValueError:
        sid = 0
    for sc in scripts:
        if sc["id"] == sid:
            script_id, commands, script_name = sc["id"], sc["body"], sc["name"]
    scripts_json = json.dumps([{"id": sc["id"], "name": sc["name"], "body": sc["body"], "desc": sc["description"] or ""}
                               for sc in scripts]).replace("<", "\\u003c")
    return page("Common Scripting", INDEX, devices=devices, error=error, os_filter=", ".join(OS_FILTER),
                groups=_cache.get("groups", []), st=st, lnms_url=librenms_web_url(st), devtitle="Devices",
                scripts=scripts, scripts_json=scripts_json, script_id=script_id, commands=commands,
                script_name=script_name)


@app.route("/scripts")
def scripts_page():
    msg = {"saved": "Script saved.", "deleted": "Script deleted."}.get(request.args.get("m", ""), "")
    scripts = [dict(sc, multi=ms_is_multi(sc["body"])) for sc in get_scripts()]
    return page("Scripts", SCRIPTS, scripts=scripts, msg=msg, err=False)


@app.route("/scripts/<int:script_id>", methods=["GET", "POST"])
def script_edit(script_id):
    msg = ""
    row = None
    if script_id:
        with db() as conn:
            row = conn.execute("SELECT * FROM scripts WHERE id=?", (script_id,)).fetchone()
        if row is None:
            abort(404)
        name, body, description = row["name"], row["body"], row["description"] or ""
    else:
        name, body, description = "", "", ""
    if request.method == "POST":
        name = request.form.get("name", "")
        body = clean_body(request.form.get("body", ""))
        description = request.form.get("description", "")
        if not body.strip():
            msg = "Commands required."
        else:
            msg, _saved = save_script(name, body, script_id or None, description)
        if not msg:
            return redirect(url_for("scripts_page", m="saved"))
    return page("Scripts", SCRIPT_EDIT, script_id=script_id, name=name, body=body, description=description,
                msg=msg, created=row["created"] if row else "", updated=row["updated"] if row else "")


@app.route("/scripts/<int:script_id>/delete", methods=["POST"])
def script_delete(script_id):
    with db_lock, db() as conn:
        conn.execute("DELETE FROM scripts WHERE id=?", (script_id,))
    return redirect(url_for("scripts_page", m="deleted"))


@app.route("/mactrace", methods=["GET", "POST"])
def mactrace():
    st = get_settings()
    form_error = ""
    mac_in = request.values.get("mac", "").strip()
    max_hops = request.values.get("max_hops", str(TRACE_MAX_HOPS)).strip()
    if request.method == "POST":
        selected = request.form.getlist("dev")
        login = request.form.get("login", "").strip()
        password = request.form.get("password", "")
        enable_mode = request.form.get("enable_mode") == "1"
        enable_password = request.form.get("enable_password", "")
        protocol = request.form.get("protocol", "auto")
        if protocol not in ("auto", "ssh", "telnet"):
            protocol = "auto"
        target_ip = mac_in if is_ipv4(mac_in) else ""
        prefix = None if target_ip else normalize_prefix(mac_in)
        gw_ip, _, gw_name = request.form.get("gw", "").partition("|")
        vrf = request.form.get("vrf", "").strip()
        discover = request.form.get("vrf_discover") == "1"
        try:
            hops = max(1, min(60, int(max_hops)))
        except ValueError:
            hops = TRACE_MAX_HOPS
        try:
            limit = max(1, min(1000, int(st.get("mac_limit") or DEFAULT_SETTINGS["mac_limit"])))
        except ValueError:
            limit = int(DEFAULT_SETTINGS["mac_limit"])
        starts = []
        for sel in selected:
            ip, _, name = sel.partition("|")
            starts.append((ip.strip(), name.strip() or ip.strip()))
        if not prefix and not target_ip:
            form_error = "Invalid input: beginning of a MAC address (1 to 12 hexadecimal digits, any separator) or IPv4 address expected."
        elif not login or not password:
            form_error = "Fill login and password."
        elif not starts:
            form_error = "Select at least one start switch."
        elif target_ip and not gw_ip.strip():
            form_error = "IP address: choose the gateway (L3 device) holding the ARP table."
        elif target_ip and gw_ip.strip() not in [x[0] for x in starts]:
            form_error = "IP address: the gateway must be one of the switches checked on the left."
        elif vrf and not VRF_NAME_RE.match(vrf):
            form_error = "Invalid VRF name."
        else:
            with db_lock, db() as conn:
                cur = conn.execute(
                    "INSERT INTO runs(started, client_ip, login, protocol, commands, device_count, status, enable_mode, kind) "
                    "VALUES(?,?,?,?,?,?,?,?,'macprefix')",
                    (now(), request.remote_addr, login, protocol, target_ip or _label(prefix), len(starts), "running",
                     1 if enable_mode else 0),
                )
                run_id = cur.lastrowid
            auth = {"user": login, "password": password, "enable_mode": enable_mode, "enable_password": enable_password}
            vrf_cmd = (st.get("vrf_cmd") or DEFAULT_SETTINGS["vrf_cmd"]).strip()
            vrf_field = (st.get("vrf_field") or DEFAULT_SETTINGS["vrf_field"]).strip()
            lookup = None
            if target_ip:
                lookup = {"ip": target_ip, "gw_ip": gw_ip.strip(), "gw_name": gw_name.strip() or gw_ip.strip(),
                          "vrf": vrf, "discover": discover and not vrf, "vrf_cmd": vrf_cmd, "vrf_field": vrf_field}
            threading.Thread(target=prefix_job, args=(
                run_id, starts, auth, protocol, prefix or "", request.form.get("arp") == "1",
                request.form.get("dhcp") == "1", vrf_cmd, vrf_field, hops, limit, lookup), daemon=True).start()
            return redirect(url_for("show_run", run_id=run_id))
    devices, error = get_devices(force=bool(request.args.get("refresh")))
    error = "\n".join(e for e in (form_error, error) if e)
    return page("MAC Trace", MACTRACE, devices=devices, error=error, os_filter=", ".join(OS_FILTER),
                groups=_cache.get("groups", []), st=st, lnms_url=librenms_web_url(st), devtitle="Start switches",
                mac=mac_in, max_hops=max_hops, gw=request.values.get("gw", ""), vrf=request.values.get("vrf", ""),
                vrf_discover=request.values.get("vrf_discover", ""), arp=request.values.get("arp", ""),
                dhcp=request.values.get("dhcp", ""), dbans=_db_answers(mac_in), disp=mac_disp), (400 if form_error else 200)


def _db_answers(q):
    try:
        return ipm_answers(q)[:20] if q else []
    except Exception:
        return []


def _short_name(name):
    return re.split(r"[.(]", (name or "").strip().lower())[0]


def lnms_ids():
    """LibreNMS device id by IP and by short hostname (from the cached device list)."""
    devices, _ = get_devices()
    by_ip = {d["ip"]: d["id"] for d in devices if d.get("id")}
    by_name = {_short_name(d["name"]): d["id"] for d in devices if d.get("id") and d.get("name")}
    return lambda ip, name: by_ip.get(ip or "") or by_name.get(_short_name(name)) or ""


@app.route("/logo")
def logo():
    st = get_settings()
    ext = st.get("logo_ext", "")
    headers = {
        "X-Content-Type-Options": "nosniff",
        # an uploaded SVG must never run scripts, even when opened directly
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:",
        "Cache-Control": "public, max-age=86400",
    }
    if ext in LOGO_TYPES and os.path.isfile(logo_path(ext)):
        with open(logo_path(ext), "rb") as fh:
            return Response(fh.read(), mimetype=LOGO_TYPES[ext], headers=headers)
    return Response(DEFAULT_LOGO_SVG, mimetype="image/svg+xml", headers=headers)


def sl_nav(active):
    admin = (g.get("user") or {}).get("role") == "admin"
    items = [("syslog_last", "Last Messages"), ("syslog_messages", "View and Export")]
    if admin:
        items.append(("syslog_rules", "Alerts"))
    items.append(("syslog_page", "Status"))
    if admin:
        items += [("syslog_setup", "Setup your devices"), ("syslog_exports", "Exports"), ("syslog_settings", "Settings")]
    return SL_NAV_HTML.format(links="".join('<a class="btn%s" href="%s">%s</a>' % ("" if ep == active else " sec", url_for(ep), lbl)
                                            for ep, lbl in items))


def _sl_ctx(p):
    return dict(p=p, sev=SEVERITIES, fac=FACILITIES, fields=SL_FIELDS, ops=SL_OPS, label=sl_source_label)


@app.route("/syslog/messages")
def syslog_messages():
    from urllib.parse import urlencode
    p = sl_params(request.args)
    rows, total, err, sources, cov = [], 0, "", [], None
    try:
        pg = max(1, int(request.args.get("pg", 1)))
    except ValueError:
        pg = 1
    try:
        conn = sl_db()
        try:
            sources = sl_sources_list(conn)
            if request.args.get("ip") and not p["src"]:
                p["src"] = [r["id"] for r in sources if r["ip"] == request.args.get("ip").strip()] or [0]
            total = sl_count(conn, p, cap=100001)
            cov = sl_coverage(conn, p)
            where, a = sl_where(p)
            with conn.cursor() as cur:
                cur.execute(SL_SELECT + where + " ORDER BY m.received DESC, m.id DESC LIMIT %d OFFSET %d" % (SL_PAGE, (pg - 1) * SL_PAGE), a)
                rows = cur.fetchall()
        finally:
            conn.close()
        for r in rows:
            r["msg"] = sl_untab(r["msg"])
    except Exception as e:
        err = "Syslog store: %s" % e
    qs = urlencode(sl_params_query(p))
    return page("Syslog", SYSLOG_MESSAGES, sl_nav=sl_nav("syslog_messages"), action=url_for("syslog_messages"), rows=rows,
                total_txt="100 000+" if total > 100000 else str(total), pages=max(1, min(500, -(-min(total, 100000) // SL_PAGE))),
                pg=pg, qs=qs, qs_rule=urlencode(sl_params_query(p, with_time=False)), err=err, sources=sources,
                formats=SL_FORMATS, cov=cov, gmodes=SL_GROUP_MODES, user=g.get("user"), **_sl_ctx(p))


def _user_email():
    u = (g.get("user") or {}).get("name", "")
    try:
        lc = lnms_db()
        with lc.cursor() as cur:
            cur.execute("SELECT email FROM users WHERE username = %s", (u,))
            r = cur.fetchone()
        lc.close()
        if r and r.get("email"):
            return r["email"]
    except Exception:
        pass
    return get_settings().get("notify_to", "")


@app.route("/syslog/export", methods=["POST"])
def syslog_export():
    import tempfile
    p = sl_params(request.args)
    fmt = request.form.get("fmt", "txt")
    fmt = fmt if fmt in SL_FORMATS else "txt"
    mode = request.form.get("grp", "1")
    mode = int(mode) if mode in ("0", "1", "2") else 1
    grp = mode + (10 if mode and request.form.get("norm") == "1" else 0)
    threshold = sl_export_threshold()
    conn = sl_db()
    try:
        n = sl_count(conn, p, group=grp, cap=max(threshold, SL_XLSX_MAX) + 1)
        if fmt == "xlsx" and n > SL_XLSX_MAX:
            return page("Syslog", "<h2>Export refused</h2>{{ sl_nav|safe }}<div class='card err'>xlsx is limited to {{ m }} lines "
                        "({{ n }}+ for this filter): choose csv, txt or jsonl, or narrow the filter.</div>",
                        sl_nav=sl_nav("syslog_messages"), m=SL_XLSX_MAX, n=SL_XLSX_MAX, user=g.get("user"))
        if n > threshold:
            with db_lock, db() as dc:
                cur = dc.execute("INSERT INTO export_jobs (created, username, mail_to, base_url, params, fmt, grp) VALUES (?,?,?,?,?,?,?)",
                                 (now(), (g.get("user") or {}).get("name", "-"), _user_email(), request.host_url,
                                  sl_params_json(p), fmt, grp))
                jid = cur.lastrowid
            return redirect(url_for("syslog_exports", queued=jid))
        fd, path = tempfile.mkstemp(suffix="." + fmt)
        os.close(fd)
        try:
            sl_write_export(path, fmt, sl_export_rows(conn, p, grp), p, grp, cov=sl_coverage(conn, p), nrows=n)
            with open(path, "rb") as fh:
                data = fh.read()
        finally:
            os.remove(path)
    finally:
        conn.close()
    mime = {"txt": "text/plain", "csv": "text/csv", "jsonl": "application/x-ndjson",
            "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}[fmt]
    name = "syslog-%s.%s" % (datetime.now().strftime("%Y%m%d-%H%M%S"), fmt)
    return Response(data, mimetype=mime, headers={"Content-Disposition": "attachment; filename=%s" % name})


@app.route("/syslog/exports", methods=["GET", "POST"])
def syslog_exports():
    msg, err = "", False
    if request.method == "POST" and request.form.get("delete", "").isdigit():
        jid = int(request.form["delete"])
        with db_lock, db() as dc:
            r = dc.execute("SELECT file FROM export_jobs WHERE id = ?", (jid,)).fetchone()
            if r and r["file"] and os.path.exists(r["file"]):
                os.remove(r["file"])
            dc.execute("DELETE FROM export_jobs WHERE id = ?", (jid,))
        msg = "Export #%d deleted." % jid
    elif request.args.get("queued"):
        msg = ("Export #%s queued (more than %d lines): it runs in the background; a mail with the download link is sent "
               "when it is ready." % (request.args.get("queued"), sl_export_threshold()))
    with db() as dc:
        jobs = [dict(r) for r in dc.execute("SELECT * FROM export_jobs ORDER BY id DESC LIMIT 100").fetchall()]
    for j in jobs:
        try:
            j["desc"] = sl_describe(sl_params_load(j["params"]))
        except Exception:
            j["desc"] = ""
    st = get_settings()
    return page("Syslog", SYSLOG_EXPORTS, sl_nav=sl_nav("syslog_exports"), jobs=jobs, msg=msg, err=err, hb=human_bytes,
                threshold=sl_export_threshold(st), keep=st.get("sl_export_keep_days", "7"), glabel=sl_gmode_label,
                user=g.get("user"))


@app.route("/syslog/exports/<int:jid>/download")
def syslog_export_download(jid):
    with db() as dc:
        r = dc.execute("SELECT * FROM export_jobs WHERE id = ? AND status = 'done'", (jid,)).fetchone()
    if not r or not r["file"] or not os.path.exists(r["file"]):
        abort(404)
    from flask import send_file
    return send_file(r["file"], as_attachment=True, download_name=os.path.basename(r["file"]))


@app.route("/syslog/rules", methods=["GET", "POST"])
def syslog_rules():
    msg, err = "", False
    if request.method == "POST":
        f = request.form
        if f.get("delete", "").isdigit():
            with db_lock, db() as dc:
                dc.execute("DELETE FROM syslog_rules WHERE id = ?", (int(f["delete"]),))
            msg = "Rule deleted."
        elif f.get("save"):
            p = sl_params(f)
            p["from"], p["to"] = None, None

            def num(k, d, lo, hi):
                try:
                    return max(lo, min(hi, int(f.get(k, d))))
                except ValueError:
                    return d
            good, bad = parse_recipients(f.get("recipients", ""))
            vals = (f.get("name", "").strip() or "Syslog rule", 1 if f.get("enabled") == "1" else 0, sl_params_json(p),
                    num("min_count", 1, 1, 1000000), num("window_min", 5, 1, 1440), num("cooldown_min", 60, 0, 10080),
                    "; ".join(good))
            with db_lock, db() as dc:
                if f.get("id", "").isdigit():
                    dc.execute("UPDATE syslog_rules SET name=?, enabled=?, params=?, min_count=?, window_min=?, cooldown_min=?, "
                               "recipients=? WHERE id=?", vals + (int(f["id"]),))
                else:
                    dc.execute("INSERT INTO syslog_rules (name, enabled, params, min_count, window_min, cooldown_min, recipients) "
                               "VALUES (?,?,?,?,?,?,?)", vals)
            msg, err = ("Rule saved." + (" Ignored addresses: %s" % ", ".join(bad) if bad else "")), bool(bad)
    with db() as dc:
        rules = [dict(r) for r in dc.execute("SELECT * FROM syslog_rules ORDER BY name").fetchall()]
    for r in rules:
        r["desc"] = sl_describe(dict(sl_params_load(r["params"]), **{"from": datetime.now(), "to": None})).split(", ", 1)[-1]
    rule, p = {}, sl_params(request.args)
    if request.args.get("edit", "").isdigit():
        rule = next((r for r in rules if r["id"] == int(request.args["edit"])), {})
        if rule:
            p = sl_params_load(rule["params"])
            p["from"] = datetime.now()
    sources = []
    try:
        c = sl_db()
        sources = sl_sources_list(c)
        c.close()
    except Exception as e:
        msg, err = (msg + " Syslog store: %s" % e).strip(), True
    return page("Syslog", SYSLOG_RULES, sl_nav=sl_nav("syslog_rules"), rules=rules, rule=rule, msg=msg, err=err,
                sources=sources, action=url_for("syslog_rules"), user=g.get("user"), **_sl_ctx(p))


@app.route("/syslog/setup")
def syslog_setup():
    srv = request.host.split(":")[0]
    try:
        tz = time.strftime("%Z (UTC%z)")
    except Exception:
        tz = "the server time zone"
    return page("Syslog", SYSLOG_SETUP, sl_nav=sl_nav("syslog_setup"), devices=SL_SETUP_DEVICES, srv=srv, tz=tz,
                user=g.get("user"))


@app.route("/syslog/last")
def syslog_last():
    """Newest SL_LAST_N messages matching the column filters (filters applied by the database)."""
    args = request.args
    f = {"sev": [], "src": [], "ip": [], "prog": [], "msg": args.get("msg", "").strip(),
         "from": args.get("from", "").strip(), "to": args.get("to", "").strip(),
         "s": args.get("s", ""), "o": args.get("o", "")}
    for v in args.getlist("sev"):
        if v.isdigit() and int(v) < 8:
            f["sev"].append(int(v))
    for v in args.getlist("src"):
        if v.isdigit():
            f["src"].append(int(v))
    f["ip"] = [v for v in args.getlist("ip") if v][:200]
    f["prog"] = [v for v in args.getlist("prog")][:200]
    t0 = t1 = None
    try:
        t0 = datetime.strptime(f["from"], "%Y-%m-%dT%H:%M") if f["from"] else None
    except ValueError:
        f["from"] = ""
    try:
        t1 = datetime.strptime(f["to"], "%Y-%m-%dT%H:%M") if f["to"] else None
    except ValueError:
        f["to"] = ""
    rows, sources, ips, progs, err = [], [], [], [], ""
    try:
        conn = sl_db()
        try:
            sources = sl_sources_list(conn)
            ips = sorted({r["ip"] for r in sources}, key=_sl_ip_key)
            w, a = [], []
            if t0:
                w.append("m.d >= %s AND m.received >= %s"); a += [t0.date(), t0]
            else:
                w.append("m.d >= %s"); a.append((datetime.now() - timedelta(days=SL_LAST_DAYS)).date())
            if t1:
                w.append("m.d <= %s AND m.received <= %s"); a += [t1.date(), t1.replace(second=59)]
            if f["sev"]:
                w.append("m.sev IN (%s)" % ",".join(["%s"] * len(f["sev"]))); a += f["sev"]
            if f["src"]:
                w.append("m.source_id IN (%s)" % ",".join(["%s"] * len(f["src"]))); a += f["src"]
            if f["ip"]:
                w.append("s.ip IN (%s)" % ",".join(["%s"] * len(f["ip"]))); a += f["ip"]
            if f["prog"]:
                w.append("m.program IN (%s)" % ",".join(["%s"] * len(f["prog"]))); a += f["prog"]
            if f["msg"]:
                w.append("m.msg LIKE %s"); a.append("%" + _like_escape(f["msg"]) + "%")
            with conn.cursor() as cur:
                cur.execute("SELECT m.received, m.sev, m.host, m.program, m.msg, s.ip, s.lnms_name AS device, s.hostname FROM syslog_msgs m "
                            "JOIN syslog_sources s ON s.id = m.source_id WHERE " + " AND ".join(w) +
                            " ORDER BY m.id DESC LIMIT %d" % SL_LAST_N, a)
                rows = cur.fetchall()
                cur.execute("SELECT DISTINCT program FROM syslog_msgs WHERE d >= %s ORDER BY program LIMIT 500",
                            ((datetime.now() - timedelta(days=SL_PROG_DAYS)).date(),))
                progs = sorted({r["program"] for r in cur.fetchall()} | set(f["prog"]))
        finally:
            conn.close()
        for r in rows:
            r["ip_key"] = ".".join("%03d" % int(x) for x in r["ip"].split(".")) if _sl_ip_key(r["ip"])[0] == 0 else str(r["ip"]).lower()
            r["received"] = str(r["received"])
            r["msg"] = sl_untab(r["msg"])
    except Exception as e:
        err = "Syslog store: %s" % e
    active = {"sev": bool(f["sev"]), "src": bool(f["src"]), "ip": bool(f["ip"]), "prog": bool(f["prog"]),
              "msg": bool(f["msg"]), "rec": bool(f["from"] or f["to"])}
    return page("Syslog", SYSLOG_LAST, sl_nav=sl_nav("syslog_last"), rows=rows, err=err, sev=SEVERITIES, f=f,
                sources=sources, ips=ips, progs=progs, active=active, n_max=SL_LAST_N, label=sl_source_label,
                user=g.get("user"))


def _sl_ip_key(ip):
    ip = str(ip or "")
    parts = ip.split(".")
    if len(parts) == 4 and all(x.isdigit() for x in parts):
        return (0, tuple(int(x) for x in parts), "")
    return (1, (), ip.lower())


@app.route("/syslog")
def syslog_page():
    st = get_settings()
    return page("Syslog", SYSLOG_PAGE, s=sl_status(), st=st, sev=SEVERITIES, keep=sl_keep_days(st), hb=human_bytes,
                sl_nav=sl_nav("syslog_page"), user=g.get("user"))


@app.route("/syslog/settings", methods=["GET", "POST"])
def syslog_settings():
    msg, err = "", False
    if request.method == "POST":
        vals = {}
        for i in range(8):
            try:
                vals["sl_keep_%d" % i] = str(max(1, min(3650, int(request.form.get("sl_keep_%d" % i, "")))))
            except ValueError:
                msg, err = "Invalid value for severity %d: kept unchanged." % i, True
        try:
            vals["sl_max_disk_pct"] = str(max(1, min(90, int(request.form.get("sl_max_disk_pct", "")))))
        except ValueError:
            msg, err = "Invalid disk percentage: kept unchanged.", True
        for k, lo, hi in (("sl_export_threshold", 1000, 1000000), ("sl_export_keep_days", 1, 90)):
            try:
                vals[k] = str(max(lo, min(hi, int(request.form.get(k, "")))))
            except ValueError:
                pass
        save_settings(vals)
        msg = msg or "Saved. Applied at the next maintenance (every 15 minutes)."
    st = get_settings()
    lnms_purge = "?"
    try:
        lc = lnms_db()
        with lc.cursor() as cur:
            cur.execute("SELECT config_value FROM config WHERE config_name = 'syslog_purge'")
            r = cur.fetchone()
            lnms_purge = json.loads(r["config_value"]) if r else 30
        lc.close()
    except Exception:
        pass
    return page("Syslog", SYSLOG_SETTINGS, tab="syslog", st=st, msg=msg, err=err, sev=SEVERITIES, keep=sl_keep_days(st),
                defaults=[DEFAULT_SETTINGS["sl_keep_%d" % i] for i in range(8)], lnms_purge=lnms_purge, rec=sl_export_recommended(),
                sl_nav=sl_nav("syslog_settings"), user=g.get("user"))


@app.route("/mail", methods=["GET", "POST"])
def mail_page():
    msg, err, test_to = "", False, ""
    if request.method == "POST":
        action = request.form.get("action", "")
        f = request.form
        if action == "save":
            vals = {k: " ".join(f.get(k, "").split()) for k in
                    ("m365_tenant", "m365_client", "m365_sender", "notify_prefix", "smtp_host", "smtp_port", "smtp_from",
                     "smtp_user", "gmail_user") if k in f}
            prov = f.get("mail_provider", "m365")
            vals["mail_provider"] = prov if prov in dict(MAIL_PROVIDERS) else "m365"
            if "m365_auth" in f:
                vals["m365_auth"] = "cert" if f.get("m365_auth") == "cert" else "secret"
            if "smtp_security" in f:
                vals["smtp_security"] = f.get("smtp_security") if f.get("smtp_security") in ("starttls", "ssl", "none") else "starttls"
            if "notify_to" in f:
                good, bad = parse_recipients(f.get("notify_to", ""))
                vals["notify_to"] = "; ".join(good)
                if bad:
                    msg, err = "Ignored invalid addresses: %s. " % ", ".join(bad), True
            for k in ("m365_secret", "smtp_pass", "gmail_pass"):
                if f.get(k, "").strip():
                    vals[k] = cred_enc(f.get(k).strip())
            cert = f.get("m365_cert", "").strip()
            if "m365_cert" in f:
                if cert and "BEGIN CERTIFICATE" not in cert:
                    msg, err = msg + "Certificate not saved: PEM text expected. ", True
                else:
                    vals["m365_cert"] = cert
            key = f.get("m365_key", "").strip()
            if key:
                if "PRIVATE KEY" not in key or "ENCRYPTED" in key:
                    msg, err = msg + "Private key not saved: unencrypted PEM expected. ", True
                else:
                    vals["m365_key"] = cred_enc(key)
            block = f.get("m365_block", "").strip()
            if block:
                bv, berr = parse_m365_block(block)
                if berr:
                    msg, err = msg + berr + " ", True
                else:
                    vals.update(bv)
                    msg += "Configuration block applied. "
            save_settings(vals)
            msg = (msg + "Saved.").strip()
        elif action == "test":
            test_to = f.get("test_to", "").strip()
            good, bad = parse_recipients(test_to)
            if not good or bad:
                msg, err = "Enter one or more valid addresses.", True
            else:
                ok, e = mail_send(good, "NetCmd test mail", "Test mail sent by NetCmd v%s from %s.\n\n-- \n%s" % (
                    APP_VERSION, request.host, EXPORT_MARK), source="test (%s)" % (g.get("user") or {}).get("name", "-"))
                msg, err = ("Test mail sent to %s." % ", ".join(good), False) if ok else ("Test mail failed: %s" % e, True)
        elif action == "lnms":
            msg, e = lnms_transport_create(attach_rules=f.get("attach") == "1")
            if e:
                msg, err = e, True
        elif action == "token":
            tok = secrets.token_urlsafe(32)
            save_settings({"notify_token": hashlib.sha256(tok.encode()).hexdigest(), "notify_token_enc": cred_enc(tok)})
            msg = "New notify token: click 'Update LibreNMS transport' (or update the transport header by hand)."
    st = get_settings()
    with db() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM mail_log ORDER BY id DESC LIMIT 200").fetchall()]
        lt = conn.execute("SELECT * FROM mail_log WHERE source LIKE 'test%' ORDER BY id DESC LIMIT 1").fetchone()
    tok = _dec(st.get("notify_token_enc", "")) if st.get("notify_token_enc") else ""
    tr, op_id, free, lerr = lnms_transport_status()
    return page("Mail", MAIL_PAGE, tab="mail", st=st, msg=msg, err=err, test_to=test_to, log=rows, providers=MAIL_PROVIDERS,
                provider_label=dict(MAIL_PROVIDERS).get(st.get("mail_provider") or "m365"),
                missing=mail_missing(st), notify_url="http://127.0.0.1:%s/api/notify" % PORT,
                notify_header=("X-NetCmd-Token=" + tok) if tok else "", body_template=NOTIFY_BODY_TEMPLATE,
                lnms_tr=tr, lnms_op=op_id, lnms_free=free, lnms_err=lerr, summary=mail_summary(st),
                last_test=dict(lt) if lt else None, last_mail=rows[0] if rows else None,
                host_name=request.host.split(":")[0], user=g.get("user"))


@app.route("/mail/netcmd-m365-setup.ps1")
def mail_m365_script():
    return Response(M365_SETUP_PS1.replace("\n", "\r\n"), mimetype="text/plain",
                    headers={"Content-Disposition": "attachment; filename=netcmd-m365-setup.ps1"})


@app.route("/api/notify", methods=["POST"])
def api_notify():
    """LibreNMS API alert transport -> mail through the Microsoft 365 connector."""
    st = get_settings()
    tok = request.headers.get("X-NetCmd-Token", "")
    if not st.get("notify_token") or not hmac.compare_digest(
            hashlib.sha256(tok.encode()).hexdigest(), st["notify_token"]):
        return jsonify({"ok": False, "error": "invalid token"}), 403
    t = time.time()
    while _notify_times and _notify_times[0] < t - 60:
        _notify_times.popleft()
    if len(_notify_times) >= NOTIFY_MAX_PER_MIN:
        return jsonify({"ok": False, "error": "rate limit (%d mails per minute)" % NOTIFY_MAX_PER_MIN}), 429
    _notify_times.append(t)
    if request.is_json:
        data = request.get_json(silent=True) or {}
        fields = {k.lower(): str(v) for k, v in data.items() if k != "msg"}
        body_msg = str(data.get("msg", ""))
    elif request.form:
        fields = {k.lower(): v for k, v in request.form.items() if k != "msg"}
        body_msg = request.form.get("msg", "")
    else:
        fields, body_msg = parse_notify_body(request.get_data(as_text=True).replace("\r\n", "\n"))
    good, bad = parse_recipients(request.args.get("to", "") or st.get("notify_to", ""))
    if not good:
        return jsonify({"ok": False, "error": "no valid recipient (option to= or default recipients)"}), 400
    subject, body = notify_mail(fields, body_msg)
    ok, e = mail_send(good, subject, body, source="librenms alert")
    if not ok:
        return jsonify({"ok": False, "error": e}), 502
    return jsonify({"ok": True, "recipients": good}), 202


@app.route("/settings", methods=["GET", "POST"])
def settings_page():
    msg, err = "", False
    if request.method == "POST":
        values = {k: ("1" if request.form.get(k) == "1" else "0")
                  for k in ("link_librenms", "link_telnet", "link_ssh", "show_groups")}
        values["librenms_web_url"] = request.form.get("librenms_web_url", "").strip()
        for k in ("vrf_cmd", "vrf_field"):
            v = " ".join(request.form.get(k, "").split())  # single line
            values[k] = v or DEFAULT_SETTINGS[k]
        try:
            values["mac_limit"] = str(max(1, min(1000, int(request.form.get("mac_limit", "")))))
        except ValueError:
            values["mac_limit"] = DEFAULT_SETTINGS["mac_limit"]
        for k in ("ipm_lnms_import", "ipm_auto_cisco", "ipm_auto_pfsense"):
            values[k] = "1" if request.form.get(k) == "1" else "0"
        for k, lo, hi in (("ipm_interval_l3", 1, 10080), ("ipm_interval_l2", 1, 10080), ("ipm_grace_l3", 2, 100000),
                          ("ipm_grace_l2", 2, 100000), ("ipm_fresh", 0, 100000), ("ipm_retention", 7, 3650),
                          ("ipm_uplink_macs", 2, 10000), ("ipm_keep_access", 0, 365), ("ipm_ap_ip_hours", 1, 720)):
            try:
                values[k] = str(max(lo, min(hi, int(request.form.get(k, "")))))
            except ValueError:
                values[k] = get_settings().get(k) or DEFAULT_SETTINGS[k]
        for k in ("ipm_arp_cmd", "ipm_arp_vrf_cmd", "ipm_mac_cmd", "ipm_vrf_fallback"):
            values[k] = " ".join(request.form.get(k, "").split()) or DEFAULT_SETTINGS[k]
        if "{vrf}" not in values["ipm_arp_vrf_cmd"]:
            values["ipm_arp_vrf_cmd"] = DEFAULT_SETTINGS["ipm_arp_vrf_cmd"]
            msg, err = "ARP command per VRF must contain {vrf}: default restored.", True
        min_s, _n3, _n2 = ipm_min_seconds()
        if min_s and min(int(values["ipm_interval_l3"]), int(values["ipm_interval_l2"])) * 60 < min_s \
                and request.form.get("ipm_confirm") != "1":
            cur = get_settings()
            values["ipm_interval_l3"], values["ipm_interval_l2"] = cur["ipm_interval_l3"], cur["ipm_interval_l2"]
            msg, err = ("Intervals not changed: below the advised minimum of %s (traffic overload risk). "
                        "Tick the confirmation box to apply them anyway." % _min_txt(min_s)), True
        st = get_settings()
        if request.form.get("logo_reset") == "1" and st.get("logo_ext"):
            try:
                os.remove(logo_path(st["logo_ext"]))
            except OSError:
                pass
            values["logo_ext"] = ""
            values["logo_ver"] = str(int(time.time()))
        up = request.files.get("logo")
        if up is not None and up.filename:
            ext = up.filename.rsplit(".", 1)[-1].lower() if "." in up.filename else ""
            data = up.read(LOGO_MAX_BYTES + 1)
            if ext not in LOGO_TYPES:
                msg, err = "Logo not saved: unsupported file type (.%s)." % ext, True
            elif len(data) > LOGO_MAX_BYTES:
                msg, err = "Logo not saved: file larger than 512 KB.", True
            elif not data:
                msg, err = "Logo not saved: empty file.", True
            else:
                if st.get("logo_ext") and st["logo_ext"] != ext:
                    try:
                        os.remove(logo_path(st["logo_ext"]))
                    except OSError:
                        pass
                with open(logo_path(ext), "wb") as fh:
                    fh.write(data)
                values["logo_ext"] = ext
                values["logo_ver"] = str(int(time.time()))
        save_settings(values)
        if not err:
            return redirect(url_for("settings_page", saved=1))
    elif request.args.get("saved"):
        msg = "Settings saved."
    st = get_settings()
    default_lnms = "http://" + request.host.split(":")[0] + "/"
    return page("Settings", SETTINGS, tab="general", user=g.get("user"), st=st, msg=msg, err=err, default_lnms=default_lnms,
                logo_ver=st.get("logo_ver", "0"), ipm_min=_min_txt(ipm_min_seconds()[0]), os_filter=", ".join(OS_FILTER) or "all")


def _ms_scripts_json():
    return json.dumps([{"id": sc["id"], "name": sc["name"], "body": sc["body"], "desc": sc["description"] or "",
                        "multi": ms_is_multi(sc["body"])} for sc in get_scripts()]).replace("<", "\\u003c")


@app.route("/multi", methods=["GET", "POST"])
def multi_page():
    msg, err = "", False
    script, script_name = "", ""
    if request.method == "POST":
        script = request.form.get("script", "").replace("\r\n", "\n")
        script_name = request.form.get("script_name", "").strip()
        if request.form.get("action") == "save":
            e, saved = save_script(script_name, script, dedup=False) if script_name else ("enter a script name", "")
            if e:
                existing = next((sc for sc in get_scripts() if sc["name"].lower() == script_name.lower()), None)
                if existing and "already" in str(e).lower():
                    e, saved = save_script(script_name, script, script_id=existing["id"],
                                           description=existing.get("description") or "")
            msg, err = ("Saved in the library as '%s'." % saved, False) if not e else ("Not saved: %s" % e, True)
    else:
        try:
            sid = int(request.args.get("script", "0"))
        except ValueError:
            sid = 0
        sc = next((x for x in get_scripts() if x["id"] == sid), None)
        if sc:
            script, script_name = sc["body"], sc["name"]
    devs = [{"label": d["display"] or d["name"], "ip": d["ip"], "os": d["os"]} for d in ms_devices()]
    return page("Multi Scripting", MULTI, msg=msg, err=err, script=script, script_name=script_name,
                scripts_json=_ms_scripts_json(), devs_json=json.dumps(devs).replace("<", "\\u003c"))


def _ms_values(form):
    return {k[4:]: v for k, v in form.items() if k.startswith("var_")}


@app.route("/multi/preview", methods=["POST"])
def multi_preview():
    script = request.form.get("script", "").replace("\r\n", "\n")
    stages, variables, errors = ms_parse(script, _ms_values(request.form), ms_devices())
    return page("Multi Scripting", MULTI_PREVIEW, script=script, script_name=request.form.get("script_name", ""),
                stages=stages, variables=variables, errors=errors, wait_mark=MS_WAIT_MARK,
                nblocks=sum(len(b) for _n, b in stages))


@app.route("/multi/run", methods=["POST"])
def multi_run():
    f = request.form
    script = f.get("script", "").replace("\r\n", "\n")
    stages, variables, errors = ms_parse(script, _ms_values(f), ms_devices())
    login, password = f.get("login", "").strip(), f.get("password", "")
    protocol = f.get("protocol", "auto") if f.get("protocol") in ("auto", "ssh", "telnet") else "auto"
    if errors or not login or not password or f.get("confirm") != "1":
        return page("Multi Scripting", MULTI_PREVIEW, script=script, script_name=f.get("script_name", ""), stages=stages,
                    variables=variables, errors=errors or ["login, password and confirmation are required"],
                    wait_mark=MS_WAIT_MARK, nblocks=sum(len(b) for _n, b in stages)), 400
    enable_mode = f.get("enable_mode") == "1"
    nblocks = sum(len(b) for _n, b in stages)
    summary = "multi: %d block(s), %d stage(s)%s" % (nblocks, len(stages),
                                                     (", " + ", ".join("%s=%s" % v for v in variables)) if variables else "")
    with db_lock, db() as conn:
        cur = conn.execute("INSERT INTO runs(started, client_ip, login, protocol, commands, device_count, status, enable_mode, kind, summary, data) "
                           "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                           (now(), request.remote_addr, login, protocol, script, nblocks, "running", 1 if enable_mode else 0,
                            "multi", summary, json.dumps({"stage": 0, "pause_until": 0})))
        run_id = cur.lastrowid
        for no, blocks in stages:
            for i, b in enumerate(blocks):
                shown = b["shown"]
                c2 = conn.execute("INSERT INTO results(run_id, ip, name, status, extra) VALUES(?,?,?,'pending',?)",
                                  (run_id, b["ip"], b["name"], json.dumps({"stage": no, "commands": shown,
                                                                           "wait_after": b["wait_after"]})))
                b["rid"] = c2.lastrowid
    auth = {"user": login, "password": password, "enable_mode": enable_mode, "enable_password": f.get("enable_password", "")}
    threading.Thread(target=ms_run_job, args=(run_id, stages, auth, protocol), daemon=True).start()
    return redirect(url_for("show_run", run_id=run_id))


@app.route("/run/<int:run_id>/cancel", methods=["POST"])
def run_cancel(run_id):
    with db_lock, db() as conn:
        conn.execute("UPDATE runs SET status='cancelling' WHERE id=? AND status='running'", (run_id,))
    return redirect(url_for("show_run", run_id=run_id))


@app.route("/run", methods=["POST"])
def start_run():
    selected = request.form.getlist("dev")
    login = request.form.get("login", "").strip()
    password = request.form.get("password", "")
    enable_mode = request.form.get("enable_mode") == "1"
    enable_password = request.form.get("enable_password", "")
    protocol = request.form.get("protocol", "auto")
    # empty lines inside the list are kept: each one is sent as a single carriage
    # return (answer to "[confirm]" style questions); leading/trailing ones are dropped
    lines = [c.rstrip() for c in request.form.get("commands", "").splitlines()]
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    commands = [c if c.strip() else "" for c in lines]
    if protocol not in ("auto", "ssh", "telnet"):
        protocol = "auto"
    if not selected or not login or not password or not commands:
        return page("Error", "<div class='card err'>Select at least one device and fill login, password and commands.</div>"), 400
    if request.form.get("action") == "saverun":
        err, _saved = save_script(request.form.get("script_name", ""), "\n".join(commands), dedup=True)
        if err:
            return page("Error", "<div class='card err'>Script not saved, nothing run: {{ e }}</div>", e=err), 400

    targets = []
    for s in selected:
        ip, _, name = s.partition("|")
        targets.append((ip.strip(), name.strip() or ip.strip()))

    with db_lock, db() as conn:
        cur = conn.execute(
            "INSERT INTO runs(started, client_ip, login, protocol, commands, device_count, status, enable_mode) VALUES(?,?,?,?,?,?,?,?)",
            (now(), request.remote_addr, login, protocol, "\n".join(commands), len(targets), "running", 1 if enable_mode else 0),
        )
        run_id = cur.lastrowid
        jobs = []
        for ip, name in targets:
            c2 = conn.execute("INSERT INTO results(run_id, ip, name, status) VALUES(?,?,?,'pending')", (run_id, ip, name))
            jobs.append((c2.lastrowid, ip))

    auth = {"user": login, "password": password, "enable_mode": enable_mode, "enable_password": enable_password}
    threading.Thread(target=run_job, args=(run_id, jobs, auth, commands, protocol), daemon=True).start()
    return redirect(url_for("show_run", run_id=run_id))


def _load_run(run_id):
    with db() as conn:
        run = conn.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
        if run is None:
            abort(404)
        order = "id" if run["kind"] in ("mactrace", "macprefix", "multi") else "name"
        results = conn.execute("SELECT * FROM results WHERE run_id=? ORDER BY " + order, (run_id,)).fetchall()
    run = dict(run)
    results = [dict(r) for r in results]
    if run.get("kind") == "macprefix":
        try:
            run["rows"] = json.loads(run.get("data") or "[]")
        except ValueError:
            run["rows"] = []
        run.pop("data", None)
        run["mac"] = run.get("commands") or ""
        run["input"] = run["mac"].split(" -> ")[0].rstrip("*")
    if run.get("kind") == "multi":
        try:
            run["ms"] = json.loads(run.get("data") or "{}")
        except ValueError:
            run["ms"] = {}
        run.pop("data", None)
        for r in results:
            try:
                r["extra"] = json.loads(r.get("extra") or "{}")
            except ValueError:
                r["extra"] = {}
    if run.get("kind") in ("mactrace", "macprefix"):
        run.setdefault("mac", run.get("commands") or "")
        run.setdefault("input", run["mac"].split(" -> ")[0])
        for r in results:
            try:
                r["extra"] = json.loads(r.get("extra") or "{}")
            except ValueError:
                r["extra"] = {}
    return run, results


@app.route("/run/<int:run_id>")
def show_run(run_id):
    run, _ = _load_run(run_id)
    if run.get("kind") == "macprefix":
        st = get_settings()
        lnms = librenms_web_url(st) if st.get("link_librenms") == "1" else ""
        return page("MAC trace %d" % run_id, MPRUN, run=run, lnms_url=lnms)
    if run.get("kind") == "mactrace":
        st = get_settings()
        lnms = librenms_web_url(st) if st.get("link_librenms") == "1" else ""
        return page("MAC trace %d" % run_id, MTRUN, run=run, lnms_url=lnms)
    if run.get("kind") == "multi":
        return page("Multi run %d" % run_id, MRUN, run=run, user=g.get("user"))
    return page("Run %d" % run_id, RUN, run=run)


@app.route("/api/run/<int:run_id>")
def api_run(run_id):
    run, results = _load_run(run_id)
    if run.get("kind") == "macprefix":
        find = lnms_ids()
        names = {r["ip"]: r["name"] for r in results}
        for r in results:
            r["lnms_id"] = find(r["ip"], r["name"])
        for row in run["rows"]:
            row["lnms_id"] = find(row.get("switch_ip"), row.get("switch"))
            row["path_names"] = [names.get(ip, ip) for ip in row.get("path", [])]
    if run.get("kind") == "mactrace":
        find = lnms_ids()
        for r in results:
            r["lnms_id"] = find(r["ip"], r["name"])
            x = r["extra"]
            if x.get("next_ip"):
                x["next_lnms_id"] = find(x["next_ip"], x.get("next_name"))
    return jsonify(run=run, results=results)


@app.route("/export/run/<int:run_id>.txt")
def export_run(run_id):
    run, results = _load_run(run_id)
    if run.get("kind") == "macprefix":
        names = {r["ip"]: r["name"] for r in results}
        lines = [
            "NetCmd MAC trace #%d - %s - %s - login %s - protocol %s - from %s" % (
                run["id"], run["mac"], run["started"], run["login"], run["protocol"], run["client_ip"]),
            "Result: %s" % (run.get("summary") or run["status"]),
            "",
            "%-16s %-14s %-24s %-14s %-6s %-20s %-24s %-16s %s" % (
                "MAC", "Status", "Switch", "Port", "VLAN", "LLDP neighbor", "IP (ARP)", "DHCP lease", "Path"),
        ]
        for r in run["rows"]:
            lines.append("%-16s %-14s %-24s %-14s %-6s %-20s %-24s %-16s %s" % (
                r["mac"], r["status"], r["switch"], r["port"], r["vlan"], r["lldp"], r.get("arp_ip", ""),
                r.get("lease_ip", ""), " > ".join(names.get(ip, ip) for ip in r.get("path", []))))
            if r.get("detail") or r.get("lease_exp"):
                lines.append("%16s %s" % ("", " / ".join(x for x in (r.get("detail"), r.get("lease_exp") and "lease expires " + r["lease_exp"]) if x)))
        lines.append("")
        for r in results:
            lines.append("=" * 78)
            lines.append("Switch %s (%s) - %s - %s - %s" % (r["name"], r["ip"], r["status"], r["error"] or "", r["protocol_used"] or ""))
            lines.append("=" * 78)
            lines.append(r["output"] or "")
            lines.append("")
        lines.append(EXPORT_MARK)
        return Response("\n".join(lines), mimetype="text/plain",
                        headers={"Content-Disposition": "attachment; filename=netcmd-mactrace-%d.txt" % run_id})
    if run.get("kind") == "mactrace":
        lines = [
            "NetCmd MAC trace #%d - %s - %s - login %s - protocol %s - from %s" % (
                run["id"], run["mac"], run["started"], run["login"], run["protocol"], run["client_ip"]),
            "Result: %s" % (run.get("summary") or run["status"]),
            "",
        ]
        for r in results:
            x = r["extra"]
            lines.append("=" * 78)
            lines.append("Try %s hop %s - %s (%s) - %s - %s - %s" % (
                x.get("attempt", ""), x.get("hop", ""), r["name"], r["ip"], r["status"], r["error"] or "", r["protocol_used"] or ""))
            lines.append("=" * 78)
            lines.append(r["output"] or "")
            lines.append("")
        lines.append(EXPORT_MARK)
        return Response("\n".join(lines), mimetype="text/plain",
                        headers={"Content-Disposition": "attachment; filename=netcmd-mactrace-%d.txt" % run_id})
    lines = [
        "NetCmd run #%d - %s - login %s - protocol %s - from %s" % (run["id"], run["started"], run["login"], run["protocol"], run["client_ip"]),
        "Commands:",
    ] + ["  " + c for c in (run["commands"] or "").splitlines()] + [""]
    for r in results:
        lines.append("=" * 78)
        lines.append("%s (%s) - %s %s - %s" % (r["name"], r["ip"], r["status"], ("- " + r["error"]) if r["error"] else "", r["protocol_used"] or ""))
        lines.append("=" * 78)
        lines.append(r["output"] or "")
        lines.append("")
    lines.append(EXPORT_MARK)
    return Response("\n".join(lines), mimetype="text/plain",
                    headers={"Content-Disposition": "attachment; filename=netcmd-run-%d.txt" % run_id})


@app.route("/export/run/<int:run_id>.csv")
def export_run_csv(run_id):
    run, results = _load_run(run_id)
    if run.get("kind") != "macprefix":
        abort(404)
    names = {r["ip"]: r["name"] for r in results}
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")
    w.writerow(["MAC", "Status", "Switch", "Switch IP", "Port", "VLAN", "LLDP neighbor", "IP (ARP)",
                "DHCP lease IP", "DHCP lease expiration", "Path", "Detail"])
    for r in run["rows"]:
        w.writerow([r["mac"], r["status"], r["switch"], r["switch_ip"], r["port"], r["vlan"], r["lldp"],
                    r.get("arp_ip", ""), r.get("lease_ip", ""), r.get("lease_exp", ""),
                    " > ".join(names.get(ip, ip) for ip in r.get("path", [])), r.get("detail", "")])
    w.writerow([])
    w.writerow([EXPORT_MARK])
    return Response("\ufeff" + buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=netcmd-mactrace-%d.csv" % run_id})


@app.route("/history")
def history():
    kind = request.args.get("kind", "") if request.args.get("kind") in ("locate", "scripting") else ""
    with db() as conn:
        runs = conn.execute(
            """SELECT r.*,
                 SUM(CASE WHEN s.status='ok' THEN 1 ELSE 0 END) AS ok,
                 SUM(CASE WHEN s.status='potential_error' THEN 1 ELSE 0 END) AS pot,
                 SUM(CASE WHEN s.status='cmd_error' THEN 1 ELSE 0 END) AS cmd,
                 SUM(CASE WHEN s.status='conn_error' THEN 1 ELSE 0 END) AS conn
               FROM runs r LEFT JOIN results s ON s.run_id=r.id
               WHERE (? = '' OR (? = 'locate' AND COALESCE(r.kind, 'cmd') IN ('mactrace', 'macprefix'))
                      OR (? = 'scripting' AND COALESCE(r.kind, 'cmd') IN ('cmd', 'multi')))
               GROUP BY r.id ORDER BY r.id DESC LIMIT 300""", (kind, kind, kind)
        ).fetchall()
    return page("History", HISTORY, runs=[dict(r) for r in runs])


@app.route("/devices")
def devices_page():
    ip = request.args.get("ip", "").strip()
    with db() as conn:
        known = conn.execute(
            "SELECT ip, MAX(name) AS name FROM results GROUP BY ip ORDER BY LOWER(MAX(name))"
        ).fetchall()
        rows = []
        if ip:
            rows = conn.execute(
                """SELECT s.*, r.login, r.started AS run_started FROM results s JOIN runs r ON r.id=s.run_id
                   WHERE s.ip=? ORDER BY s.id DESC LIMIT 500""",
                (ip,),
            ).fetchall()
    name = rows[0]["name"] if rows else ip
    return page("Devices", DEVICES, known=[dict(k) for k in known], ip=ip, name=name, rows=[dict(r) for r in rows])


LOGIN = """
<form method="post" class="card" style="max-width:420px;margin:40px auto" autocomplete="on">
 <div class="bar"><b>Sign in with your LibreNMS account</b></div>
 {% if error %}<div class="err">{{ error }}</div>{% endif %}
 <input type="hidden" name="next" value="{{ nxt }}">
 <label>Username</label><input type="text" name="username" value="{{ username }}" autofocus required>
 <label>Password</label><input type="password" name="password" required>
 <div class="bar" style="margin-top:12px"><button type="submit">Sign in</button></div>
 <div class="mut">LibreNMS role admin: full access. Role global-read: reports, history and database lookups.</div>
</form>"""

IPM_NAV = """<div class="bar" style="margin-bottom:10px">
 <a class="btn {{ '' if tab == 'search' else 'sec' }}" href="{{ url_for('ipm_search') }}">Search</a>
 <a class="btn {{ '' if tab == 'changes' else 'sec' }}" href="{{ url_for('ipm_changes') }}">List / DB</a>
 <a class="btn {{ '' if tab == 'conflicts' else 'sec' }}" href="{{ url_for('ipm_conflicts') }}">Conflicts</a>
 <a class="btn {{ '' if tab == 'noip' else 'sec' }}" href="{{ url_for('ipm_noip') }}">MACs without IP</a>
 {% if user and user.role == 'admin' %}<a class="btn sec" href="{{ url_for('ipm_collectors') }}">Collectors</a>{% endif %}
</div>"""

IPM_SEARCH = IPM_NAV + """
<form method="get" class="card bar">
 <input type="text" name="q" value="{{ q }}" placeholder="IP address, subnet (a.b.c.d/nn) or beginning of a MAC address" style="flex:2;min-width:260px">
 <input type="text" name="vrf" value="{{ vrf_in }}" placeholder="VRF (empty = all, - = global)" style="flex:1;min-width:150px">
 <input type="datetime-local" name="at" value="{{ at_in }}" step="60" style="padding:6px;border:1px solid var(--line);border-radius:4px" title="Situation at this date and time">
 <button type="submit">Search</button>
 {% if q %}<a class="btn sec" href="{{ url_for('ipm_search_csv', q=q, vrf=vrf_in, at=at_in) }}">CSV</a>
 <a class="btn sec" href="{{ url_for('ipm_trace', q=q) }}">Trace</a>{% endif %}
</form>
{% if res.error %}<div class="card err">{{ res.error }}</div>{% endif %}
{% if q and not res.error %}
<div class="card">
 <div class="bar"><b>IP-MAC bindings</b><span class="mut">{{ res.rows|length }} row(s){% if at_in %} at {{ at_in|replace('T', ' ') }}{% endif %}</span></div>
 <table class="sx" data-x="ipmac-bindings"><tr><th>VRF</th><th>IP</th><th>MAC</th><th>Vendor</th><th>State</th><th>First seen</th><th>Last seen</th><th>Ended</th><th>ARP source</th><th>Location (switch port)</th></tr>
 {% for r in res.rows %}{% set m = res.macs.get(r.mac, {}) %}
 <tr><td>{{ r.vrf or 'global' }}</td><td><a href="{{ url_for('ipm_search', q=r.ip) }}">{{ r.ip }}</a></td>
  <td><a href="{{ url_for('ipm_search', q=r.mac) }}"><code>{{ disp(r.mac) }}</code></a>{% if r.local %} <span class="tag">device</span>{% endif %}{% if rnd(r.mac) %} <span class="tag" title="Locally administered address: private / random Wi-Fi MAC of a phone or computer (changes per network), or a virtual machine">random</span>{% endif %}</td>
  <td>{{ m.vendor or '' }}</td><td class="st-{{ r.state }}">{{ r.state }}</td><td>{{ r.first_seen }}</td><td>{{ r.last_seen }}</td><td>{{ r.ended or '' }}</td>
  <td>{{ r.src_name or r.src_ip or '' }} <span class="mut">{{ r.src_type }}{% if r.intf %} {{ r.intf }}{% endif %}</span></td>
  <td>{% if m.device %}{% if m.via_ap %}<b>Wi-Fi via {{ m.via_ap }}</b><br>{% endif %}<span title="{{ m.loc_reason or '' }}">{{ m.device.split('|')[1] or m.device.split('|')[0] }} {{ m.port }}{% if m.vlan %} VLAN {{ m.vlan }}{% endif %}</span>{% if m.port_macs %} <span class="mut">({{ m.port_macs }} MAC{{ 's' if m.port_macs > 1 }} on port)</span>{% endif %}{% endif %}</td></tr>
 {% else %}<tr><td colspan="10" class="mut">Nothing in the database.</td></tr>{% endfor %}
 </table>
</div>
{% if res.kind == 'mac' %}
<div class="card">
 <div class="bar"><b>Where the MAC is seen</b><span class="mut">{{ res.l2|length }} row(s). Location = port with the fewest MAC addresses,
  ports leading to another switch excluded (CDP / LLDP neighbor that is a collected switch, or a Cisco switch); when only probable uplinks
  (at least {{ st.ipm_uplink_macs }} MACs) still see the MAC, its last access port is kept ({{ st.ipm_keep_access }} days)</span></div>
 <table class="sx" data-x="ipmac-mac-locations"><tr><th>MAC</th><th>Location</th><th>Switch</th><th>Port</th><th>VLAN</th><th>MACs on port</th><th>Port role</th><th>State</th><th>First seen</th><th>Last seen</th><th>Source</th></tr>
 {% for r in res.l2 %}<tr><td><code>{{ disp(r.mac) }}</code>{% if rnd(r.mac) %} <span class="tag" title="Locally administered address: private / random Wi-Fi MAC of a phone or computer (changes per network), or a virtual machine">random</span>{% endif %}</td><td>{% if r.chosen %}<b class="s-ok">&#10003; chosen</b>{% endif %}</td>
  <td>{{ r.device_name or r.device_ip }} <span class="mut">{{ r.device_ip }}</span></td>
  <td>{{ r.port }}</td><td>{{ r.vlan }}</td><td>{{ r.port_macs if r.port_macs is not none else '' }}</td>
  <td>{{ 'to another switch' if r.transit else ('access' if r.edge else 'trunk / neighbor') }}</td>
  <td class="st-{{ r.state }}">{{ r.state }}</td><td>{{ r.first_seen }}</td><td>{{ r.last_seen }}</td><td>{{ r.src_type }}</td></tr>
 {% else %}<tr><td colspan="11" class="mut">Not seen in any MAC table.</td></tr>{% endfor %}
 </table>
 {% for mac, m in res.macs.items() %}{% if m.loc_reason %}<div class="mut"><code>{{ disp(mac) }}</code>: {% if m.via_ap %}Wi-Fi client of access point {{ m.via_ap }}; {% endif %}{{ m.loc_reason }}</div>{% endif %}{% endfor %}
 {% for mac, m in res.macs.items() %}{% if rnd(mac) %}<div class="mut"><code>{{ disp(mac) }}</code>: random (locally administered) MAC - a phone or computer uses a different one per Wi-Fi network and can roam between access points and VLANs; vendor unknown by design.</div>{% endif %}{% endfor %}
 {% for mac, m in res.macs.items() %}{% if m.ip_state == 'unknown' %}<div class="mut"><code>{{ disp(mac) }}</code>: IP unknown since {{ m.unknown_since }}</div>{% endif %}{% endfor %}
</div>
{% endif %}
{% endif %}"""

IPM_CHANGES = IPM_NAV + """
<form method="get" class="card bar">
 <select name="h" style="width:auto">{% for v, l in ((1, 'Last hour'), (24, 'Last 24 hours'), (168, 'Last 7 days'), (720, 'Last 30 days')) %}
  <option value="{{ v }}" {{ 'selected' if h == v }}>{{ l }}</option>{% endfor %}</select>
 <select name="type" style="width:auto"><option value="">All events</option>{% for t in types %}<option value="{{ t }}" {{ 'selected' if t == typ }}>{{ t }}</option>{% endfor %}</select>
 <input type="text" name="f" value="{{ f }}" placeholder="Filter (IP, MAC, VRF, device)" style="max-width:280px">
 <select name="rnd" style="width:auto"><option value="">all MACs</option><option value="hide" {{ 'selected' if rnd_f == 'hide' }}>without random MACs</option><option value="only" {{ 'selected' if rnd_f == 'only' }}>random MACs only</option></select>
 <button type="submit">Show</button><span class="mut">{{ rows|length }} event(s){% if rows|length >= 2000 %}, first 2000{% endif %}</span>
</form>
<div class="card"><table class="sx" data-x="ipmac-changes"><tr><th>Date</th><th>Event</th><th>VRF</th><th>IP</th><th>MAC</th><th>Previous MAC</th><th>Device / port</th><th>Source</th><th>Detail</th></tr>
{% for e in rows %}<tr><td>{{ e.ts }}</td><td class="st-{{ e.type }}">{{ e.type }}</td><td>{{ e.vrf if e.vrf is not none else '' }}</td>
 <td>{% if e.ip %}<a href="{{ url_for('ipm_search', q=e.ip) }}">{{ e.ip }}</a>{% endif %}</td>
 <td>{% for m in (e.mac or '').split(',') if m %}<a href="{{ url_for('ipm_search', q=m) }}"><code>{{ disp(m) }}</code></a>{% if rnd(m) %} <span class="tag" title="Locally administered address: private / random Wi-Fi MAC of a phone or computer (changes per network), or a virtual machine">random</span>{% endif %} {% endfor %}</td>
 <td>{% if e.old_mac %}<code>{{ disp(e.old_mac) }}</code>{% endif %}</td><td>{{ e.device or '' }} {{ e.port or '' }}{% if e.vlan %} VLAN {{ e.vlan }}{% endif %}</td>
 <td>{{ e.source or '' }}</td><td class="mut">{{ e.detail or '' }}</td></tr>
{% else %}<tr><td colspan="9" class="mut">No event.</td></tr>{% endfor %}</table></div>"""

IPM_CONFLICTS = IPM_NAV + """
<div class="card"><div class="bar"><b>Same VRF and IP with several active MAC addresses</b><span class="mut">HSRP / VRRP / GLBP virtual MACs are not counted</span></div>
<table class="sx" data-x="ipmac-conflicts"><tr><th>VRF</th><th>IP</th><th>MAC addresses</th><th>Last seen</th></tr>
{% for c in rows %}<tr><td>{{ c.vrf or 'global' }}</td><td><a href="{{ url_for('ipm_search', q=c.ip) }}">{{ c.ip }}</a></td>
 <td>{% for m in c.macs %}<code>{{ disp(m) }}</code> {% endfor %}</td><td>{{ c.last }}</td></tr>
{% else %}<tr><td colspan="4" class="mut">No conflict.</td></tr>{% endfor %}</table></div>"""

IPM_NOIP = IPM_NAV + """
<form method="get" class="card bar"><input type="text" name="f" value="{{ f }}" placeholder="Filter (MAC, vendor, switch, port, VLAN)" style="max-width:320px">
 <select name="rnd" style="width:auto"><option value="">all MACs</option><option value="hide" {{ 'selected' if rnd_f == 'hide' }}>without random MACs</option><option value="only" {{ 'selected' if rnd_f == 'only' }}>random MACs only</option></select>
 <button type="submit">Filter</button><span class="mut">{{ rows|length }} MAC(s) seen in a MAC table without any active IP</span></form>
<div class="card"><table class="sx" data-x="ipmac-macs-without-ip"><tr><th>MAC</th><th>Vendor</th><th>IP unknown since</th><th>Last IP</th><th>Switch</th><th>Port</th><th>VLAN</th><th>Last seen</th></tr>
{% for m in rows %}<tr><td><a href="{{ url_for('ipm_search', q=m.mac) }}"><code>{{ disp(m.mac) }}</code></a>{% if rnd(m.mac) %} <span class="tag" title="Locally administered address: private / random Wi-Fi MAC of a phone or computer (changes per network), or a virtual machine">random</span>{% endif %}</td><td>{{ m.vendor or '' }}</td><td>{{ m.unknown_since or '' }}</td>
 <td>{% if m.ip %}{{ m.ip }}{% if m.vrf %} ({{ m.vrf }}){% endif %}{% endif %}</td><td>{% if m.via_ap %}Wi-Fi via {{ m.via_ap }} - {% endif %}{{ (m.device or '|').split('|')[1] or (m.device or '|').split('|')[0] }}</td>
 <td>{{ m.port or '' }}</td><td>{{ m.vlan or '' }}</td><td>{{ m.last_seen }}</td></tr>
{% else %}<tr><td colspan="8" class="mut">None.</td></tr>{% endfor %}</table></div>"""

IPM_COLLECTORS = IPM_NAV + """
{% if msg %}<div class="card {{ 'err' if err else '' }}">{{ msg }}</div>{% endif %}
{% if error %}<div class="card err">{{ error }}</div>{% endif %}
<div class="card">
 <div class="bar"><b>Collection</b>
  <span>{{ n3 }} L3 collector(s), {{ n2 }} L2 collector(s){% if npf %} (including {{ npf }} pfSense){% endif %}, {{ noff }} disabled</span>
  <span class="mut">- interval L3 {{ st.ipm_interval_l3 }} min, L2 {{ st.ipm_interval_l2 }} min - advised minimum {{ min_txt }} (60 s x {{ n3 }} L3 + 30 s x {{ n2 }} L2)</span></div>
 {% if low %}<div class="err">Interval below the advised minimum: traffic overload risk (Settings).</div>{% endif %}
 <form method="post" action="{{ url_for('ipm_refresh') }}" class="bar"><button type="submit" class="sec">Refresh now (all collectors)</button>
  <label style="font-weight:400;margin:0"><input type="checkbox" name="confirm" value="1"> I accept the traffic overload risk if the last pass is too recent</label>
  <a class="btn sec" href="{{ url_for('ipm_runs') }}">Runs</a></form>
 <div class="mut">LibreNMS device check every {{ st.ipm_sync_minutes }} min (last {{ st.ipm_sync_last or 'never' }}{% if st.ipm_sync_error %}, <span class="err">{{ st.ipm_sync_error }}</span>{% endif %}):
  new devices added automatically: Cisco {{ 'on' if st.ipm_auto_cisco == '1' else 'off' }}, pfSense {{ 'on' if st.ipm_auto_pfsense == '1' else 'off' }};
  a device removed or disabled in LibreNMS disables its collector; a collector removed here is not added back automatically.</div>
 <div class="mut">LibreNMS import ({{ 'on' if st.ipm_lnms_import == '1' else 'off' }}): last {{ st.ipm_lnms_last or 'never' }}{% if st.ipm_lnms_count %} - {{ st.ipm_lnms_count }}{% endif %}{% if st.ipm_lnms_error %} <span class="err">{{ st.ipm_lnms_error }}</span>{% endif %}</div>
</div>
<details class="card" {{ 'open' if not cols }}><summary><b>Add devices</b> <span class="mut">({{ devices|length }} LibreNMS device(s) of the OS filter not yet collectors)</span></summary>
<form method="post" class="grid" style="margin-top:10px">
""" + DEVCARD + """ <div class="card">
  <div class="bar"><b>Add the selected devices</b></div>
  <label>Roles</label>
  <select name="roles"><option value="auto">Automatic: L3+L2 for Cisco devices that route, L2 for the others, L3 for pfSense</option>
   <option value="l3">L3 only (ARP)</option><option value="l2">L2 only (MAC table)</option><option value="both">L3 + L2</option></select>
  <label>Account</label>
  <select name="cred_id"><option value="">Oxidized account (default, read at each pass)</option>
   {% for cr in creds %}<option value="{{ cr.id }}">{{ cr.label }} ({{ cr.username }})</option>{% endfor %}</select>
  <label>SSH port (empty = automatic: LibreNMS device setting, then Oxidized model, then 22)</label>
  <input type="text" name="port" value="" style="max-width:120px">
  <label>Protocol</label>
  <select name="transport"><option value="auto">SSH, then Telnet if SSH fails</option><option value="ssh">SSH only</option><option value="telnet">Telnet only</option></select>
  <div class="bar" style="margin-top:12px"><button type="submit" name="action" value="add">Add collectors</button></div>
  <div class="mut">Roles, account, port and commands can be changed afterwards in the list below.</div>
 </div>
</form></details>
<details class="card"><summary><b>Stored accounts</b> <span class="mut">({{ creds|length }}, encrypted on the server, never displayed)</span></summary>
 <table class="sx" data-x="ipmac-stored-accounts" style="margin-top:8px"><tr><th>Name</th><th>Login</th><th>Enable</th><th>Used by</th><th></th></tr>
 {% for cr in creds %}<tr><td>{{ cr.label }}</td><td>{{ cr.username }}</td><td>{{ 'on' if cr.enable_mode else 'off' }}</td><td>{{ cr.used }}</td>
  <td><form method="post" action="{{ url_for('ipm_credential_delete', cred_id=cr.id) }}"><button type="submit" class="sec" {{ 'disabled' if cr.used }}>Delete</button></form></td></tr>
 {% else %}<tr><td colspan="5" class="mut">None: collectors use the Oxidized account.</td></tr>{% endfor %}</table>
 <form method="post" action="{{ url_for('ipm_credentials') }}" autocomplete="off" style="max-width:760px">
  <div class="grid" style="grid-template-columns:1fr 1fr"><div><label>Name</label><input type="text" name="label" required></div>
   <div><label>Login</label><input type="text" name="username" required></div>
   <div><label>Password</label><input type="password" name="password" required autocomplete="new-password"></div>
   <div><label>Enable password (empty = login password)</label><input type="password" name="enable_password" autocomplete="new-password"></div></div>
  <label style="font-weight:400"><input type="checkbox" name="enable_mode" value="1" checked> Enable mode (send 'enable' when the prompt ends with '&gt;')</label>
  <div class="bar"><button type="submit">Save account</button></div>
 </form>
</details>
<form method="post" action="{{ url_for('ipm_collectors_bulk') }}" class="card" id="cform">
 <div class="bar"><b>Collectors</b><span id="ccnt" class="mut"></span>
  <input type="text" id="cflt" placeholder="Filter by name or IP" style="max-width:240px">
  <select id="ctype" style="width:auto"><option value="">All types</option><option value="pfsense">pfSense</option><option value="cisco">Cisco</option></select>
  <select id="crole" style="width:auto"><option value="">All roles</option><option value="l3l2">L3 + L2</option><option value="l3">L3 only</option>
   <option value="l2">L2 only</option><option value="none">No role</option><option value="err">With errors</option><option value="off">Disabled</option></select></div>
 <div class="bar">
  <button type="button" class="sec" onclick="csel(true)">Select visible</button><button type="button" class="sec" onclick="csel(false)">Clear</button>
  <select name="bulk" id="cbulk" style="width:auto"><option value="">Action on the selected collectors...</option>
   <option value="l3l2">Set L3 + L2</option><option value="l2">Set L2 only</option><option value="l3">Set L3 only</option>
   <option value="enable">Enable</option><option value="disable">Disable</option><option value="refresh">Refresh now</option><option value="remove">Remove (history kept)</option></select>
  <button type="submit" name="action" value="bulk">Apply to selected</button>
  <span class="mut">or tick L3 / L2 / On in the list, then</span><button type="submit" name="action" value="save" class="sec">Save the L3 / L2 / On ticks</button></div>
 <table id="ctab" class="sx" data-x="ipmac-collectors"><tr><th></th><th>Device</th><th>IP</th><th>Type</th><th>L3</th><th>L2</th><th>On</th><th>Account / port</th><th>Last L3</th><th>Last L2</th><th></th></tr>
 {% for c in cols %}{% set rl = ('l3l2' if c.role_l3 and c.role_l2 else ('l3' if c.role_l3 else ('l2' if c.role_l2 else 'none'))) %}
 <tr data-k="{{ (c.name ~ ' ' ~ c.ip)|lower }}" data-t="{{ c.kind }}" data-r="{{ rl }}" data-e="{{ 'err' if c.err_l3 or c.err_l2 else '' }}" data-o="{{ '' if c.enabled else 'off' }}">
  <td><input type="checkbox" name="sel" value="{{ c.ip }}" class="cs"><input type="hidden" name="row" value="{{ c.ip }}"></td>
  <td><a href="{{ url_for('ipm_collector_edit', ip=c.ip) }}">{{ c.name }}</a> <span class="mut">{{ c.os }}</span></td><td>{{ c.ip }}</td>
  <td>{% if c.kind == 'pfsense' %}<span class="tag">pfSense</span>{% else %}{{ {'ciscosb': 'Cisco SMB', 'routeros': 'MikroTik'}.get(c.os, 'Cisco') }}{% endif %}</td>
  <td><input type="checkbox" name="l3_{{ c.ip }}" value="1" {{ 'checked' if c.role_l3 }}></td>
  <td>{% if c.kind == 'cisco' %}<input type="checkbox" name="l2_{{ c.ip }}" value="1" {{ 'checked' if c.role_l2 }}>{% else %}<span class="mut">-</span>{% endif %}</td>
  <td><input type="checkbox" name="on_{{ c.ip }}" value="1" {{ 'checked' if c.enabled }}></td>
  <td class="mut">{{ c.account }} / {{ c.port_txt }}</td>
  <td data-v="{{ c.last_l3 or '' }}">{% if c.role_l3 %}{% if c.err_l3 %}<span class="err" title="{{ c.err_l3 }}">&#10007; {{ c.last_l3 or '' }}</span>{% elif c.last_l3 %}<span class="s-ok">&#10003;</span> {{ c.last_l3[5:16] }}{% else %}<span class="mut">never</span>{% endif %}{% endif %}</td>
  <td data-v="{{ c.last_l2 or '' }}">{% if c.role_l2 %}{% if c.err_l2 %}<span class="err" title="{{ c.err_l2 }}">&#10007; {{ c.last_l2 or '' }}</span>{% elif c.last_l2 %}<span class="s-ok">&#10003;</span> {{ c.last_l2[5:16] }}{% else %}<span class="mut">never</span>{% endif %}{% endif %}</td>
  <td style="white-space:nowrap"><a class="cli" href="{{ url_for('ipm_collector_edit', ip=c.ip) }}">Edit</a> <a class="cli" href="{{ url_for('ipm_runs', ip=c.ip) }}">Last result</a></td></tr>
  {% if c.err_l3 or c.err_l2 or c.sync_note %}<tr data-k="{{ (c.name ~ ' ' ~ c.ip)|lower }}" data-t="{{ c.kind }}" data-r="{{ rl }}" data-e="{{ 'err' if c.err_l3 or c.err_l2 else '' }}" data-o="{{ '' if c.enabled else 'off' }}" class="cerr"><td></td><td colspan="10" class="{{ 'err' if c.err_l3 or c.err_l2 else 'mut' }}">{{ c.sync_note or c.err_l3 or c.err_l2 }}</td></tr>{% endif %}
 {% else %}<tr><td colspan="11" class="mut">No collector yet: Add devices above.</td></tr>{% endfor %}
 </table>
</form>
""" + DEVJS + """<script>
const cf=document.getElementById('cflt'),ct=document.getElementById('ctype'),cr=document.getElementById('crole'),
 crows=[...document.querySelectorAll('#ctab tr[data-k]')],cc=document.getElementById('ccnt');
function cvis(){const q=cf.value.toLowerCase(),t=ct.value,r=cr.value;let n=0;crows.forEach(x=>{const ok=x.dataset.k.includes(q)&&(!t||x.dataset.t===t)&&
 (!r||(r==='err'?x.dataset.e==='err':(r==='off'?x.dataset.o==='off':x.dataset.r===r)));x.style.display=ok?'':'none';if(ok&&!x.classList.contains('cerr'))n++});
 cc.textContent=n+' shown, '+document.querySelectorAll('#ctab .cs:checked').length+' selected'}
function csel(v){crows.forEach(x=>{const b=x.querySelector('.cs');if(b&&x.style.display!=='none')b.checked=v});cvis()}
[cf,ct,cr].forEach(e=>e.addEventListener('input',cvis));document.getElementById('ctab').addEventListener('change',cvis);cvis();
document.getElementById('cform').addEventListener('submit',e=>{const a=e.submitter&&e.submitter.value,b=document.getElementById('cbulk').value;
 if(a==='bulk'&&!b){e.preventDefault();alert('Choose an action');return}
 if(a==='bulk'&&b==='remove'&&!confirm('Remove the selected collectors? Their history stays in the database.'))e.preventDefault()});
</script>"""

IPM_COLLECTOR_EDIT = IPM_NAV + """
{% if msg %}<div class="card {{ 'err' if err else '' }}">{{ msg }}</div>{% endif %}
<form method="post" class="card" style="max-width:820px" autocomplete="off">
 <div class="bar"><b>{{ c.name }}</b><span class="mut">{{ c.ip }} - OS {{ c.os }} - type {{ c.kind }}</span></div>
 <label style="font-weight:400"><input type="checkbox" name="enabled" value="1" {{ 'checked' if c.enabled }}> Enabled</label>
 <label style="font-weight:400"><input type="checkbox" name="role_l3" value="1" {{ 'checked' if c.role_l3 }}> L3 collector (ARP tables)</label>
 {% if c.kind == 'cisco' %}<label style="font-weight:400"><input type="checkbox" name="role_l2" value="1" {{ 'checked' if c.role_l2 }}> L2 collector (MAC table, ports)</label>{% endif %}
 <label>Account</label>
 <select name="cred_id"><option value="">Oxidized account (default)</option>
  {% for cr in creds %}<option value="{{ cr.id }}" {{ 'selected' if c.cred_id == cr.id }}>{{ cr.label }} ({{ cr.username }})</option>{% endfor %}</select>
 <label>SSH port (empty = automatic, now {{ auto_port }})</label><input type="text" name="port" value="{{ c.port or '' }}" style="max-width:120px">
 <label>Protocol</label><select name="transport">{% for v, l in (('auto', 'SSH, then Telnet if SSH fails'), ('ssh', 'SSH only'), ('telnet', 'Telnet only')) %}
  <option value="{{ v }}" {{ 'selected' if c.transport == v }}>{{ l }}</option>{% endfor %}</select>
 {% if c.kind == 'cisco' %}
 <div class="bar" style="margin-top:14px"><b>Commands for this device</b><span class="mut">empty = default of the Settings page</span></div>
 <label>VRF discovery</label><select name="vrf_mode">{% for v, l in (('auto', 'Automatic: VRF command, then fallback, else global table only'), ('none', 'No VRF on this device (global table only)'), ('manual', 'Fixed VRF list')) %}
  <option value="{{ v }}" {{ 'selected' if (c.ovr.vrf_mode or 'auto') == v }}>{{ l }}</option>{% endfor %}</select>
 <div class="grid" style="grid-template-columns:1fr 1fr">
  <div><label>Command listing the VRFs</label><input type="text" name="vrf_cmd" value="{{ c.ovr.vrf_cmd or '' }}" placeholder="{{ st.vrf_cmd }}"></div>
  <div><label>Column holding the VRF name</label><input type="text" name="vrf_field" value="{{ c.ovr.vrf_field or '' }}" placeholder="{{ st.vrf_field }}"></div>
  <div><label>Fixed VRF list (comma separated)</label><input type="text" name="vrf_list" value="{{ c.ovr.vrf_list or '' }}"></div>
  <div><label>VRFs to exclude (comma separated)</label><input type="text" name="vrf_exclude" value="{{ c.ovr.vrf_exclude or '' }}" placeholder="e.g. Mgmt-vrf"></div>
  <div><label>ARP command (global table)</label><input type="text" name="arp_cmd" value="{{ c.ovr.arp_cmd or '' }}" placeholder="{{ st.ipm_arp_cmd }}"></div>
  <div><label>ARP command per VRF ({vrf} = name)</label><input type="text" name="arp_vrf_cmd" value="{{ c.ovr.arp_vrf_cmd or '' }}" placeholder="{{ st.ipm_arp_vrf_cmd }}"></div>
  <div><label>MAC table command</label><input type="text" name="mac_cmd" value="{{ c.ovr.mac_cmd or '' }}" placeholder="{{ st.ipm_mac_cmd }}"></div>
 </div>{% endif %}
 <div class="bar" style="margin-top:12px"><button type="submit" name="action" value="save">Save</button>
  <button type="submit" name="action" value="test" class="sec">Save and test now</button>
  <button type="submit" name="action" value="delete" class="sec" onclick="return confirm('Remove this collector? Its history stays in the database.')">Remove collector</button>
  <a class="btn sec" href="{{ url_for('ipm_collectors') }}">Back</a></div>
 {% if c.detect %}<div class="mut" style="margin-top:8px">Detection: {{ c.detect.vrf_cmd or '-' }}, VRFs {{ (c.detect.vrfs or [])|join(', ') or 'none' }} ({{ c.detect.vrf_ts or 'never' }}); neighbor ports {{ (c.detect.nbr_ports or [])|length }} ({{ c.detect.nbr_ts or 'never' }})</div>{% endif %}
</form>"""

IPM_RUNS = IPM_NAV + """
{% if col %}<div class="card"><div class="bar"><b>Last result of {{ col.name }}</b><span class="mut">{{ col.ip }} - full transcript of the last pass
 (earlier passes: their data is in the IP-MAC history)</span><a class="btn sec" href="{{ url_for('ipm_collector_edit', ip=col.ip) }}">Edit</a></div>
 {% for role, out in (('L3', col.out_l3), ('L2', col.out_l2)) %}{% if out %}
 <details {{ 'open' if loop.first or not col.out_l3 }}><summary><b>{{ role }}</b> - {{ out.split('\n', 1)[0] }}
  <a class="cli" href="{{ url_for('ipm_last_result', ip=col.ip, role=role|lower) }}">.txt</a></summary><pre>{{ out.split('\n', 1)[1] if '\n' in out else '' }}</pre></details>
 {% endif %}{% else %}<div class="mut">No pass yet.</div>{% endfor %}
 {% if not col.out_l3 and not col.out_l2 %}<div class="mut">No result kept yet: it appears after the next pass of this collector.</div>{% endif %}
</div>{% endif %}
<div class="card"><div class="bar"><b>Collection runs{% if ip %} of {{ ip }}{% endif %}</b><span class="mut">last 200, kept 30 days</span></div>
<table class="sx" data-x="ipmac-runs"><tr><th>Date</th><th>Collector</th><th>Role</th><th>Status</th><th>Entries</th><th>Duration</th><th>Error</th></tr>
{% for r in rows %}<tr><td>{{ r.started }}</td><td><a href="{{ url_for('ipm_runs', ip=r.collector) }}">{{ names.get(r.collector, r.collector) }}</a></td><td>{{ r.role }}</td>
 <td class="s-{{ 'ok' if r.status == 'ok' else 'conn_error' }}">{{ r.status }}</td>
 <td>{{ r.entries }}</td><td>{{ r.duration }} s</td><td>{% if r.error %}<span class="err">{{ r.error }}</span>{% endif %}</td></tr>
{% else %}<tr><td colspan="7" class="mut">No run yet (the collector runs every minute and starts what is due).</td></tr>{% endfor %}</table></div>"""

IPM_TRACE = IPM_NAV + """
<div class="card"><div class="bar"><b>Database answer for {{ q }}</b>{% if fresh %}<span class="s-ok">up to date (seen {{ age }} min ago)</span>
 {% elif age is not none %}<span class="s-cmd_error">older than the freshness delay ({{ age }} min, delay {{ fresh_delay }} min)</span>{% else %}<span class="s-not_found">unknown</span>{% endif %}</div>
 {% for a in answers %}<div class="big">{{ a.ip or '?' }}{% if a.vrf %} (VRF {{ a.vrf }}){% endif %} = <code>{{ disp(a.mac) }}</code>{% if a.vendor %} <span class="mut">{{ a.vendor }}</span>{% endif %}
  {% if a.port %} - {{ a.switch }} port {{ a.port }}{% if a.vlan %} VLAN {{ a.vlan }}{% endif %}{% endif %}</div>
  <div class="mut">IP last seen {{ a.ip_seen or '-' }} ({{ a.ip_state or '-' }}), port last seen {{ a.port_seen or '-' }}</div>
 {% else %}<div class="mut">Nothing in the database for this address.</div>{% endfor %}
 <div class="bar" style="margin-top:10px">
  {% if user.role == 'admin' %}<form method="post" action="{{ url_for('ipm_trace') }}"><input type="hidden" name="q" value="{{ q }}"><button type="submit">Verify live (collector account)</button></form>{% endif %}
  <a class="btn sec" href="{{ url_for('mactrace', mac=q) }}">MAC Trace with another account</a>
  <a class="btn sec" href="{{ url_for('ipm_search', q=q) }}">History</a></div>
 {% if live_error %}<div class="err">{{ live_error }}</div>{% endif %}
</div>"""


# ---------------------------------------------------------------------------
# Access control (LibreNMS accounts) and IP-MAC routes
# ---------------------------------------------------------------------------
PUBLIC_ENDPOINTS = {"login", "logo", "static", "api_notify"}
ADMIN_ENDPOINTS = {"multi_page", "multi_preview", "multi_run", "run_cancel", "syslog_settings", "syslog_export", "syslog_exports", "syslog_export_download", "syslog_rules",
                   "syslog_setup", "mail_page", "mail_m365_script", "index", "start_run", "script_edit", "script_delete", "settings_page", "ipm_collectors", "ipm_collectors_bulk",
                   "ipm_last_result",
                   "ipm_collector_edit", "ipm_refresh", "ipm_credentials", "ipm_credential_delete", "ipm_runs"}


@app.before_request
def require_login():
    if AUTH_MODE == "off":
        g.user = {"name": "-", "realname": "", "role": "admin"}
        return None
    ep = request.endpoint
    if ep is None or ep in PUBLIC_ENDPOINTS:
        return None
    user = session.get("u")
    if not user:
        return redirect(url_for("login", next=request.full_path if request.method == "GET" else request.path))
    g.user = user
    if user.get("role") != "admin" and (ep in ADMIN_ENDPOINTS or (request.method == "POST" and ep not in ("logout",))):
        abort(403)
    return None


@app.route("/login", methods=["GET", "POST"])
def login():
    error, username = "", request.form.get("username", "").strip()
    nxt = request.values.get("next", "") or url_for("index")
    if not nxt.startswith("/") or nxt.startswith("//"):
        nxt = url_for("index")
    if request.method == "POST":
        user, error = lnms_check_login(username, request.form.get("password", ""), request.remote_addr)
        if user:
            session.clear()
            session.permanent = True
            session["u"] = user
            if user["role"] != "admin" and nxt.rstrip("?") in ("/", url_for("index")):
                nxt = url_for("ipm_search")
            return redirect(nxt)
    return page("Sign in", LOGIN, error=error, username=username, nxt=nxt)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


_all_cache = {"time": 0.0, "devices": [], "error": "", "groups": []}


def get_all_devices(force=False):
    """Every enabled LibreNMS device (no OS filter), for the Collectors page."""
    if not force and time.time() - _all_cache["time"] < CACHE_SECONDS and _all_cache["devices"]:
        return _all_cache["devices"], _all_cache["error"]
    try:
        r = requests.get(LIBRENMS_URL + "/api/v0/devices", headers={"X-Auth-Token": LIBRENMS_TOKEN}, timeout=15)
        r.raise_for_status()
        devs = []
        for d in r.json().get("devices", []):
            _OS_BY_IP[d.get("ip") or d.get("hostname")] = d.get("os", "")
            if str(d.get("disabled", 0)) == "1":
                continue
            if OS_FILTER and d.get("os") not in OS_FILTER and d.get("os") != "pfsense":
                continue
            ip = d.get("ip") or d.get("hostname")
            devs.append({"id": str(d.get("device_id", "")), "ip": ip, "name": d.get("sysName") or d.get("hostname") or ip,
                         "os": d.get("os", ""), "hardware": d.get("hardware") or "", "up": str(d.get("status", 0)) == "1"})
        devs.sort(key=lambda x: (x["name"] or "").lower())
        groups, gerr = get_groups()
        for dev in devs:
            dev["groups"] = [gr["name"] for gr in groups if dev["id"] in gr["ids"]]
        _all_cache.update(time=time.time(), devices=devs, error=gerr, groups=[gr["name"] for gr in groups])
    except Exception as exc:
        _all_cache["error"] = "LibreNMS API error: %s" % exc
    return _all_cache["devices"], _all_cache["error"]


def _min_txt(seconds):
    return "%d min %02d s" % divmod(seconds, 60) if seconds % 60 else "%d min" % (seconds // 60)


def _routing_devices():
    """LibreNMS device ids with ARP entries on more than one interface (= devices that route)."""
    try:
        with lnms_db() as c, c.cursor() as cur:
            cur.execute("SELECT device_id FROM ipv4_mac GROUP BY device_id HAVING COUNT(DISTINCT port_id) > 1")
            return {str(r["device_id"]) for r in cur.fetchall()}
    except Exception:
        return set()


@app.route("/collectors", methods=["GET", "POST"])
def ipm_collectors():
    st = get_settings()
    msg, err = request.args.get("m", ""), False
    devices, error = get_all_devices(force=bool(request.args.get("refresh")))
    if request.method == "POST" and request.form.get("action") == "add":
        selected = request.form.getlist("dev")
        roles = request.form.get("roles", "auto")
        cred_id = request.form.get("cred_id", "").strip()
        port = request.form.get("port", "").strip()
        transport = request.form.get("transport", "auto")
        if transport not in ("auto", "ssh", "telnet"):
            transport = "auto"
        if port and not port.isdigit():
            msg, err = "Invalid SSH port.", True
        elif not selected:
            msg, err = "Select at least one device.", True
        else:
            by_ip = {d["ip"]: d for d in devices}
            routers = _routing_devices() if roles == "auto" else set()
            added = 0
            with db_lock, db() as conn:
                for sel in selected:
                    ip, _, name = sel.partition("|")
                    d = by_ip.get(ip, {"id": "", "os": "", "name": name})
                    kind = "pfsense" if d.get("os") == "pfsense" else "cisco"
                    if kind == "pfsense":
                        l3, l2 = 1, 0
                    elif roles == "l3":
                        l3, l2 = 1, 0
                    elif roles == "l2":
                        l3, l2 = 0, 1
                    elif roles == "both":
                        l3, l2 = 1, 1
                    else:
                        l3, l2 = (1 if d.get("id") in routers else 0), 1
                    try:
                        ign = set(json.loads(get_setting_db(conn, "ipm_ignored") or "[]"))
                    except ValueError:
                        ign = set()
                    if d.get("id") in ign:
                        ign.discard(d.get("id"))
                        set_setting_db(conn, "ipm_ignored", json.dumps(sorted(ign)))
                    conn.execute(
                        "INSERT INTO ipm_collectors(ip, device_id, name, os, kind, role_l3, role_l2, cred_id, port, transport, "
                        "enabled, created, updated) VALUES(?,?,?,?,?,?,?,?,?,?,1,?,?) ON CONFLICT(ip) DO NOTHING",
                        (ip, d.get("id"), name or d.get("name") or ip, d.get("os"), kind, l3, l2,
                         int(cred_id) if cred_id.isdigit() else None, int(port) if port else None, transport, now(), now()))
                    added += 1
            return redirect(url_for("ipm_collectors", m="%d collector(s) added; first collection within a minute." % added))
    cols = load_collectors(only_enabled=False)
    min_s, n3, n2 = ipm_min_seconds(cols)
    with db() as conn:
        creds = [dict(r) for r in conn.execute("SELECT id, label, username, enable_mode FROM ipm_credentials ORDER BY label").fetchall()]
    for cr in creds:
        cr["used"] = sum(1 for c in cols if c["cred_id"] == cr["id"])
    labels = {cr["id"]: cr["label"] for cr in creds}
    for c in cols:
        c["account"] = labels.get(c["cred_id"], "Oxidized") if c["cred_id"] else "Oxidized"
        c["port_txt"] = str(c["port"]) if c["port"] else "auto"
    low = min_s and min(ipm_settings_int(st, "ipm_interval_l3"), ipm_settings_int(st, "ipm_interval_l2")) * 60 < min_s
    known = {c["ip"] for c in cols}
    devices = [d for d in devices if d["ip"] not in known]
    cols.sort(key=lambda c: (c["kind"] != "pfsense", (c["name"] or "").lower()))
    npf = sum(1 for c in cols if c["kind"] == "pfsense" and c["enabled"])
    noff = sum(1 for c in cols if not c["enabled"])
    return page("Collectors", IPM_COLLECTORS, tab="collectors", st=st, cols=cols, creds=creds, msg=msg, err=err, npf=npf, noff=noff,
                devices=devices, error=error, groups=_all_cache.get("groups", []), lnms_url=librenms_web_url(st),
                devtitle="LibreNMS devices", os_filter=", ".join(OS_FILTER + ["pfsense"]) if OS_FILTER else "all",
                min_txt=_min_txt(min_s), n3=n3, n2=n2, low=low,
                user=g.get("user"))


def ipm_ignore(conn, ips, add):
    """LibreNMS device ids of collectors removed by an administrator are never added back automatically."""
    try:
        ignored = set(json.loads(get_setting_db(conn, "ipm_ignored") or "[]"))
    except ValueError:
        ignored = set()
    for ip in ips:
        r = conn.execute("SELECT device_id FROM ipm_collectors WHERE ip=?", (ip,)).fetchone()
        dev_id = r["device_id"] if r else None
        if dev_id:
            (ignored.add if add else ignored.discard)(str(dev_id))
    set_setting_db(conn, "ipm_ignored", json.dumps(sorted(ignored)))


@app.route("/collectors/bulk", methods=["POST"])
def ipm_collectors_bulk():
    """Ticks L3 / L2 / On of the whole list, or one action on the selected collectors."""
    action = request.form.get("action", "")
    kinds = {c["ip"]: c["kind"] for c in load_collectors(only_enabled=False)}
    t = now()
    if action == "save":
        rows = [ip for ip in request.form.getlist("row") if ip in kinds]
        with db_lock, db() as conn:
            for ip in rows:
                l3 = 1 if request.form.get("l3_" + ip) == "1" else 0
                l2 = 1 if request.form.get("l2_" + ip) == "1" and kinds[ip] == "cisco" else 0
                on = 1 if request.form.get("on_" + ip) == "1" else 0
                conn.execute("UPDATE ipm_collectors SET auto_roles=CASE WHEN role_l3<>? OR role_l2<>? THEN 0 ELSE auto_roles END, "
                             "sync_note=CASE WHEN ?=1 THEN NULL ELSE sync_note END, role_l3=?, role_l2=?, enabled=?, updated=? "
                             "WHERE ip=? AND (role_l3<>? OR role_l2<>? OR enabled<>?)", (l3, l2, on, l3, l2, on, t, ip, l3, l2, on))
        msg = "Roles saved for %d collector(s)." % len(rows)
    elif action == "bulk":
        sel = [ip for ip in request.form.getlist("sel") if ip in kinds]
        op = request.form.get("bulk", "")
        sets = {"l3l2": "role_l3=1, role_l2=CASE WHEN kind='cisco' THEN 1 ELSE 0 END", "l2": "role_l3=0, role_l2=CASE WHEN kind='cisco' THEN 1 ELSE 0 END",
                "l3": "role_l3=1, role_l2=0", "enable": "enabled=1", "disable": "enabled=0", "refresh": "refresh=1"}
        if not sel or (op not in sets and op != "remove"):
            return redirect(url_for("ipm_collectors", m="Select collectors and an action."))
        with db_lock, db() as conn:
            for ip in sel:
                if op == "remove":
                    ipm_ignore(conn, [ip], True)
                    conn.execute("DELETE FROM ipm_collectors WHERE ip=?", (ip,))
                else:
                    conn.execute("UPDATE ipm_collectors SET %s, %supdated=? WHERE ip=?" % (
                        sets[op], "auto_roles=0, " if op in ("l3l2", "l2", "l3") else ("sync_note=NULL, " if op == "enable" else "")), (t, ip))
        msg = "%s: %d collector(s)." % ({"l3l2": "L3 + L2", "l2": "L2 only", "l3": "L3 only", "enable": "Enabled", "disable": "Disabled",
                                         "refresh": "Refresh requested (within a minute)", "remove": "Removed, history kept"}[op], len(sel))
    else:
        return redirect(url_for("ipm_collectors"))
    st = get_settings()
    min_s = ipm_min_seconds()[0]
    if min_s and min(ipm_settings_int(st, "ipm_interval_l3"), ipm_settings_int(st, "ipm_interval_l2")) * 60 < min_s:
        msg += " Warning: the advised minimum interval is now %s, above the current interval (traffic overload risk)." % _min_txt(min_s)
    return redirect(url_for("ipm_collectors", m=msg))


@app.route("/collectors/<ip>", methods=["GET", "POST"])
def ipm_collector_edit(ip):
    st = get_settings()
    cols = [c for c in load_collectors(only_enabled=False) if c["ip"] == ip]
    if not cols:
        abort(404)
    c = cols[0]
    msg, err = "", False
    if request.method == "POST":
        action = request.form.get("action", "save")
        if action == "delete":
            with db_lock, db() as conn:
                ipm_ignore(conn, [ip], True)
                conn.execute("DELETE FROM ipm_collectors WHERE ip=?", (ip,))
            return redirect(url_for("ipm_collectors", m="Collector %s removed (history kept)." % ip))
        port = request.form.get("port", "").strip()
        cred_id = request.form.get("cred_id", "").strip()
        transport = request.form.get("transport", "auto")
        ovr = {}
        for k in ("vrf_cmd", "vrf_field", "vrf_list", "vrf_exclude", "arp_cmd", "arp_vrf_cmd", "mac_cmd"):
            v = " ".join(request.form.get(k, "").split())
            if v:
                ovr[k] = v
        vm = request.form.get("vrf_mode", "auto")
        if vm in ("none", "manual"):
            ovr["vrf_mode"] = vm
        if port and not port.isdigit():
            msg, err = "Invalid SSH port.", True
        elif "arp_vrf_cmd" in ovr and "{vrf}" not in ovr["arp_vrf_cmd"]:
            msg, err = "The ARP command per VRF must contain {vrf}.", True
        else:
            l3 = 1 if request.form.get("role_l3") == "1" else 0
            l2 = 1 if request.form.get("role_l2") == "1" and c["kind"] == "cisco" else 0
            detect = c["detect"]
            if json.dumps(ovr, sort_keys=True) != json.dumps(c["ovr"], sort_keys=True):
                detect = {}
            with db_lock, db() as conn:
                conn.execute("UPDATE ipm_collectors SET auto_roles=CASE WHEN role_l3<>? OR role_l2<>? THEN 0 ELSE auto_roles END, "
                             "sync_note=CASE WHEN ?=1 THEN NULL ELSE sync_note END, "
                             "enabled=?, role_l3=?, role_l2=?, cred_id=?, port=?, transport=?, ovr=?, "
                             "detect=?, updated=?, refresh=? WHERE ip=?",
                             (l3, l2, 1 if request.form.get("enabled") == "1" else 0,
                              1 if request.form.get("enabled") == "1" else 0, l3, l2,
                              int(cred_id) if cred_id.isdigit() else None, int(port) if port else None,
                              transport if transport in ("auto", "ssh", "telnet") else "auto", json.dumps(ovr),
                              json.dumps(detect), now(), 1 if action == "test" else 0, ip))
            if action == "test":
                threading.Thread(target=collect_pass, kwargs={"force": True, "only_ip": ip}, daemon=True).start()
                return redirect(url_for("ipm_runs", ip=ip))
            return redirect(url_for("ipm_collectors", m="Collector %s saved." % ip))
        c.update(port=int(port) if port.isdigit() else None, ovr=ovr)
    try:
        _a, ox_port = oxidized_auth(c["os"] or "")
    except Exception:
        ox_port = None
    auto_port = lnms_ssh_ports().get(ip) or ox_port or 22
    with db() as conn:
        creds = [dict(r) for r in conn.execute("SELECT id, label, username FROM ipm_credentials ORDER BY label").fetchall()]
    return page("Collectors", IPM_COLLECTOR_EDIT, tab="collectors", c=c, st=st, creds=creds, msg=msg, err=err,
                auto_port=auto_port, user=g.get("user"))


@app.route("/collectors/runs")
def ipm_runs():
    ip = request.args.get("ip", "").strip()
    col = None
    with db() as conn:
        names = {r["ip"]: r["name"] for r in conn.execute("SELECT ip, name FROM ipm_collectors").fetchall()}
        if ip:
            rows = conn.execute("SELECT id, started, collector, role, status, entries, error, duration FROM ipm_runs "
                                "WHERE collector=? ORDER BY id DESC LIMIT 200", (ip,)).fetchall()
            r = conn.execute("SELECT ip, name, out_l3, out_l2 FROM ipm_collectors WHERE ip=?", (ip,)).fetchone()
            col = dict(r) if r else None
        else:
            rows = conn.execute("SELECT id, started, collector, role, status, entries, error, duration FROM ipm_runs "
                                "ORDER BY id DESC LIMIT 200").fetchall()
    return page("Collectors", IPM_RUNS, tab="collectors", rows=[dict(r) for r in rows], ip=ip, col=col, names=names,
                user=g.get("user"))


@app.route("/collectors/<ip>/last.txt")
def ipm_last_result(ip):
    role = "l2" if request.args.get("role") == "l2" else "l3"
    with db() as conn:
        r = conn.execute("SELECT name, out_" + role + " AS out FROM ipm_collectors WHERE ip=?", (ip,)).fetchone()
    if not r or not r["out"]:
        abort(404)
    fname = "netcmd-%s-%s.txt" % (re.sub(r"[^0-9A-Za-z._-]+", "_", r["name"] or ip), role)
    return Response(r["out"] + "\n\n" + EXPORT_MARK + "\n", mimetype="text/plain",
                    headers={"Content-Disposition": "inline; filename=" + fname})


@app.route("/collectors/refresh", methods=["POST"])
def ipm_refresh():
    ip = request.form.get("ip", "").strip()
    min_s, _n3, _n2 = ipm_min_seconds()
    cols = load_collectors()
    ages = [ts_age_min(c["last_l3"]) for c in cols if c["role_l3"]] + [ts_age_min(c["last_l2"]) for c in cols if c["role_l2"]]
    ages = [a for a in ages if a is not None]
    recent = bool(ages) and min(ages) * 60 < min_s and not ip
    if not ip and recent and request.form.get("confirm") != "1":
        return redirect(url_for("ipm_collectors", m="Last pass less than %s ago: traffic overload risk. Tick the box to confirm." % _min_txt(min_s)))
    with db_lock, db() as conn:
        if ip:
            conn.execute("UPDATE ipm_collectors SET refresh=1 WHERE ip=?", (ip,))
        else:
            set_setting_db(conn, "ipm_refresh_req", now())
    return redirect(url_for("ipm_collectors", m="Refresh requested: it starts within a minute."))


@app.route("/collectors/credentials", methods=["POST"])
def ipm_credentials():
    label = " ".join(request.form.get("label", "").split())[:60]
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    if not label or not username or not password:
        return redirect(url_for("ipm_collectors", m="Account not saved: name, login and password required."))
    try:
        secret, en_secret = cred_enc(password), cred_enc(request.form.get("enable_password", ""))
    except Exception as exc:
        return redirect(url_for("ipm_collectors", m="Account not saved: encryption key unavailable (%s)." % _last_line(exc)))
    try:
        with db_lock, db() as conn:
            conn.execute("INSERT INTO ipm_credentials(label, username, secret, enable_secret, enable_mode, created, updated) "
                         "VALUES(?,?,?,?,?,?,?)", (label, username, secret, en_secret,
                                                   1 if request.form.get("enable_mode") == "1" else 0, now(), now()))
    except sqlite3.IntegrityError:
        return redirect(url_for("ipm_collectors", m="Account not saved: the name '%s' already exists." % label))
    return redirect(url_for("ipm_collectors", m="Account '%s' saved." % label))


@app.route("/collectors/credentials/<int:cred_id>/delete", methods=["POST"])
def ipm_credential_delete(cred_id):
    with db_lock, db() as conn:
        used = conn.execute("SELECT COUNT(*) AS n FROM ipm_collectors WHERE cred_id=?", (cred_id,)).fetchone()["n"]
        if not used:
            conn.execute("DELETE FROM ipm_credentials WHERE id=?", (cred_id,))
    return redirect(url_for("ipm_collectors", m="Account deleted." if not used else "Account in use, not deleted."))


def _ipm_args():
    q = request.args.get("q", "").strip()
    vrf_in = request.args.get("vrf", "").strip()
    vrf = None if vrf_in == "" else ("" if vrf_in == "-" else vrf_in)
    at_in = request.args.get("at", "").strip()
    at = at_in.replace("T", " ") + (":00" if len(at_in) == 16 else "") if at_in else None
    return q, vrf_in, vrf, at_in, at


@app.route("/ipmac")
def ipm_search():
    q, vrf_in, vrf, at_in, at = _ipm_args()
    res = ipm_lookup(q, at, vrf) if q else {"kind": "", "rows": [], "l2": [], "macs": {}, "error": ""}
    return page("IP-MAC", IPM_SEARCH, tab="search", q=q, vrf_in=vrf_in, at_in=at_in, res=res, disp=mac_disp, rnd=mac_is_random,
                user=g.get("user"), st=get_settings())


@app.route("/ipmac.csv")
def ipm_search_csv():
    q, _vrf_in, vrf, _at_in, at = _ipm_args()
    res = ipm_lookup(q, at, vrf)
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")
    w.writerow(["vrf", "ip", "mac", "vendor", "state", "first_seen", "last_seen", "ended", "source", "source_type",
                "interface", "switch", "port", "vlan"])
    for r in res["rows"]:
        m = res["macs"].get(r["mac"], {})
        dev = (m.get("device") or "|").split("|")
        w.writerow([r["vrf"] or "global", r["ip"], mac_disp(r["mac"]), m.get("vendor") or "", r["state"], r["first_seen"],
                    r["last_seen"], r["ended"] or "", r["src_name"] or r["src_ip"] or "", r["src_type"], r["intf"] or "",
                    dev[1] or dev[0], m.get("port") or "", m.get("vlan") or ""])
    w.writerow([])
    w.writerow([EXPORT_MARK])
    return Response("\ufeff" + buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=ipmac-%s.csv" % re.sub(r"[^0-9A-Za-z.]+", "_", q)})


@app.route("/ipmac/changes")
def ipm_changes():
    try:
        h = int(request.args.get("h", "24"))
    except ValueError:
        h = 24
    typ = request.args.get("type", "")
    f = request.args.get("f", "").strip().lower()
    sql, args = "SELECT * FROM ipm_events WHERE ts>=?", [ts_minus(60 * h)]
    if typ:
        sql += " AND type=?"
        args.append(typ)
    with db() as conn:
        rows = [dict(r) for r in conn.execute(sql + " ORDER BY id DESC LIMIT 2000", args).fetchall()]
    if f:
        fh = mac12(f) or re.sub(r"[^0-9a-f]", "", f)
        rows = [r for r in rows if f in " ".join(str(r.get(k) or "") for k in ("ip", "vrf", "device", "port", "detail")).lower()
                or (fh and fh in (r.get("mac") or "") + (r.get("old_mac") or ""))]
    types = ["new", "replaced", "superseded", "absent", "back", "moved", "ip_unknown", "conflict", "collector"]
    rows, rnd_f = _rnd_filter(rows, lambda r: (r.get("mac") or "").split(",")[0])
    return page("IP-MAC", IPM_CHANGES, tab="changes", rows=rows, h=h, typ=typ, f=f, types=types, disp=mac_disp,
                rnd=mac_is_random, rnd_f=rnd_f, user=g.get("user"))


def _rnd_filter(rows, key):
    rnd_f = request.args.get("rnd", "")
    if rnd_f == "hide":
        rows = [r for r in rows if not mac_is_random(key(r))]
    elif rnd_f == "only":
        rows = [r for r in rows if mac_is_random(key(r))]
    else:
        rnd_f = ""
    return rows, rnd_f


@app.route("/ipmac/conflicts")
def ipm_conflicts():
    out = []
    with db() as conn:
        for r in conn.execute("SELECT vrf, ip, GROUP_CONCAT(mac) AS macs, MAX(last_seen) AS last FROM ipm_ip "
                              "WHERE state='active' GROUP BY vrf, ip HAVING COUNT(DISTINCT mac)>1 ORDER BY last DESC").fetchall():
            macs = [m for m in dict.fromkeys(r["macs"].split(",")) if not mac_is_virtual(m)]
            if len(macs) > 1:
                out.append({"vrf": r["vrf"], "ip": r["ip"], "macs": macs, "last": r["last"]})
    return page("IP-MAC", IPM_CONFLICTS, tab="conflicts", rows=out, disp=mac_disp, user=g.get("user"))


@app.route("/ipmac/noip")
def ipm_noip():
    f = request.args.get("f", "").strip().lower()
    with db() as conn:
        rows = [dict(r) for r in conn.execute(
            "SELECT * FROM ipm_mac WHERE ip_state='unknown' AND mac NOT IN (SELECT mac FROM ipm_local) "
            "ORDER BY unknown_since LIMIT 5000").fetchall()]
    if f:
        fh = re.sub(r"[^0-9a-f]", "", f)
        rows = [r for r in rows if f in " ".join(str(r.get(k) or "") for k in ("vendor", "device", "port", "vlan")).lower()
                or (fh and fh in r["mac"])]
    rows, rnd_f = _rnd_filter(rows, lambda r: r["mac"])
    return page("IP-MAC", IPM_NOIP, tab="noip", rows=rows, f=f, disp=mac_disp, rnd=mac_is_random, rnd_f=rnd_f, user=g.get("user"))


def ipm_answers(q):
    """Short database answers for Trace: [{ip, vrf, mac, vendor, switch, port, vlan, ip_seen, port_seen, ip_state}]."""
    res = ipm_lookup(q)
    answers = []
    if res["kind"] == "ip":
        rows = [r for r in res["rows"] if r["state"] in ("active", "absent")]
        for r in rows:
            m = res["macs"].get(r["mac"], {})
            l2 = _last_edge(r["mac"])
            answers.append({"ip": r["ip"], "vrf": r["vrf"], "mac": r["mac"], "vendor": m.get("vendor"),
                            "switch": l2["device_name"] if l2 else "", "port": l2["port"] if l2 else "",
                            "vlan": l2["vlan"] if l2 else "", "ip_seen": r["last_seen"], "ip_state": r["state"],
                            "port_seen": l2["last_seen"] if l2 else "", "src_ip": r["src_ip"]})
    elif res["kind"] == "mac":
        for mac, m in list(res["macs"].items())[:20]:
            l2 = _last_edge(mac)
            answers.append({"ip": m.get("ip"), "vrf": m.get("vrf"), "mac": mac, "vendor": m.get("vendor"),
                            "switch": l2["device_name"] if l2 else "", "port": l2["port"] if l2 else "",
                            "vlan": l2["vlan"] if l2 else "", "ip_seen": "", "ip_state": m.get("ip_state"),
                            "port_seen": l2["last_seen"] if l2 else "", "src_ip": ""})
    return answers


def _last_edge(mac):
    """Chosen location of a MAC (ipm_mac), in the shape of an ipm_l2 row."""
    with db() as conn:
        m = conn.execute("SELECT * FROM ipm_mac WHERE mac=?", (mac,)).fetchone()
    if not m or not m["device"]:
        return None
    dev_ip, _, dev_name = m["device"].partition("|")
    return {"device_ip": dev_ip, "device_name": dev_name or dev_ip, "port": m["port"], "vlan": m["vlan"],
            "last_seen": m["loc_seen"] or m["last_seen"]}


def ipm_start_live(q, answers):
    """Live MAC Trace with the collector (Oxidized) account, start switches = Cisco L2 collectors."""
    cols = [c for c in load_collectors() if c["kind"] == "cisco"]
    starts = [(c["ip"], c["name"]) for c in cols if c["role_l2"]]
    if not starts:
        return None, "No Cisco L2 collector defined: use MAC Trace with an account."
    try:
        auth, _port, label = collector_access(cols[0])
    except Exception as exc:
        return None, "Collector account unavailable: %s" % exc
    st = get_settings()
    target_ip = q if is_ipv4(q) else ""
    prefix = None if target_ip else normalize_prefix(q)
    lookup = None
    if target_ip:
        src = next((a["src_ip"] for a in answers if a.get("src_ip")), "")
        gws = [c for c in cols if c["role_l3"]]
        gw = next((c for c in gws if c["ip"] == src), gws[0] if gws else None)
        if gw is None:
            return None, "No Cisco L3 collector defined for the ARP lookup."
        if gw["ip"] not in [s[0] for s in starts]:
            starts.append((gw["ip"], gw["name"]))
        lookup = {"ip": target_ip, "gw_ip": gw["ip"], "gw_name": gw["name"], "vrf": "", "discover": True,
                  "vrf_cmd": st.get("vrf_cmd") or "show vrf brief", "vrf_field": st.get("vrf_field") or "Name"}
    elif not prefix:
        return None, "Invalid input."
    with db_lock, db() as conn:
        cur = conn.execute("INSERT INTO runs(started, client_ip, login, protocol, commands, device_count, status, enable_mode, kind) "
                           "VALUES(?,?,?,?,?,?,?,?,'macprefix')",
                           (now(), request.remote_addr, "%s via %s" % (auth["user"], (g.get("user") or {}).get("name", "-")),
                            "auto", target_ip or _label(prefix), len(starts), "running", 1 if auth["enable_mode"] else 0))
        run_id = cur.lastrowid
    try:
        limit = max(1, min(1000, int(st.get("mac_limit") or DEFAULT_SETTINGS["mac_limit"])))
    except ValueError:
        limit = 100
    threading.Thread(target=prefix_job, args=(run_id, starts, auth, "auto", prefix or "", True, False,
                                              st.get("vrf_cmd") or "show vrf brief", st.get("vrf_field") or "Name",
                                              TRACE_MAX_HOPS, limit, lookup), daemon=True).start()
    return run_id, ""


@app.route("/ipmac/trace", methods=["GET", "POST"])
def ipm_trace():
    q = request.values.get("q", "").strip()
    st = get_settings()
    fresh_delay = ipm_settings_int(st, "ipm_fresh", 0) or min(ipm_settings_int(st, "ipm_interval_l3"),
                                                              ipm_settings_int(st, "ipm_interval_l2"))
    answers = ipm_answers(q) if q else []
    ages = [ts_age_min(a["port_seen"] or a["ip_seen"]) for a in answers]
    ages = [a for a in ages if a is not None]
    age = int(min(ages)) if ages else None
    fresh = age is not None and age <= fresh_delay
    live_error = ""
    user = g.get("user") or {}
    if q and user.get("role") == "admin" and (request.method == "POST" or (not fresh and request.args.get("auto", "1") == "1")):
        run_id, live_error = ipm_start_live(q, answers)
        if run_id:
            return redirect(url_for("show_run", run_id=run_id))
    return page("IP-MAC", IPM_TRACE, tab="search", q=q, answers=answers, fresh=fresh, age=age, fresh_delay=fresh_delay,
                live_error=live_error, disp=mac_disp, user=user)


def mark_interrupted_runs():
    """Runs still 'running' at startup were interrupted by a service restart."""
    with db_lock, db() as conn:
        conn.execute("UPDATE results SET status='conn_error', error='Interrupted (service restart)' "
                     "WHERE status IN ('pending','running')")
        conn.execute("UPDATE runs SET summary='Interrupted (service restart)' WHERE status='running' AND kind IN ('mactrace', 'macprefix')")
        conn.execute("UPDATE runs SET status='done', finished=? WHERE status='running'", (now(),))


if __name__ == "__main__":
    if "--collect" in sys.argv:  # netcmd-collect.service (timer, every minute)
        db_init()
        print(collect_pass(force="--force" in sys.argv))
        sys.exit(0)
    if "--syslog-server" in sys.argv:  # netcmd-syslog.service
        db_init()
        syslog_server()
        sys.exit(0)
    db_init()
    mark_interrupted_runs()
    from waitress import serve

    serve(app, host=LISTEN, port=PORT, threads=8)
EOF_NETCMD_APP

echo "== Python virtual environment"
[ -d "$APP_DIR/venv" ] || python3 -m venv "$APP_DIR/venv"
"$APP_DIR/venv/bin/pip" install -q --upgrade pip
# netmiko[par4] = Paramiko 4.x: Paramiko 5 removed the SHA-1 key exchanges, the only ones offered by older Cisco IOS
# (2960G, 3560, C1000 15.2): with Paramiko 5 SSH fails on them and the "auto" protocol falls back to Telnet.
"$APP_DIR/venv/bin/pip" install -q flask waitress requests "netmiko[par4]" pymysql bcrypt cryptography pyyaml openpyxl

echo "== Configuration"
if [ ! -f "$CONF_DIR/netcmd.env" ]; then
  TOKEN=""
  if [ -f "$OX_CFG" ]; then
    TOKEN=$(grep -E '^\s*X-Auth-Token:' "$OX_CFG" | head -1 | sed -E "s/^\s*X-Auth-Token:\s*'?([^']*)'?\s*$/\1/" || true)
  fi
  if [ -z "$TOKEN" ]; then
    read -r -p "LibreNMS API token: " TOKEN
  else
    echo "LibreNMS API token taken from the Oxidized configuration"
  fi
  cat > "$CONF_DIR/netcmd.env" << EOF_ENV
NETCMD_LIBRENMS_URL=http://127.0.0.1
NETCMD_LIBRENMS_TOKEN=$TOKEN
NETCMD_OS_FILTER=ios,iosxe,ciscosb,routeros
NETCMD_DB=$DATA_DIR/history.db
NETCMD_LISTEN=0.0.0.0
NETCMD_PORT=$PORT
NETCMD_WORKERS=10
NETCMD_CONN_TIMEOUT=20
NETCMD_CMD_TIMEOUT=60
EOF_ENV
else
  echo "Keeping existing $CONF_DIR/netcmd.env"
fi

# v19 settings, added only when missing (existing values are kept)
add_env() { grep -q "^$1=" "$CONF_DIR/netcmd.env" || echo "$1=$2" >> "$CONF_DIR/netcmd.env"; }
get_env() { grep -E "^$1=" "$CONF_DIR/netcmd.env" | head -1 | cut -d= -f2-; }
add_env NETCMD_AUTH librenms
add_env NETCMD_SECRET_KEY "$(openssl rand -hex 32)"
add_env NETCMD_CRED_KEY "$CONF_DIR/cred.key"
add_env NETCMD_OXIDIZED_CONFIG "$OX_CFG"

echo "== Encryption key of the stored device accounts"
if [ ! -s "$CONF_DIR/cred.key" ]; then
  "$APP_DIR/venv/bin/python" -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())' > "$CONF_DIR/cred.key"
  echo "Created $CONF_DIR/cred.key (keep it with the backups of $DATA_DIR)"
else
  echo "Keeping existing $CONF_DIR/cred.key"
fi

echo "== Read-only access to the LibreNMS database (accounts, ARP and FDB tables)"
LNMS_DB=$(grep -E '^DB_DATABASE=' "$LNMS_ENV" 2>/dev/null | cut -d= -f2- | tr -d "\"'" || true)
LNMS_HOST=$(grep -E '^DB_HOST=' "$LNMS_ENV" 2>/dev/null | cut -d= -f2- | tr -d "\"'" || true)
LNMS_DB=${LNMS_DB:-librenms}
LNMS_HOST=${LNMS_HOST:-localhost}
if [ "$LNMS_HOST" != "localhost" ] && [ "$LNMS_HOST" != "127.0.0.1" ]; then
  echo "WARNING: LibreNMS database on $LNMS_HOST: create the account netcmd_ro there by hand (SELECT on the tables below)"
else
  add_env NETCMD_LNMS_DB_NAME "$LNMS_DB"
  add_env NETCMD_LNMS_DB_USER netcmd_ro
  add_env NETCMD_LNMS_DB_SOCKET /run/mysqld/mysqld.sock
  add_env NETCMD_LNMS_DB_PASS "$(openssl rand -hex 24)"
  RO_PASS=$(get_env NETCMD_LNMS_DB_PASS)
  mysql << EOF_SQL
CREATE USER IF NOT EXISTS 'netcmd_ro'@'localhost' IDENTIFIED BY '$RO_PASS';
ALTER USER 'netcmd_ro'@'localhost' IDENTIFIED BY '$RO_PASS';
EOF_SQL
  for T in users roles model_has_roles ipv4_mac ports_fdb ports devices links vlans vendor_ouis ipv4_addresses config; do
    mysql -e "GRANT SELECT ON \`$LNMS_DB\`.\`$T\` TO 'netcmd_ro'@'localhost'" 2>/dev/null \
      || echo "WARNING: table $T not granted (missing in this LibreNMS version?)"
  done
  # v19.6: NetCmd creates its LibreNMS alert transport (Mail page > Create LibreNMS transport)
  for T in alert_transports alert_operations alert_operation_segments alert_operation_transport_map; do
    mysql -e "GRANT SELECT, INSERT, UPDATE ON \`$LNMS_DB\`.\`$T\` TO 'netcmd_ro'@'localhost'" 2>/dev/null \
      || echo "NOTE: table $T not granted (not in this LibreNMS version)"
  done
  mysql -e "GRANT SELECT, UPDATE (alert_operation_id) ON \`$LNMS_DB\`.\`alert_rules\` TO 'netcmd_ro'@'localhost'" 2>/dev/null \
    || mysql -e "GRANT SELECT ON \`$LNMS_DB\`.\`alert_rules\` TO 'netcmd_ro'@'localhost'" 2>/dev/null || true
  mysql -e "FLUSH PRIVILEGES"
fi

SL_DB=netcmd_syslog
SL_PORT=$(get_env NETCMD_SYSLOG_PORT || true); SL_PORT=${SL_PORT:-5514}
echo "== Syslog store (MariaDB $SL_DB) and reception (rsyslog UDP/TCP 514)"
if [ "$LNMS_HOST" = "localhost" ] || [ "$LNMS_HOST" = "127.0.0.1" ]; then
  add_env NETCMD_SL_DB_NAME "$SL_DB"
  add_env NETCMD_SL_DB_USER netcmd_sl
  add_env NETCMD_SL_DB_SOCKET /run/mysqld/mysqld.sock
  add_env NETCMD_SL_DB_PASS "$(openssl rand -hex 24)"
  SL_PASS=$(get_env NETCMD_SL_DB_PASS)
  mysql << EOF_SQL
CREATE DATABASE IF NOT EXISTS \`$SL_DB\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'netcmd_sl'@'localhost' IDENTIFIED BY '$SL_PASS';
ALTER USER 'netcmd_sl'@'localhost' IDENTIFIED BY '$SL_PASS';
GRANT ALL PRIVILEGES ON \`$SL_DB\`.* TO 'netcmd_sl'@'localhost';
FLUSH PRIVILEGES;
EOF_SQL
  # LibreNMS keeps its own copy of the syslog of its devices for 10 days
  if [ -x /opt/librenms/lnms ]; then
    sudo -u librenms /opt/librenms/lnms config:set enable_syslog true >/dev/null 2>&1 || true
    sudo -u librenms /opt/librenms/lnms config:set syslog_purge 10 >/dev/null 2>&1 || true
  fi
else
  echo "WARNING: database on $LNMS_HOST: create the database $SL_DB and the account netcmd_sl by hand"
fi
RS=/etc/rsyslog.d/30-netcmd.conf
if [ -f /etc/rsyslog.d/30-librenms.conf ]; then
  echo "WARNING: /etc/rsyslog.d/30-librenms.conf exists: remove it (NetCmd feeds LibreNMS itself), then run this installer again"
else
  MODS=""
  grep -rqsE '^[^#]*(imudp|UDPServerRun)' /etc/rsyslog.conf /etc/rsyslog.d/ --exclude=30-netcmd.conf || MODS="${MODS}module(load=\"imudp\")
"
  grep -rqsE '^[^#]*(imtcp|InputTCPServerRun)' /etc/rsyslog.conf /etc/rsyslog.d/ --exclude=30-netcmd.conf || MODS="${MODS}module(load=\"imtcp\")
"
  # LibreNMS feed: rsyslog -> 127.0.0.1:5515 -> netcmd-lnms-syslog (socat, user librenms) -> syslog.php
  # (rsyslog cannot run syslog.php itself on Ubuntu: AppArmor profile + NoNewPrivileges)
  LN_ACTION=""
  # Cisco IOS puts a counter and / or a sequence number before the timestamp: rsyslog then takes it for the program
  CISCO_RE='^(<[0-9]+>)?[0-9]*: ([0-9]+: )?([A-Za-z0-9_.-]+: )?[*.]?([A-Z][a-z][a-z] [ 0-9][0-9]? ?[0-9 :.]+( [A-Za-z][A-Za-z0-9+-]*)?: |[0-9]+[ywdh][0-9]+[wdhm]: |[0-9]+:[0-9][0-9]:[0-9][0-9]: )?%[A-Za-z][A-Za-z0-9_-]*-[0-7]-[A-Za-z0-9_]+:'
  CISCO_MSG='%[A-Za-z][A-Za-z0-9_-]*-[0-7]-[A-Za-z0-9_]+:(.*)$'
  CISCO_PRG='(%[A-Za-z][A-Za-z0-9_-]*-[0-7]-[A-Za-z0-9_]+):'
  if [ -x /opt/librenms/syslog.php ]; then
    LN_ACTION='  if re_match($rawmsg, "'"$CISCO_RE"'") then set $.lnms = exec_template("librenms_cisco");
  else set $.lnms = exec_template("librenms");
  action(type="omfwd" target="127.0.0.1" port="5515" protocol="tcp" template="librenms_out"
         queue.type="LinkedList" queue.size="200000" action.resumeRetryCount="-1" action.resumeInterval="5")'
    command -v socat >/dev/null || apt-get install -y socat >/dev/null
    cat > /etc/systemd/system/netcmd-lnms-syslog.service << 'EOF_UNIT'
[Unit]
Description=netcmd - feeds the syslog messages forwarded by rsyslog (127.0.0.1:5515) to LibreNMS syslog.php
After=network-online.target mariadb.service
Before=rsyslog.service

[Service]
User=librenms
Group=librenms
ExecStart=/usr/bin/socat -u TCP-LISTEN:5515,bind=127.0.0.1,reuseaddr,fork EXEC:/opt/librenms/syslog.php
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF_UNIT
    systemctl daemon-reload
    systemctl enable netcmd-lnms-syslog >/dev/null 2>&1
    systemctl restart netcmd-lnms-syslog
  fi
  cat > "$RS" << EOF_RS
# NetCmd v19.7.7 - syslog reception on UDP/TCP 514 (remote devices only).
# Each message goes to LibreNMS (port 5515 -> syslog.php, devices known to LibreNMS) and to NetCmd (port 5514, all sources).
${MODS}input(type="imudp" port="514" ruleset="netcmd_remote" rcvbufSize="16m")
input(type="imtcp" port="514" ruleset="netcmd_remote")

template(name="librenms" type="string"
  string="%fromhost%||%syslogfacility%||%syslogpriority%||%syslogseverity%||%syslogtag%||%\$year%-%\$month%-%\$day% %timegenerated:8:25%||%msg%||%programname%")

# Cisco IOS / IOS-XE message with a counter, a sequence number or both: program and text taken after them
template(name="librenms_cisco" type="list") {
  property(name="fromhost") constant(value="||")
  property(name="syslogfacility") constant(value="||")
  property(name="syslogpriority") constant(value="||")
  property(name="syslogseverity") constant(value="||")
  property(name="rawmsg" regex.type="ERE" regex.submatch="1" regex.nomatchmode="BLANK" regex.expression="${CISCO_PRG}")
  constant(value=":||")
  property(name="\$year") constant(value="-") property(name="\$month") constant(value="-") property(name="\$day") constant(value=" ")
  property(name="timegenerated" position.from="8" position.to="25") constant(value="||")
  property(name="rawmsg" regex.type="ERE" regex.submatch="1" regex.nomatchmode="BLANK" regex.expression="${CISCO_MSG}")
  constant(value="||")
  property(name="rawmsg" regex.type="ERE" regex.submatch="1" regex.nomatchmode="BLANK" regex.expression="${CISCO_PRG}")
}
template(name="librenms_out" type="string" string="%\$.lnms%\n")

template(name="netcmd_json" type="list" option.jsonf="on") {
  property(outname="ip" name="fromhost-ip" format="jsonf")
  property(outname="host" name="hostname" format="jsonf")
  property(outname="fac" name="syslogfacility" format="jsonf")
  property(outname="sev" name="syslogseverity" format="jsonf")
  property(outname="prog" name="programname" format="jsonf")
  property(outname="tag" name="syslogtag" format="jsonf")
  property(outname="tr" name="timereported" dateFormat="rfc3339" format="jsonf")
  property(outname="msg" name="msg" format="jsonf")
}

ruleset(name="netcmd_remote") {
${LN_ACTION}
  action(type="omfwd" target="127.0.0.1" port="${SL_PORT}" protocol="tcp" TCP_Framing="octet-counted"
         template="netcmd_json" queue.type="LinkedList" queue.size="500000" queue.dequeueBatchSize="1000"
         action.resumeRetryCount="-1" action.resumeInterval="5")
}
EOF_RS
  if rsyslogd -N1 -f /etc/rsyslog.conf >/tmp/rsyslog-check.log 2>&1; then
    systemctl restart rsyslog
    echo "rsyslog: listening on UDP/TCP 514"
  else
    echo "WARNING: rsyslog configuration rejected, $RS disabled (see /tmp/rsyslog-check.log)"
    mv "$RS" "$RS.disabled"
  fi
fi

echo "== Read access to the Oxidized configuration (default collector account)"
if [ -f "$OX_CFG" ]; then
  D="$OX_CFG"
  while D=$(dirname "$D") && [ "$D" != "/" ] && [ "$D" != "/home" ]; do
    setfacl -m u:netcmd:x "$D"
  done
  setfacl -m u:netcmd:r "$OX_CFG"
  setfacl -d -m u:netcmd:r "$(dirname "$OX_CFG")"
else
  echo "WARNING: $OX_CFG not found: collectors need a stored account"
fi

chown -R root:netcmd "$APP_DIR" "$CONF_DIR"
chmod 750 "$APP_DIR" "$CONF_DIR"
chmod 640 "$CONF_DIR/netcmd.env" "$CONF_DIR/cred.key" "$APP_DIR/app.py"
chown -R netcmd:netcmd "$DATA_DIR"
chmod 750 "$DATA_DIR"

echo "== systemd service"
cat > /etc/systemd/system/netcmd.service << 'EOF_UNIT'
[Unit]
Description=netcmd - multi-device CLI command runner
After=network-online.target nginx.service
Wants=network-online.target

[Service]
User=netcmd
Group=netcmd
EnvironmentFile=/etc/netcmd/netcmd.env
ExecStart=/opt/netcmd/venv/bin/python /opt/netcmd/app.py
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF_UNIT
cat > /etc/systemd/system/netcmd-collect.service << 'EOF_UNIT'
[Unit]
Description=netcmd - IP-MAC collection pass (runs the collectors that are due)
After=network-online.target mariadb.service

[Service]
Type=oneshot
User=netcmd
Group=netcmd
EnvironmentFile=/etc/netcmd/netcmd.env
ExecStart=/opt/netcmd/venv/bin/python /opt/netcmd/app.py --collect
TimeoutStartSec=3600
EOF_UNIT
cat > /etc/systemd/system/netcmd-collect.timer << 'EOF_UNIT'
[Unit]
Description=netcmd - IP-MAC collection, every minute

[Timer]
OnCalendar=*-*-* *:*:30
AccuracySec=5s

[Install]
WantedBy=timers.target
EOF_UNIT
cat > /etc/systemd/system/netcmd-syslog.service << 'EOF_UNIT'
[Unit]
Description=netcmd - syslog store (receives the messages forwarded by rsyslog on 127.0.0.1:5514)
After=network-online.target mariadb.service
Before=rsyslog.service

[Service]
User=netcmd
Group=netcmd
EnvironmentFile=/etc/netcmd/netcmd.env
ExecStart=/opt/netcmd/venv/bin/python /opt/netcmd/app.py --syslog-server
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF_UNIT
systemctl daemon-reload
systemctl enable --now netcmd
systemctl restart netcmd
systemctl enable --now netcmd-collect.timer
systemctl enable netcmd-syslog >/dev/null 2>&1
systemctl restart netcmd-syslog

echo "== Firewall"
if ufw status | grep -q '^Status: active'; then
  ufw allow "$PORT/tcp" comment 'netcmd' >/dev/null
  ufw allow 514/udp comment 'syslog' >/dev/null
  ufw allow 514/tcp comment 'syslog' >/dev/null
fi

sleep 3
if curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/login" | grep -q 200; then
  echo "OK - NetCmd is running: http://$(hostname -I | awk '{print $1}'):$PORT/"
else
  echo "FAIL - check: journalctl -u netcmd -n 50 --no-pager"
fi
