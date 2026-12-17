#!/usr/bin/env bash
# install-netcmd-plugin.sh - installs or updates the "Netcmd" local plugin for LibreNMS
# (NetCmd menu in the LibreNMS top bar + device page links to the NetCmd web tool on port 8090)
# Usage: sudo bash install-netcmd-plugin.sh
set -euo pipefail

LNMS_DIR="/opt/librenms"
PLUGIN_DIR="${LNMS_DIR}/app/Plugins/Netcmd"

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: run as root (sudo bash install-netcmd-plugin.sh)"
    exit 1
fi
if [ ! -d "${LNMS_DIR}/app/Plugins" ]; then
    echo "ERROR: ${LNMS_DIR}/app/Plugins not found"
    exit 1
fi
if [ -d "${PLUGIN_DIR}" ]; then
    BACKUP="/root/Netcmd.bak.$(date +%Y%m%d%H%M%S)"
    cp -a "${PLUGIN_DIR}" "${BACKUP}"
    echo "Existing plugin saved to ${BACKUP}"
fi

mkdir -p "${PLUGIN_DIR}/resources/views"
cat > "${PLUGIN_DIR}/Settings.php" <<'EOF_NETCMDPLUGIN_0'
<?php

/*
 * Netcmd - LibreNMS local plugin
 * Links to the netcmd web tool (multi-device command runner, port 8090).
 * Settings page: Overview > Plugins > Plugin Admin > Netcmd > Settings
 */

namespace App\Plugins\Netcmd;

use App\Plugins\Hooks\SettingsHook;

class Settings extends SettingsHook
{
    // LibreNMS os handled by netcmd (NETCMD_OS_FILTER default)
    public const OS = ['ios', 'iosxe', 'ciscosb', 'routeros'];

    /**
     * netcmd base URL: setting, or http://<host used to reach LibreNMS>:8090
     */
    public static function baseUrl(array $settings): string
    {
        $url = trim((string) ($settings['url'] ?? ''));
        if ($url === '') {
            $url = 'http://' . request()->getHost() . ':8090';
        }

        return rtrim($url, '/');
    }

    public function data(array $settings): array
    {
        // view variables prefixed ui_: LibreNMS also spreads the stored settings into the view
        return [
            'settings' => $settings,
            'ui_url' => (string) ($settings['url'] ?? ''),
            'ui_default' => 'http://' . request()->getHost() . ':8090',
        ];
    }
}
EOF_NETCMDPLUGIN_0
cat > "${PLUGIN_DIR}/Menu.php" <<'EOF_NETCMDPLUGIN_1'
<?php

/*
 * Netcmd - LibreNMS local plugin
 * Entry "netcmd" in Overview > Plugins (opens netcmd in a new tab).
 */

namespace App\Plugins\Netcmd;

use App\Models\User;
use App\Plugins\Hooks\MenuEntryHook;

class Menu extends MenuEntryHook
{
    public function authorize(User $user): bool
    {
        return $user->can('global-read');
    }

    public function data(array $settings = []): array
    {
        return ['url' => Settings::baseUrl($settings) . '/'];
    }
}
EOF_NETCMDPLUGIN_1
cat > "${PLUGIN_DIR}/DeviceOverview.php" <<'EOF_NETCMDPLUGIN_2'
<?php

/*
 * Netcmd - LibreNMS local plugin
 * Device overview bar: syslog and IP-MAC history of the device (every device), and for network devices
 * (Cisco IOS / IOS-XE, Cisco SMB / Catalyst 1300, MikroTik RouterOS): new run with this device preselected,
 * MAC trace starting from this device, command history of this device.
 */

namespace App\Plugins\Netcmd;

use App\Models\Device;
use App\Models\User;
use App\Plugins\Hooks\DeviceOverviewHook;

class DeviceOverview extends DeviceOverviewHook
{
    public function authorize(User $user, Device $device): bool
    {
        return $user->can('global-read');
    }

    public function data(Device $device, array $settings = []): array
    {
        $base = Settings::baseUrl($settings);
        $ip = (string) $device->hostname; // devices are added by IP in this LibreNMS
        $net = in_array((string) $device->os, Settings::OS, true);

        return [
            'net' => $net,
            'runUrl' => $base . '/?' . http_build_query(['ip' => $ip]),
            'macTraceUrl' => $base . '/mactrace?' . http_build_query(['ip' => $ip]),
            'historyUrl' => $base . '/devices?' . http_build_query(['ip' => $ip]),
            'syslogUrl' => $base . '/syslog/messages?' . http_build_query(['ip' => $ip]),
            'ipmacUrl' => $base . '/ipmac?' . http_build_query(['q' => $ip]),
            'homeUrl' => $base . '/',
        ];
    }
}
EOF_NETCMDPLUGIN_2
cat > "${PLUGIN_DIR}/resources/views/menu.blade.php" <<'EOF_NETCMDPLUGIN_3'
<a href="{{ $url }}" target="_blank" rel="noopener"><i class="fa fa-terminal fa-fw fa-lg" aria-hidden="true"></i> netcmd</a>
EOF_NETCMDPLUGIN_3
cat > "${PLUGIN_DIR}/resources/views/device-overview.blade.php" <<'EOF_NETCMDPLUGIN_4'
<div class="tw:mb-5 tw:rounded-lg tw:border tw:border-gray-300 tw:shadow-sm tw:dark:border-dark-gray-200">
    <div class="tw:px-4 tw:py-2.5 tw:bg-neutral-100 tw:text-neutral-700 tw:dark:bg-dark-gray-200 tw:dark:text-dark-white-200">
        <i class="fa fa-terminal fa-fw" aria-hidden="true"></i> <strong>NetCmd</strong>
        @if ($net)
        <a href="{{ $runUrl }}" target="_blank" rel="noopener" style="margin-left:15px">New run on this device</a>
        <a href="{{ $macTraceUrl }}" target="_blank" rel="noopener" style="margin-left:15px">MAC trace from this device</a>
        <a href="{{ $historyUrl }}" target="_blank" rel="noopener" style="margin-left:15px">Command history</a>
        @endif
        <a href="{{ $syslogUrl }}" target="_blank" rel="noopener" style="margin-left:15px">Syslog of this device</a>
        <a href="{{ $ipmacUrl }}" target="_blank" rel="noopener" style="margin-left:15px">IP-MAC of this device</a>
        <a href="{{ $homeUrl }}" target="_blank" rel="noopener" style="margin-left:15px">Open NetCmd</a>
    </div>
</div>
EOF_NETCMDPLUGIN_4
cat > "${PLUGIN_DIR}/resources/views/settings.blade.php" <<'EOF_NETCMDPLUGIN_5'
<div style="margin: 15px; max-width: 700px;">
    <h4>Netcmd settings</h4>
    <form method="post">
        @csrf
        <table class="table table-condensed">
            <tr>
                <td style="width:180px">netcmd URL</td>
                <td>
                    <input type="text" class="form-control" name="settings[url]" value="{{ $ui_url }}" placeholder="{{ $ui_default }}">
                    <span style="color:#777777;font-size:12px">Empty = {{ $ui_default }} (same host as LibreNMS, port 8090)</span>
                </td>
            </tr>
        </table>
        <button type="submit" class="btn btn-primary">Save</button>
    </form>
</div>
EOF_NETCMDPLUGIN_5

# NetCmd entry in the LibreNMS top menu: resources/views/menu/custom.blade.php is included by the LibreNMS
# menu (@includeIf('menu.custom')) and ignored by git in LibreNMS (does not block daily.sh)
CUSTOM="${LNMS_DIR}/resources/views/menu/custom.blade.php"
mkdir -p "$(dirname "${CUSTOM}")"
cat > /tmp/netcmd-menu.blade.php <<'EOF_NETCMDPLUGIN_MENU'
{{-- netcmd-begin: NetCmd menu, written by install-netcmd-plugin.sh (Walyu PTE LTD, Apache-2.0) --}}
@php
    try {
        $ncSettings = (array) (\App\Models\Plugin::where('plugin_name', 'Netcmd')->value('settings') ?? []);
        if (is_string($ncSettings[0] ?? null)) { $ncSettings = (array) json_decode($ncSettings[0], true); }
        $nc = class_exists(\App\Plugins\Netcmd\Settings::class) ? \App\Plugins\Netcmd\Settings::baseUrl($ncSettings) : '';
    } catch (\Throwable $e) {
        $nc = '';
    }
@endphp
@if ($nc !== '' && auth()->check() && auth()->user()->can('global-read'))
                <li class="dropdown">
                    <a href="#" class="dropdown-toggle" data-hover="dropdown" data-toggle="dropdown">
                        <i class="fa fa-terminal fa-fw fa-lg" aria-hidden="true"></i> NetCmd
                    </a>
                    <ul class="dropdown-menu">
                        <li class="dropdown-header">Scripting</li>
                        <li><a href="{{ $nc }}/" target="_blank" rel="noopener"><i class="fa fa-terminal fa-fw fa-lg" aria-hidden="true"></i> Common Scripting</a></li>
                        <li><a href="{{ $nc }}/multi" target="_blank" rel="noopener"><i class="fa fa-sitemap fa-fw fa-lg" aria-hidden="true"></i> Multi Scripting</a></li>
                        <li><a href="{{ $nc }}/scripts" target="_blank" rel="noopener"><i class="fa fa-book fa-fw fa-lg" aria-hidden="true"></i> Scripts Library</a></li>
                        <li><a href="{{ $nc }}/history?kind=scripting" target="_blank" rel="noopener"><i class="fa fa-history fa-fw fa-lg" aria-hidden="true"></i> History</a></li>
                        <li role="presentation" class="divider"></li>
                        <li class="dropdown-header">MAC/IP-Locate</li>
                        <li><a href="{{ $nc }}/mactrace" target="_blank" rel="noopener"><i class="fa fa-map-marker fa-fw fa-lg" aria-hidden="true"></i> Trace</a></li>
                        <li><a href="{{ $nc }}/ipmac" target="_blank" rel="noopener"><i class="fa fa-search fa-fw fa-lg" aria-hidden="true"></i> IP-MAC search</a></li>
                        <li role="presentation" class="divider"></li>
                        <li class="dropdown-header">Syslog</li>
                        <li><a href="{{ $nc }}/syslog/last" target="_blank" rel="noopener"><i class="fa fa-list fa-fw fa-lg" aria-hidden="true"></i> Last 1000 Messages</a></li>
                        <li><a href="{{ $nc }}/syslog/messages" target="_blank" rel="noopener"><i class="fa fa-filter fa-fw fa-lg" aria-hidden="true"></i> View and Export</a></li>
                        <li><a href="{{ $nc }}/syslog" target="_blank" rel="noopener"><i class="fa fa-heartbeat fa-fw fa-lg" aria-hidden="true"></i> Status</a></li>
                        <li role="presentation" class="divider"></li>
                        <li><a href="{{ $nc }}/settings" target="_blank" rel="noopener"><i class="fa fa-cog fa-fw fa-lg" aria-hidden="true"></i> Settings</a></li>
                    </ul>
                </li>
@endif
{{-- netcmd-end --}}
EOF_NETCMDPLUGIN_MENU
python3 - "${CUSTOM}" /tmp/netcmd-menu.blade.php << 'EOF_PY'
import re, sys, os
path, block = sys.argv[1], open(sys.argv[2]).read().rstrip("\n") + "\n"
old = open(path).read() if os.path.exists(path) else ""
pat = re.compile(r"\{\{-- netcmd-begin.*?\{\{-- netcmd-end --\}\}\n?", re.S)
new = pat.sub(lambda m: block, old) if pat.search(old) else (old.rstrip("\n") + "\n" if old.strip() else "") + block
open(path, "w").write(new)
EOF_PY
rm -f /tmp/netcmd-menu.blade.php
chown librenms:librenms "${CUSTOM}"; chmod 644 "${CUSTOM}"

chown -R librenms:librenms "${PLUGIN_DIR}"
find "${PLUGIN_DIR}" -type d -exec chmod 755 {} +
find "${PLUGIN_DIR}" -type f -exec chmod 644 {} +

for f in "${PLUGIN_DIR}/Settings.php" "${PLUGIN_DIR}/Menu.php" "${PLUGIN_DIR}/DeviceOverview.php"; do
    php -l "$f" >/dev/null || { echo "ERROR: syntax error in $f"; exit 1; }
done

sudo -u librenms php "${LNMS_DIR}/artisan" view:clear >/dev/null

echo "OK - Netcmd plugin installed in ${PLUGIN_DIR}"
