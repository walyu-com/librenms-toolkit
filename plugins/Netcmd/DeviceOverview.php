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
