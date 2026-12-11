<?php

/*
 * CiscoEox - LibreNMS local plugin
 * Lifecycle report page (/plugin/CiscoEox): one line per Cisco device with hardware and IOS
 * lifecycle dates and applicable advisories, sorted by urgency of update or replacement.
 */

namespace App\Plugins\CiscoEox;

use App\Models\User;
use App\Plugins\CiscoEox\Lib\Eox;
use App\Plugins\Hooks\PageHook;

class Page extends PageHook
{
    // view: resources/views/page.blade.php (default name)

    public function authorize(User $user): bool
    {
        return $user->can('global-read');
    }

    public function data(array $settings = []): array
    {
        $devices = \App\Models\Device::query()
            ->with('groups:id,name')
            ->where('disabled', 0)
            ->whereIn('os', array_keys(Eox::OS_MAP))
            ->get(['device_id', 'hostname', 'sysName', 'os', 'hardware', 'version'])
            ->map(fn ($d) => [
                'device_id' => $d->device_id,
                'hostname' => $d->hostname,
                'sysName' => $d->sysName,
                'os' => $d->os,
                'hardware' => $d->hardware,
                'version' => $d->version,
                'groups' => $d->groups->pluck('name')->all(),
            ])
            ->all();

        $rows = Eox::report($settings, $devices);
        $summary = array_fill_keys(array_keys(Eox::CLASSES), 0);
        $groups = [];
        $models = [];
        foreach ($rows as $r) {
            $summary[$r['rank']]++;
            foreach ($r['groups'] as $g) {
                $groups[$g] = true;
            }
            $models[$r['hardware'] ?: '-'] = true;
        }
        ksort($groups);
        ksort($models);
        $user = auth()->user();

        return [
            'title' => 'Cisco lifecycle report',
            'eox_rows' => $rows,
            'eox_summary' => $summary,
            'eox_classes' => Eox::CLASSES,
            'eox_groups' => array_keys($groups),
            'eox_models' => array_keys($models),
            'eox_months' => Eox::reportMonths($settings),
            'eox_last_run' => Eox::lastRun(),
            'eox_is_admin' => $user !== null && $user->can('admin'),
            'eox_generated' => date('Y-m-d H:i'),
        ];
    }
}
