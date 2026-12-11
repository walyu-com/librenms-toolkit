<?php

/*
 * CiscoEox - LibreNMS local plugin
 * Entry "Cisco lifecycle report" in Overview > Plugins.
 */

namespace App\Plugins\CiscoEox;

use App\Models\User;
use App\Plugins\Hooks\MenuEntryHook;

class Menu extends MenuEntryHook
{
    // view: resources/views/menu.blade.php (default name)

    public function authorize(User $user): bool
    {
        return $user->can('global-read');
    }

    public function data(array $settings = []): array
    {
        return ['url' => url('plugin/CiscoEox')];
    }
}
