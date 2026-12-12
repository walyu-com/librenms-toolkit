@php
    $statusColor = ['past' => '#d9534f', 'soon' => '#f0ad4e', 'ok' => '#5cb85c', 'unknown' => '#999999'];
    $badge = function ($date) use ($statusColor) {
        if ($date === null || $date === '') {
            return '<span style="color:#999999">-</span>';
        }
        $s = \App\Plugins\CiscoEox\Lib\Eox::dateStatus($date);
        return '<span style="color:#fff;background:' . $statusColor[$s] . ';padding:1px 5px;border-radius:3px;white-space:nowrap">' . e($date) . '</span>';
    };
    $lc = function ($row, $k) {
        if ($row === null) {
            return null;
        }
        return $row['status'] === 'none' ? 'none' : ($row['status'] === 'todo' ? 'todo' : $row[$k]);
    };
    $cell = function ($v) use ($badge) {
        if ($v === 'none') {
            return '<span style="color:#5cb85c" title="No EoL announced (checked)">none</span>';
        }
        if ($v === 'todo' || $v === null) {
            return '<span style="color:#999999" title="Lifecycle to complete in the CiscoEox settings">?</span>';
        }
        return $badge($v);
    };
    $csv = [];
    foreach ($eox_rows as $r) {
        $csv[] = [
            $eox_classes[$r['rank']][0], $r['name'], $r['hostname'], implode(' / ', $r['groups']), $r['hardware'], $r['os'], $r['version'], $r['train'],
            $r['hw']['d1'] ?? '', $r['hw']['d2'] ?? '', $r['hw']['d3'] ?? '', $r['sw']['d1'] ?? '', $r['sw']['d2'] ?? '', $r['sw']['d3'] ?? '',
            $r['counts']['Critical'], $r['counts']['High'], $r['counts']['Medium'], implode(' ', $r['fixed']),
            implode(' | ', array_map(fn ($x) => $x['text'], $r['reasons'])),
        ];
    }
@endphp
<style>
    #eox-report .eox-chip { display:inline-block; margin:0 6px 6px 0; padding:4px 10px; border-radius:12px; color:#fff; cursor:pointer; font-weight:600; }
    #eox-report .eox-chip.off { opacity:.35; }
    #eox-report table td, #eox-report table th { vertical-align:top; font-size:12px; }
    #eox-report .eox-reasons { margin:0; padding-left:14px; }
    #eox-report .eox-reasons li { margin:0; }
    @media print {
        .navbar, #eox-tools, footer, .eox-noprint { display:none !important; }
        #eox-report table td, #eox-report table th { font-size:9px; padding:2px !important; }
        #eox-report .eox-chip { color:#000 !important; border:1px solid #000; }
    }
</style>
<div id="eox-report" style="margin:15px;">
    <h4 style="margin-bottom:4px">Cisco lifecycle report <small>{{ count($eox_rows) }} device(s) - generated {{ $eox_generated }}</small></h4>
    <div style="color:#777777;margin-bottom:8px">
        Classes: hardware past its Last Date of Support or end of security support = Replace;
        critical / high advisories applicable, or IOS train past its end of security support = Update IOS;
        missing lifecycle data or advisories not fetched = To complete;
        end of security support or LDoS within {{ $eox_months }} months, or train past its end of software maintenance = Plan;
        End-of-Sale passed or medium advisories only = Watch. The most urgent reason gives the class; all reasons are listed.
        Advisories: cache of {{ $eox_last_run['date'] ?? 'never' }}{{ isset($eox_last_run['failed']) && $eox_last_run['failed'] ? ' (' . $eox_last_run['failed'] . ' failed)' : '' }};
        "not applicable" flags of the device pages are applied.
    </div>

    <div>
        @foreach($eox_classes as $rank => $c)
            <span class="eox-chip" data-rank="{{ $rank }}" style="background:{{ $c[2] }}" title="Show / hide this class">{{ $c[0] }}: {{ $eox_summary[$rank] }}</span>
        @endforeach
    </div>

    <div id="eox-tools" class="form-inline" style="margin:6px 0 10px">
        <input type="text" id="eox-q" class="form-control input-sm" placeholder="Filter: name, model, version, reason" style="width:260px">
        <select id="eox-group" class="form-control input-sm"><option value="">All groups</option>
            @foreach($eox_groups as $g)<option value="{{ $g }}">{{ $g }}</option>@endforeach</select>
        <select id="eox-os" class="form-control input-sm"><option value="">All OS</option>
            @foreach(['ios', 'iosxe', 'nxos', 'asa'] as $o)<option value="{{ $o }}">{{ $o }}</option>@endforeach</select>
        <select id="eox-model" class="form-control input-sm"><option value="">All models</option>
            @foreach($eox_models as $m)<option value="{{ $m }}">{{ $m }}</option>@endforeach</select>
        <span id="eox-count" style="margin:0 8px;color:#777777"></span>
        <button type="button" class="btn btn-default btn-sm" id="eox-csv">CSV</button>
        <button type="button" class="btn btn-default btn-sm" onclick="window.print()">Print / PDF</button>
        @if($eox_is_admin)
            <a class="btn btn-default btn-sm" href="{{ url('plugin/settings/CiscoEox') }}">Lifecycle tables (settings)</a>
        @endif
    </div>

    <table class="table table-condensed table-hover table-bordered" id="eox-table">
        <thead>
        <tr>
            <th rowspan="2">Class</th><th rowspan="2">Device</th><th rowspan="2">Model</th><th rowspan="2">Version</th>
            <th colspan="3" style="text-align:center">Hardware</th>
            <th colspan="4" style="text-align:center">IOS train</th>
            <th colspan="2" style="text-align:center">Advisories</th>
            <th rowspan="2">Reasons</th>
        </tr>
        <tr>
            <th>End-of-Sale</th><th>End of security</th><th>Last support</th>
            <th>Train</th><th>End of maint.</th><th>End of security</th><th>Last support</th>
            <th title="Applicable advisories: critical / high / medium">C / H / M</th><th>First fixed</th>
        </tr>
        </thead>
        <tbody>
        @forelse($eox_rows as $r)
            @php $c = $eox_classes[$r['rank']]; @endphp
            <tr data-rank="{{ $r['rank'] }}" data-os="{{ $r['os'] }}" data-model="{{ $r['hardware'] ?: '-' }}"
                data-groups="|{{ implode('|', $r['groups']) }}|"
                data-k="{{ strtolower($r['name'] . ' ' . $r['hostname'] . ' ' . $r['hardware'] . ' ' . $r['version'] . ' ' . implode(' ', array_map(fn ($x) => $x['text'], $r['reasons']))) }}">
                <td style="white-space:nowrap"><span style="color:#fff;background:{{ $c[2] }};padding:1px 6px;border-radius:3px">{{ $c[0] }}</span>
                    @if($r['key_in'])<div style="color:#777777;font-size:11px">{{ $r['key_in'] }}</div>@endif</td>
                <td><a href="{{ url('device/' . $r['device_id']) }}">{{ $r['name'] }}</a>
                    <div style="color:#777777;font-size:11px">{{ $r['hostname'] }}@if($r['groups']) - {{ implode(', ', $r['groups']) }}@endif</div></td>
                <td>{{ $r['hardware'] }}</td>
                <td style="white-space:nowrap">{{ $r['os'] }} {{ $r['version'] }}</td>
                <td>{!! $cell($lc($r['hw'], 'd1')) !!}</td>
                <td>{!! $cell($lc($r['hw'], 'd2')) !!}</td>
                <td>{!! $cell($lc($r['hw'], 'd3')) !!}</td>
                <td>{{ $r['sw']['key'] ?? $r['train'] }}</td>
                <td>{!! $cell($lc($r['sw'], 'd1')) !!}</td>
                <td>{!! $cell($lc($r['sw'], 'd2')) !!}</td>
                <td>{!! $cell($lc($r['sw'], 'd3')) !!}</td>
                <td style="white-space:nowrap">
                    <span style="color:{{ $r['counts']['Critical'] ? '#a94442' : '#999999' }};font-weight:600">{{ $r['counts']['Critical'] }}</span> /
                    <span style="color:{{ $r['counts']['High'] ? '#d9534f' : '#999999' }};font-weight:600">{{ $r['counts']['High'] }}</span> /
                    <span style="color:{{ $r['counts']['Medium'] ? '#f0ad4e' : '#999999' }}">{{ $r['counts']['Medium'] }}</span>
                </td>
                <td style="font-size:11px">{{ implode(', ', $r['fixed']) }}</td>
                <td><ul class="eox-reasons">
                    @forelse($r['reasons'] as $x)
                        <li style="color:{{ $eox_classes[$x['rank']][2] }}">{{ $x['text'] }}</li>
                    @empty
                        <li style="color:#5cb85c">Nothing to report</li>
                    @endforelse
                </ul></td>
            </tr>
        @empty
            <tr><td colspan="14" style="color:#777777">No Cisco device (ios, iosxe, nxos, asa) in LibreNMS.</td></tr>
        @endforelse
        </tbody>
    </table>
    <div style="color:#777777">Date colors: red = passed, orange = within 12 months, green = later. "none" = no End-of-Life announced (checked), "?" = to complete in the CiscoEox settings.</div>
</div>
<script>
(function () {
    const rows = [...document.querySelectorAll('#eox-table tbody tr[data-rank]')];
    const chips = [...document.querySelectorAll('#eox-report .eox-chip')];
    const q = document.getElementById('eox-q'), grp = document.getElementById('eox-group'),
        os = document.getElementById('eox-os'), model = document.getElementById('eox-model'), cnt = document.getElementById('eox-count');
    const hidden = new Set();
    function apply() {
        const t = q.value.toLowerCase(), g = grp.value, o = os.value, m = model.value;
        let n = 0;
        rows.forEach(r => {
            const ok = !hidden.has(r.dataset.rank) && r.dataset.k.includes(t) && (!g || r.dataset.groups.includes('|' + g + '|'))
                && (!o || r.dataset.os === o) && (!m || r.dataset.model === m);
            r.style.display = ok ? '' : 'none';
            if (ok) n++;
        });
        cnt.textContent = n + ' shown';
    }
    chips.forEach(c => c.addEventListener('click', () => {
        const k = c.dataset.rank;
        hidden.has(k) ? hidden.delete(k) : hidden.add(k);
        c.classList.toggle('off', hidden.has(k));
        apply();
    }));
    [q, grp, os, model].forEach(e => e.addEventListener('input', apply));
    apply();
    const data = @json($csv);
    const head = ['Class', 'Device', 'Hostname', 'Groups', 'Model', 'OS', 'Version', 'Train', 'HW End-of-Sale', 'HW End of security support',
        'HW Last Date of Support', 'Train End of SW maintenance', 'Train End of security support', 'Train Last Date of Support',
        'Critical', 'High', 'Medium', 'First fixed', 'Reasons'];
    document.getElementById('eox-csv').addEventListener('click', () => {
        const visible = new Set(rows.map((r, i) => r.style.display === 'none' ? -1 : i));
        const esc = v => { v = String(v ?? ''); return /[";\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
        const lines = [head.map(esc).join(';')].concat(data.filter((x, i) => visible.has(i)).map(x => x.map(esc).join(';')));
        const blob = new Blob(['\uFEFF' + lines.join('\r\n')], {type: 'text/csv;charset=utf-8'});
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = 'cisco-lifecycle-' + new Date().toISOString().slice(0, 10) + '.csv';
        a.click();
        URL.revokeObjectURL(a.href);
    });
})();
</script>
