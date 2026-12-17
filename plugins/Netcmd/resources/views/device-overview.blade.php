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
