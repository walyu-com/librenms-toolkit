<#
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
