# NetCmd - Mail and LibreNMS alerts (v19.6, v19.7)

NetCmd sends mail (LibreNMS alerts, and the NetCmd notifications of the next versions) with one of
three providers, chosen on the **Mail** page (admins):

| Provider | Use | Setup |
| --- | --- | --- |
| Microsoft 365 (Graph) | Microsoft 365 tenants | script `netcmd-m365-setup.ps1`, then paste one block |
| SMTP server | any SMTP server or internal relay | server, security, port, from, user / password |
| Gmail | Gmail account with 2-Step Verification | address + app password |

## Quick setup

1. **Microsoft 365 only** - download the script from the Mail page (link *download
   netcmd-m365-setup.ps1*, with the steps) or from this repository, then on a Windows PC, as tenant
   administrator (`Unblock-File .\netcmd-m365-setup.ps1` first if Windows blocks it):
   ```powershell
   .\netcmd-m365-setup.ps1 -Sender netcmd@contoso.com -Name "NetCmd - <server>"
   ```
   The script creates (or reuses) the Entra application and its secret, the shared sender mailbox,
   restricts the application to that mailbox (Exchange RBAC for Applications), checks it, and prints
   one configuration block (also copied to the clipboard).
2. NetCmd **Mail** page: *Send with* = the provider; for Microsoft 365 paste the block; set the
   default recipients; **Save**; **Test this configuration** (top of the page, which also shows the
   current configuration with the missing values in red and the result of the last test).
3. Same page, *LibreNMS alerts*: **Create LibreNMS transport** (tick *also use it for the alert rules
   that have no notification yet* to connect the existing rules).

That is all: no field to fill in LibreNMS.

## What "Create LibreNMS transport" does

- creates (or updates) the LibreNMS **API** transport `NetCmd mail`, marked *default*, that posts
  the alerts to `http://127.0.0.1:8090/api/notify` with the NetCmd token (generated if needed);
  an API transport already pointing to NetCmd is reused instead of creating a second one;
- on LibreNMS versions with *Alerts > Operations*: creates the operation `NetCmd mail` that sends
  through this transport; select it in the alert rules (*Operation*), or let the checkbox attach it
  to the rules that have none;
- needs write access on the LibreNMS tables `alert_transports`, `alert_operations`,
  `alert_operation_segments`, `alert_operation_transport_map` and on `alert_rules.alert_operation_id`
  for the NetCmd database account (granted by `install-netcmd.sh` v19.6).

Disable *Settings > Alerting > Email Options > Enable email alerting*: otherwise LibreNMS also tries
its own mail for every alert.

## Microsoft 365 details

- Sign-in of the script: Microsoft Graph by device code (link + code in the browser), Exchange
  Online with `-DisableWAM`. If a Windows window *Stay signed in to all your apps* appears, untick
  *Allow my organization to manage my device* and choose *No, sign in to this app only*, otherwise
  the PC is registered in the tenant.
- Rights of the administrator: Application Administrator (Entra ID) and Organization Management
  (Exchange Online).
- The application has **no** `Mail.Send` permission in Entra ID: Entra and Exchange grants add up,
  an Entra grant would allow every mailbox. The script warns if one exists.
- Exchange may need 30 minutes to 2 hours to apply a new RBAC assignment (`ErrorAccessDenied` in
  the Mail log meanwhile).
- Secret validity: 24 months by default (`-SecretMonths`). To renew: run the script again (it reuses
  the application, mailbox and RBAC and adds a new secret), paste the new block, test, then delete the
  old secret in Entra ID.
- Errors shown as returned by Microsoft: `AADSTS7000215` (secret ID pasted instead of the secret
  value), `AADSTS700016` (wrong client or tenant ID), `ErrorAccessDenied` (no RBAC grant yet).

### Manual alternative (no script)

1. Entra ID > App registrations > New registration (single tenant); note the *Application
   (client) ID* and *Directory (tenant) ID*; Certificates & secrets > New client secret: copy the
   **Value** (not the Secret ID).
2. Shared mailbox: `New-Mailbox -Shared -Name NetCmd -PrimarySmtpAddress netcmd@contoso.com`.
3. Exchange Online PowerShell (`Connect-ExchangeOnline -DisableWAM`), with the **Object ID of the
   enterprise application** (Entra ID > Enterprise applications, not App registrations):
   ```powershell
   New-ServicePrincipal -AppId <client ID> -ObjectId <enterprise app object ID> -DisplayName "NetCmd"
   New-ManagementScope -Name "NetCmd sender" -RecipientRestrictionFilter "PrimarySmtpAddress -eq 'netcmd@contoso.com'"
   New-ManagementRoleAssignment -App <enterprise app object ID> -Role "Application Mail.Send" -CustomResourceScope "NetCmd sender"
   Test-ServicePrincipalAuthorization -Identity <enterprise app object ID> -Resource netcmd@contoso.com
   ```
4. NetCmd Mail page: *Or enter the values one by one*.

A certificate can replace the secret (fields *Certificate* and *Private key*):
`openssl req -x509 -newkey rsa:2048 -nodes -days 730 -subj "/CN=netcmd" -keyout netcmd.key -out netcmd.crt`,
upload `netcmd.crt` in the Entra application.

## SMTP and Gmail details

- SMTP: STARTTLS (587), SSL/TLS (465) or none (25, internal relay without authentication). Empty
  user = no authentication.
- Gmail: the account needs 2-Step Verification; create an app password in the Google account
  (Security > App passwords) and enter it with the Gmail address. Google Workspace administrators
  can block app passwords.
- SMTP to Microsoft 365 with a password (smtp.office365.com) is not advised: Microsoft disables
  Basic authentication for SMTP AUTH by default at the end of 2026. Use the Microsoft 365 provider.

## Manual LibreNMS transport (other LibreNMS server, or no database rights)

Values shown on the Mail page under *Manual setup*: Alerts > Alert Transports > Create alert
transport, type **API**, method POST, *Send as form* unticked, URL `http://127.0.0.1:8090/api/notify`,
headers = the `X-NetCmd-Token=...` line shown, body = the template shown, Auth fields empty.

`/api/notify` answers 202 sent, 400 no valid recipient, 403 token, 429 above 60 mails per minute,
502 provider refusal (detail in the Mail log). Recipients: option `to=a@x.com;b@x.com` of the
transport, otherwise the default recipients of the Mail page.
