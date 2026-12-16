# NetCmd - Microsoft 365 mail connector (v19.6)

NetCmd sends mail through Microsoft Graph (`POST /users/{sender}/sendMail`) with an Entra ID
application (client credentials flow, application permission `Mail.Send`). It is used for:

- the LibreNMS alerts (LibreNMS API transport -> `POST /api/notify` on NetCmd), which replaces the
  SMTP mail of LibreNMS;
- the NetCmd notifications of the next lots (syslog alerts, background export ready).

One Entra application per Microsoft 365 tenant (one per NetCmd server of a different customer).
No LibreNMS file is modified.

## 1. Sender mailbox

Pick (or create) the mailbox NetCmd sends from, for example `netcmd@<domain>`: a user mailbox or,
possibly, a shared mailbox (no licence). Note its primary SMTP address.

## 2. Entra application (Microsoft Entra admin center, Application Administrator or higher)

1. **Entra ID > App registrations > New registration**: name `NetCmd - <server>`, supported
   account types *Accounts in this organizational directory only*, no redirect URI. Register.
2. Note on the *Overview* page: **Application (client) ID** and **Directory (tenant) ID**.
3. **Certificates & secrets**, one of:
   - *Client secrets > New client secret*: description `netcmd`, expiry (note the date: the
     connector stops at expiry). Copy the **Value** (shown once) - it is typed into NetCmd only.
   - *Certificates > Upload certificate*: public certificate (`.cer`/`.pem`); the private key stays
     on the NetCmd server (see 4). Preferred by Microsoft over a secret.
4. Permission, one of the two models below.

### Model A - simple (tenant-wide)

**API permissions > Add a permission > Microsoft Graph > Application permissions > Mail > Mail.Send**,
then **Grant admin consent for <tenant>**. The application can then send as **any** mailbox of
the tenant: keep the secret / key protected.

### Model B - restricted to the sender mailbox (recommended)

Exchange Online RBAC for Applications (replaces the Application Access Policies). Do **not** grant
`Mail.Send` in Entra (or remove it and its admin consent): Entra and Exchange grants add up, an Entra
grant would cancel the restriction. Exchange PowerShell, Organization Management role group:

```powershell
Connect-ExchangeOnline
# IDs from Entra ID > Enterprise applications > NetCmd - <server> (NOT from App registrations)
$appId = "<Application ID>"
$spId  = "<Object ID of the enterprise application>"
New-ServicePrincipal -AppId $appId -ObjectId $spId -DisplayName "NetCmd - <server>"
New-ManagementScope -Name "NetCmd sender" -RecipientRestrictionFilter "PrimarySmtpAddress -eq 'netcmd@<domain>'"
New-ManagementRoleAssignment -App $spId -Role "Application Mail.Send" -CustomResourceScope "NetCmd sender"
# Check: InScope True for the sender, False for any other mailbox
Test-ServicePrincipalAuthorization -Identity $spId -Resource netcmd@<domain>
Test-ServicePrincipalAuthorization -Identity $spId -Resource <another mailbox>
```

Microsoft documents a permission cache of 30 minutes to 2 hours: the first sends may be refused
(`ErrorAccessDenied`) during that time.

## 3. Certificate (only for certificate authentication)

On the NetCmd server (or any machine with openssl):

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 730 -subj "/CN=netcmd-<server>" \
  -keyout netcmd-m365.key -out netcmd-m365.crt
```

Upload `netcmd-m365.crt` in the Entra application (2.3). Paste the content of both files in NetCmd
(4), then delete `netcmd-m365.key` from the disk.

## 4. NetCmd (admin)

**Mail** page (header link, admins only):

| Field | Value |
| --- | --- |
| Tenant ID | Directory (tenant) ID |
| Client ID | Application (client) ID |
| Sender mailbox | primary SMTP address of 1 |
| Authentication | Client secret or Certificate |
| Client secret | secret Value (encrypted with `/etc/netcmd/cred.key`, never shown again) |
| Certificate / Private key | PEM content (private key unencrypted, then encrypted with `cred.key`) |
| Default recipients | LibreNMS alert recipients, separated by `;` or `,` |

Save, then **Send test mail**. Errors are shown as returned by Microsoft, for example
`AADSTS7000215` (wrong secret), `AADSTS700016` (wrong client or tenant ID), `ErrorAccessDenied`
(no `Mail.Send` grant for this mailbox, or RBAC cache). Every attempt is in the **Mail log**
(kept 90 days by default).

## 5. LibreNMS alert transport

1. NetCmd **Mail** page: **Generate notify token**; the ready-to-paste line `X-NetCmd-Token=...` is then shown in the *headers* row (admins only).
2. LibreNMS **Alerts > Alert Transports > Create alert transport**, Transport type **API**:

| Field | Value |
| --- | --- |
| API Method | `POST` (Send as form: unticked) |
| API URL | `http://127.0.0.1:8090/api/notify` (NetCmd on the LibreNMS server) |
| Options | empty = default recipients, or `to=a@domain.com;b@domain.com` |
| headers | `X-NetCmd-Token=<token>` |
| body | template below (also shown on the Mail page) |

```
title={{ $title }}
severity={{ $severity }}
state={{ $state }}
hostname={{ $hostname }}
sysName={{ $sysName }}
timestamp={{ $timestamp }}
rule={{ $name }}
---
{{ $msg }}
```

3. Attach the transport to the alert rules (or mark it *Default*), then use **Test** on the
   transport. Once the alerts arrive, the LibreNMS e-mail transport can be removed from the rules.

`/api/notify` needs no NetCmd sign-in (token only), accepts this text body, a JSON body or a form,
and is limited to 60 mails per minute (HTTP 429 above). Answers: 202 sent, 400 no valid recipient,
403 token, 502 Microsoft refusal (detail in the Mail log).

## 6. Maintenance

- Secret expiry: create the new secret in Entra before the expiry, type it in NetCmd, test, then
  delete the old one in Entra.
- New `cred.key` (server rebuild): the stored secret / key can no longer be decrypted; the Mail page
  shows it - type them again.
- Revocation: delete the secret / certificate in Entra, or the application.
