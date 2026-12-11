# Power Platform governance without the CoE Starter Kit

> **Use this when:** an organisation needs inventory, DLP impact checks, orphaned/inactive resources, HTTP endpoint discovery and a governance dashboard for Power Platform, but doesn't want to deploy and maintain the CoE Starter Kit (or a Statement of Work still lists it and you need a supported alternative).
> **Platforms:** Power Platform admin APIs, Power Platform API (Inventory / Resource Graph), Power Automate admin API, Dataverse Web API, Microsoft Graph · Windows PowerShell 5.1 / PowerShell 7 · **Effort:** ~1 h setup, 10–30 min per run · **Risk:** Low (everything is read-only)

> [!NOTE]
> **In plain words:** Admins need to know which apps and flows exist, who owns them, which are abandoned and what a new rule would break. Microsoft's usual answer, the CoE Starter Kit, is big and needs constant upkeep. This toolkit answers the same questions with read-only reports and a dashboard.
>
> **Who it helps:** Power Platform admins who want governance without the Starter Kit.  
> **What you end up with:** Inventory, ownership, inactivity and DLP-impact reports whenever you need them.  
> **Real-world size:** About an hour to set up, then 10–30 minutes per run. Read-only.

**At a glance**

```mermaid
flowchart LR
  A["Tenant inventory:<br/>apps, flows, envs"] --> B["DLP impact check"]
  A --> C["Orphaned and<br/>inactive resources"]
  A --> D["HTTP endpoint<br/>report"]
  B --> E["Governance actions"]
  C --> E
  D --> E
```

## Contents
- [Repository files](#repository-files)
- [1. Overview & scope](#1-overview--scope)
- [2. Review / discovery](#2-review--discovery)
- [3. Planning](#3-planning)
- [4. Deployment, step by step (PPGov)](#4-deployment-step-by-step-ppgov)
- [5. Alternative: the module-based script pack](#5-alternative-the-module-based-script-pack)
- [6. Admin scripts](#6-admin-scripts)
- [7. Validation & testing](#7-validation--testing)
- [8. Rollback](#8-rollback)
- [9. Findings & exceptions](#9-findings--exceptions)
- [10. Lessons learned](#10-lessons-learned)
- [References](#references)

## Repository files
| Path | What it is | Used in |
|---|---|---|
| [`ppgov/PPGov.psm1`](ppgov/PPGov.psm1) | The PPGov module: sign-in (auth code + PKCE), API calls, collectors, report builders. No other modules needed | [Step 4](#step-4--run-the-assessment) |
| [`ppgov/Invoke-PPGovAssessment.ps1`](ppgov/Invoke-PPGovAssessment.ps1) | Runner: collects everything and writes the dashboard and CSVs | [Step 4](#step-4--run-the-assessment) |
| [`ppgov/PPGov.settings.psd1`](ppgov/PPGov.settings.psd1) | Tenant ID, client ID, thresholds, output folder | [Step 3](#step-3--fill-in-the-settings-file) |
| [`ppgov/AppRegistration.requiredResourceAccess.json`](ppgov/AppRegistration.requiredResourceAccess.json) | Delegated API permissions to paste into the app manifest | [Step 1](#step-1--register-the-app-once-per-tenant-10-min) |
| [`ppgov/Dashboard.template.html`](ppgov/Dashboard.template.html) | Offline HTML dashboard template | [Step 5](#step-5--read-the-dashboard) |
| [`ppgov/README.md`](ppgov/README.md) | Quick start for the `ppgov` folder | — |
| [`docs/ppgov-setup.md`](docs/ppgov-setup.md) | Full setup notes, CoE feature mapping, security notes | — |
| [`script-pack/`](script-pack) | Earlier module-based pack: scripts `00`–`06` + [`Run-PPGovernance.ps1`](script-pack/Run-PPGovernance.ps1) | [Section 5](#5-alternative-the-module-based-script-pack) |
| [`admin-scripts/Export-EnvironmentUsers.ps1`](admin-scripts/Export-EnvironmentUsers.ps1) | Exports users and roles per environment for access reviews | [Section 6](#6-admin-scripts) |
| [`admin-scripts/Set-BackupRetention.ps1`](admin-scripts/Set-BackupRetention.ps1) | Sets Dataverse backup retention to 28 days | [Section 6](#6-admin-scripts) |

Companion repos: [power-platform-management-app](https://github.com/anujxkumar/power-platform-management-app) (WPF admin GUI on the same data) · [power-automate-http-connector-dlp-scan](https://github.com/anujxkumar/power-automate-http-connector-dlp-scan) (HTTP action discovery before DLP changes).

---

## 1. Overview & scope
The CoE Starter Kit is a large set of solutions, flows and Power BI reports that has to be installed, licensed and kept up to date. In this engagement the team decided not to deploy it and to cover the governance needs with:
- **native admin center features** (Managed Environments, inventory, Advisor, usage reports, tenant isolation, DLP), and
- **read-only PowerShell** that produces the reports the Starter Kit used to produce.

PPGov signs in through **its own Entra app registration** in the browser (authorization code + PKCE). That matters because the tenant blocked both **device code flow** (Conditional Access) and **Azure PowerShell sign-in with user credentials**, which broke the usual admin modules.

### What it covers (CoE Starter Kit mapping)
| CoE Starter Kit feature | PPGov report / dashboard page |
|---|---|
| Core inventory sync (environments, apps, flows, bots, connectors, makers) | Environments, Apps, Cloud flows, Copilot Studio agents, Power Pages sites, Desktop flows, All resources, Makers |
| Flow action details (incl. HTTP) | HTTP endpoints, HTTP hosts and allow-list draft |
| Power BI dashboard | `Dashboard.html` overview (KPIs, findings, charts) plus all pages |
| DLP editor / impact analysis | Data policies, DLP impact (includes built-in HTTP, which inventory misses) |
| Orphaned resources | Orphaned resources (owner disabled or deleted in Entra ID, with remediation) |
| Inactivity notifications / archive | Inactive / off / suspended, with proposed action |
| Compliance process (highly shared apps) | Highly shared apps (users, groups, Everyone) |
| Premium connector / licence insight | Connector usage (tier per connector) |
| Environment governance | Environments (Managed Environment, security group, DLP coverage, capacity), tenant settings |
| (new) Advisor, ALM hygiene | Advisor recommendations; solutions, environment variables, unbound connection references |
| Audit log sync | Not in PPGov: use Microsoft Purview audit (script [`06`](script-pack/06-Export-PPAuditActivity.ps1)) |
| Nurture (welcome email, hub) | Managed Environment welcome content (native) |

## 2. Review / discovery
| Question | Why |
|---|---|
| Which CoE features does the SOW or the client actually use? | Map each one to a native feature or a PPGov report (table above) |
| Conditional Access on admin sign-in: device code blocked? Azure PowerShell app blocked? | Decides the sign-in method. PPGov uses its own app, so it works in both cases |
| Number of environments, and which have Dataverse | Run time; `-IncludeDataverse` needs a role in each environment |
| Where may the reports be stored? | Output holds user names, URLs and configuration |
| Planned DLP changes (for example blocking HTTP) | Run the HTTP endpoint and DLP impact reports first |

## 3. Planning
| Decision | Choice |
|---|---|
| Main tool | PPGov: no module dependencies, no MSAL clashes, works where CA blocks the Azure PowerShell app |
| Frequency | Monthly assessment, plus an extra run before any DLP or tenant-setting change |
| Who runs it | A user with **Power Platform Administrator** (or Global Administrator / Global Reader for inventory) |
| Unattended runs | Optional: certificate on the app + Power Platform management app registration (the Inventory API stays user-only) |
| Output location | Restricted SharePoint library or file share |

---

## 4. Deployment, step by step (PPGov)

### Step 1 – Register the app (once per tenant, ~10 min)
1. **Entra admin center → App registrations → New registration**
   - Name: `PP Governance Tool`
   - Supported account types: **Single tenant**
   - Redirect URI: platform **Public client/native (mobile & desktop)**, value `http://localhost`
2. **Manifest:** replace the `requiredResourceAccess` array with the contents of [`AppRegistration.requiredResourceAccess.json`](ppgov/AppRegistration.requiredResourceAccess.json) and save. Or add these delegated permissions by hand:

   | API | Delegated permissions | Used for |
   |---|---|---|
   | Power Platform API | the `*.Read` scopes (at least `ResourceQuery.Resources.Read`, `Analytics.AdvisorRecommendations.Read`, `EnvironmentManagement.*.Read`) | Inventory, Advisor |
   | PowerApps Service | `User` | Environments, tenant settings, DLP, apps, connections, connectors |
   | Power Automate | `User`, `Flows.Read.All`, `Activity.Read.All` | Flows and flow definitions |
   | Dynamics CRM | `user_impersonation` | Agents, desktop flows, solutions, environment variables, run history |
   | Microsoft Graph | `User.Read`, `User.Read.All`, `Group.Read.All`, `Organization.Read.All`, `AuditLog.Read.All` | Owner status, makers, last sign-in, security groups |

   If **Power Platform API** isn't listed under *APIs my organization uses*, create its service principal once (application ID `8578e004-a5c6-46e7-913e-12f58912df43`):
   ```powershell
   Connect-MgGraph -Scopes Application.ReadWrite.All
   New-MgServicePrincipal -AppId 8578e004-a5c6-46e7-913e-12f58912df43
   ```
3. **API permissions → Grant admin consent for <tenant>.**
4. **Conditional Access:** if policies block unknown apps, include *PP Governance Tool* with your normal admin controls (MFA, compliant device). The tool uses the browser flow, not device code.
5. Note the **Directory (tenant) ID** and **Application (client) ID**.

### Step 2 – Copy the tool to an admin workstation
1. Download the [`ppgov`](ppgov) folder, for example to `C:\Tools\PPGov`.
2. If Windows blocks the files: right-click each → **Properties → Unblock**, or:
   ```powershell
   Get-ChildItem C:\Tools\PPGov -Recurse | Unblock-File
   ```

### Step 3 – Fill in the settings file
Edit [`PPGov.settings.psd1`](ppgov/PPGov.settings.psd1). A parameter on the command line always wins over the file.
```powershell
@{
    TenantId          = '<Directory (tenant) ID>'
    ClientId          = '<Application (client) ID>'
    ReportTitle       = 'Power Platform Governance'
    OutputRoot        = ''        # empty = Output folder next to the scripts
    IncludeDataverse  = $true     # agents, solutions, env variables, run history
    IncludeAppShares  = $true     # finds apps shared with Everyone (one call per app)
    InactiveDays      = 90
    HighlySharedUsers = 20
    RunHistoryDays    = 30
    Throttle          = 8         # flow definitions read in parallel
}
```

### Step 4 – Run the assessment
Run [`Invoke-PPGovAssessment.ps1`](ppgov/Invoke-PPGovAssessment.ps1):
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
cd C:\Tools\PPGov
.\Invoke-PPGovAssessment.ps1                                     # uses the settings file
.\Invoke-PPGovAssessment.ps1 -Environments 'Prod' -InactiveDays 120 -IncludeDataverse
.\Invoke-PPGovAssessment.ps1 -SkipFlowDefinitions                # fast run, no HTTP scan
```
A browser tab opens for sign-in and the run continues by itself. Other switches: `-IncludeAppShares`, `-SkipInventory`, `-RunHistoryDays 0`, `-LoginHint admin@contoso.com`, `-CertificateThumbprint <thumb>` (unattended).

Output goes to `Output\<yyyy-MM-dd_HHmm>\`:
| File | Content |
|---|---|
| `Dashboard.html` | The CoE dashboard replacement. Works offline; filter, sort, export |
| `csv\*.csv` | One file per report, for Excel or Power BI trends |
| `snapshot.json` | Raw collected data, kept for history and comparison |
| `run.log` | Run log; check it after every run |

### Step 5 – Read the dashboard
Open `Dashboard.html` (built from [`Dashboard.template.html`](ppgov/Dashboard.template.html)). Start on **Overview**, then work through **Findings**: orphaned resources, apps shared with Everyone, environments without DLP or without a security group, HTTP hosts not on the allow-list.

### Step 6 – (Optional) interactive queries
```powershell
Import-Module .\PPGov.psm1
Connect-PPGov -TenantId <tenant> -ClientId <app>
$envs  = Get-PPGovEnvironments
$flows = Get-PPGovFlows -Environment ($envs | Where-Object DisplayName -eq 'Prod')
Get-PPGovFlowDetail -Flow $flows[0] | ForEach-Object Http     # HTTP calls of one flow
Disconnect-PPGov
```

### Step 7 – (Optional) unattended runs
1. Upload a certificate to the app (**Certificates & secrets**).
2. Register the app as a Power Platform management app:
   ```powershell
   pac admin application register --application-id <app-guid>
   ```
3. Add it as an **application user** with System Administrator in the environments whose Dataverse data you need, and grant Graph *application* permissions (`User.Read.All`, `Group.Read.All`, `AuditLog.Read.All`) with admin consent.
4. Run with `-CertificateThumbprint <thumb>` from a scheduled task. The inventory part is skipped (the Inventory API is delegated-only).

---

## 5. Alternative: the module-based script pack
Use the [`script-pack`](script-pack) where the Microsoft admin modules work (no CA block on the Azure PowerShell app). Run in **Windows PowerShell 5.1**.

1. Install the modules once per workstation with [`00-Install-Prerequisites.ps1`](script-pack/00-Install-Prerequisites.ps1) (CurrentUser scope, no local admin).
2. Monthly run with [`Run-PPGovernance.ps1`](script-pack/Run-PPGovernance.ps1). It creates `Out\<yyyy-MM>` and runs `01`→`06`; a failed step is logged and the run continues. Keep every monthly folder: the admin center usage report only holds 28 days.
   ```powershell
   .\script-pack\00-Install-Prerequisites.ps1
   .\script-pack\Run-PPGovernance.ps1 -UsageCsv .\Usage_Apps.csv, .\Usage_Flows.csv
   ```
3. Before a DLP change, run the pre-check:
   ```powershell
   .\script-pack\01-Export-PPInventory.ps1 -OutputFolder .\Out\precheck
   .\script-pack\03-Export-HttpEndpoints.ps1 -OutputFolder .\Out\precheck -ScanAllFlows
   .\script-pack\04-Export-DlpImpact.ps1   -OutputFolder .\Out\precheck -SimulateBlock 'HTTP','HTTP Webhook'
   ```

| Script | Replaces (CoE) | Output |
|---|---|---|
| [`01-Export-PPInventory.ps1`](script-pack/01-Export-PPInventory.ps1) | Core inventory sync | `Inventory_AllResources`, `ConnectorUsage`, `TopConnectors` |
| [`02-Export-PPAdminDetail.ps1`](script-pack/02-Export-PPAdminDetail.ps1) | Sync detail, highly shared apps | Environments, Apps, AppShares, Flows, Connections, CustomConnectors, Licenses |
| [`03-Export-HttpEndpoints.ps1`](script-pack/03-Export-HttpEndpoints.ps1) | Flow action details (HTTP) | HttpEndpoints, by host, DLP allow-list draft, flow definitions |
| [`04-Export-DlpImpact.ps1`](script-pack/04-Export-DlpImpact.ps1) | DLP editor / impact analysis | Policies, classification, coverage, impact (BLOCKED / MIXED) |
| [`05-Export-OrphansAndInactive.ps1`](script-pack/05-Export-OrphansAndInactive.ps1) | Orphans, inactivity | `Orphans`, `Inactive`, `Owners_Resolved`. Proposed action: notify ≥ 90 d, turn off ≥ 120 d, delete candidate ≥ 180 d |
| [`06-Export-PPAuditActivity.ps1`](script-pack/06-Export-PPAuditActivity.ps1) | Audit log sync | `Audit_PowerPlatform`, `Audit_Summary` from the Purview unified audit log |

Shared helper functions are in [`PPGov.Common.psm1`](script-pack/PPGov.Common.psm1).

## 6. Admin scripts
**Access review export** with [`Export-EnvironmentUsers.ps1`](admin-scripts/Export-EnvironmentUsers.ps1): set `-EnvIds` to the environment IDs and `-OutFile` to the CSV path.
```powershell
.\admin-scripts\Export-EnvironmentUsers.ps1 -EnvIds '<env-id-1>','<env-id-2>' -OutFile C:\temp\AllEnvironmentUsers.csv
```

**Backup retention** with [`Set-BackupRetention.ps1`](admin-scripts/Set-BackupRetention.ps1). 28 days works only on **Managed, Production-type** environments; sandboxes stay at 7 days.
```powershell
Add-PowerAppsAccount
Get-AdminPowerAppEnvironment | Select-Object DisplayName, EnvironmentName
Set-AdminPowerAppEnvironmentBackupRetentionPeriod -EnvironmentName '<Environment ID>' -NewBackupRetentionPeriodInDays 28
```
Dataverse auditing (retention, *Log access*, *Read logs*) is set in the admin center: **Environment → Settings → Audit and logs → Audit settings**.

---

## 7. Validation & testing
| # | Check | Expected |
|---|---|---|
| 1 | `run.log` and `csv\Errors.csv` after the first run | No errors, or only expected ones (for example an environment without Dataverse) |
| 2 | Environment count vs. the admin center | Same number |
| 3 | Flow count in one environment vs. Power Automate admin view | Same number |
| 4 | DLP policy count vs. **Policies → Data policies** | Same number |
| 5 | One orphaned resource | Its owner is really disabled or deleted in Entra ID |
| 6 | One flow with an HTTP action | Appears on the HTTP endpoints page with the right host |

Lab result: browser sign-in through the app worked and these APIs returned 200: environments (9), tenant settings, data policies, inventory API, apps (44), flows (220) with full definitions, connections, custom connectors, connector catalog, Advisor, Graph users with sign-in activity, and Dataverse.

## 8. Rollback
Nothing to roll back: the tool only reads. When it's retired, delete the app registration (and the application users, if you set up unattended runs).

## 9. Findings & exceptions
| # | Finding | Handling |
|---|---|---|
| F1 | **Built-in HTTP actions aren't listed** in the admin center inventory connector list, but DLP can still block them | PPGov and script `03` read the flow definition JSON to find HTTP calls; run them before any DLP change |
| F2 | Conditional Access blocked device code flow and Azure PowerShell user sign-in | Own app registration + browser sign-in; no device-code fallback |
| F3 | Az.Accounts and the PowerApps admin module ship different MSAL versions (`Method not found ... WithLogging`) | PPGov uses no modules |
| F4 | Inventory API / Resource Graph supports delegated sign-in only | Unattended (certificate) runs skip the inventory part |
| F5 | "Application user owner check skipped" warning | Grant Graph delegated `Application.Read.All` + consent, or accept the created-by rule |

**Security:** read-only delegated permissions only; the tool acts as the signed-in admin and never sees more than that person can. Tokens are held in memory and cleared at the end (`Disconnect-PPGov`). The output contains user names, URLs and configuration, so store it somewhere restricted.

## 10. Lessons learned
1. Decide **which CoE features are really used** before replacing them; most clients use three or four.
2. Own app registration first: it removes most sign-in problems in locked-down tenants.
3. Always run the **HTTP endpoint scan before DLP changes**. Inventory alone will tell you HTTP isn't used when it is.
4. Keep the tool read-only. Put remediation commands into the CSVs for an admin to run deliberately.

---

## Symptoms and error messages this guide helps with

If you searched for one of these, you're in the right place:

- **Inventory all Power Apps and Power Automate flows in a tenant**: Inventory scripts.
- **Find orphaned apps and flows when owners leave**: Orphan detection.
- **Power Platform governance without the CoE Starter Kit**: Lightweight toolkit.

## References
**Power Platform governance**
- [Microsoft Power Platform CoE Starter Kit](https://learn.microsoft.com/power-platform/guidance/coe/starter-kit)
- [Power Platform inventory](https://learn.microsoft.com/power-platform/admin/power-platform-inventory)
- [Data policies (DLP)](https://learn.microsoft.com/power-platform/admin/wp-data-loss-prevention)
- [Managed Environments overview](https://learn.microsoft.com/power-platform/admin/managed-environment-overview)
- [Power Platform Advisor](https://learn.microsoft.com/power-platform/admin/power-platform-advisor)

**APIs and authentication**
- [Power Platform API programmability and extensibility](https://learn.microsoft.com/power-platform/admin/programmability-extensibility-overview)
- [Authentication for the Power Platform API](https://learn.microsoft.com/power-platform/admin/programmability-authentication-v2)
- [Register an application with the Microsoft identity platform](https://learn.microsoft.com/entra/identity-platform/quickstart-register-app)
- [OAuth 2.0 authorization code flow (with PKCE)](https://learn.microsoft.com/entra/identity-platform/v2-oauth2-auth-code-flow)
- [Grant tenant-wide admin consent](https://learn.microsoft.com/entra/identity/enterprise-apps/grant-admin-consent)
- [Block device code flow with Conditional Access](https://learn.microsoft.com/entra/identity/conditional-access/policy-block-authentication-flows)

**PowerShell and admin tasks**
- [PowerShell support for Power Apps (admin module)](https://learn.microsoft.com/power-platform/admin/powerapps-powershell)
- [pac admin commands](https://learn.microsoft.com/power-platform/developer/cli/reference/admin)
- [Back up and restore environments](https://learn.microsoft.com/power-platform/admin/backup-restore-environments)
- [Manage Dataverse auditing](https://learn.microsoft.com/power-platform/admin/manage-dataverse-auditing)
- [View Power Platform activity in Microsoft Purview audit](https://learn.microsoft.com/power-platform/admin/activity-logging-auditing/activity-logs-power-platform-admin)
