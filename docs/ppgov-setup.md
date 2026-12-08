# PPGov - Power Platform governance without the CoE Starter Kit

PPGov collects the information the CoE Starter Kit used to collect, and a bit more, then writes a **self-contained HTML dashboard** plus one CSV per report. It signs in through **your own Entra app registration**, so it keeps working where Conditional Access blocks the *Microsoft Azure PowerShell* app or device code flow. It does not use the Az, Microsoft.PowerApps or Microsoft.Graph modules, which also means no MSAL DLL clashes. Everything is **read-only**.

Tested 11 Nov 2026 in the *lab test* tenant. Browser sign-in through the app worked, and these APIs returned 200: environments (9), tenant settings, data policies, inventory API, apps (44), flows (220) with full definitions, connections, custom connectors, connector catalog, Advisor, Graph users with sign-in activity, and Dataverse.

## 1. Register the app (once per tenant, about 10 minutes)

1. **Entra admin center > App registrations > New registration**
   - Name: `PP Governance Tool`
   - Supported account types: *Single tenant*
   - Redirect URI: platform **Public client/native (mobile & desktop)**, value `http://localhost`
2. **Manifest**: replace the `requiredResourceAccess` array with the one in `AppRegistration.requiredResourceAccess.json`, then click Save. Alternatively, add these delegated permissions by hand:

   | API | Delegated permissions | Used for |
   |---|---|---|
   | Power Platform API | all 38 `*.Read` scopes (at least `ResourceQuery.Resources.Read`, `Analytics.AdvisorRecommendations.Read`, `EnvironmentManagement.*.Read`) | Inventory, Advisor |
   | PowerApps Service | `User` | Environments, tenant settings, DLP, apps, connections, connectors |
   | Power Automate | `User`, `Flows.Read.All`, `Activity.Read.All` | Flows and flow definitions |
   | Dynamics CRM (Dataverse) | `user_impersonation` | Agents, desktop flows, solutions, env variables, run history |
   | Microsoft Graph | `User.Read`, `User.Read.All`, `Group.Read.All`, `Organization.Read.All`, `AuditLog.Read.All` | Owner status, makers, last sign-in, security groups |

   If **Power Platform API** is missing from "APIs my organization uses", an admin creates its service principal once. Its application ID is `8578e004-a5c6-46e7-913e-12f58912df43`.
3. **API permissions > Grant admin consent for <tenant>**
4. **Conditional Access**: if policies block unknown apps, include **PP Governance Tool** with your normal admin controls (MFA, compliant device). The tool uses the *authorization code + PKCE* browser flow, not device code.
5. Optional, for unattended runs: under **Certificates & secrets**, upload a certificate. Register the app as a Power Platform management app (PPAC > Settings > Power Platform API / management apps, or `pac admin application register`). Add it as an application user with System Administrator in the environments whose Dataverse data you want, and grant Graph *application* permissions `User.Read.All` and `Group.Read.All`. The Inventory API is user-only, so certificate runs skip it.

Note your **Directory (tenant) ID** and **Application (client) ID**.

## 2. Run

The runner needs Windows PowerShell 5.1 or PowerShell 7, with no modules to install. The signed-in user needs the **Power Platform Administrator** role (or Global Administrator / Global Reader for inventory).

```powershell
cd C:\Tools\PPGov
.\Invoke-PPGovAssessment.ps1 -TenantId <tenant-guid> -ClientId <app-guid> -IncludeDataverse -IncludeAppShares
```

A browser tab opens for sign-in, and the run continues automatically once you finish. Output goes to `Output\<date_time>\`:

- `Dashboard.html`: the CoE dashboard replacement. Open it in any browser; it needs no server or internet, and it can be filtered, sorted and exported.
- `csv\*.csv`: one file per report, which you can feed into Power BI if you want trends.
- `snapshot.json`: the raw collected data, kept for history and comparison.
- `run.log`

Useful switches: `-Environments 'Prod-Env','Testing Prod'`, `-SkipFlowDefinitions` (fast run), `-RunHistoryDays 0`, `-InactiveDays 120`, `-CertificateThumbprint <thumb>` (unattended).

Interactive use from a PowerShell prompt:

```powershell
Import-Module .\PPGov.psm1
Connect-PPGov -TenantId <tenant> -ClientId <app>
$envs  = Get-PPGovEnvironments
$flows = Get-PPGovFlows -Environment ($envs | ? DisplayName -eq 'Prod-Env')
Get-PPGovFlowDetail -Flow $flows[0] | % Http          # HTTP calls of one flow
Invoke-PPGovApi -Scope 'https://service.powerapps.com//.default' -Uri '<any admin API>' -All
```

## 3. What it covers (CoE Starter Kit mapping)

| CoE Starter Kit feature | PPGov report / dashboard page |
|---|---|
| Core inventory sync (environments, apps, flows, bots, connectors, makers) | Environments, Apps, Cloud flows, Copilot Studio agents, Power Pages sites, Desktop flows, All resources, Makers |
| Flow action details (incl. HTTP) | HTTP endpoints, HTTP hosts and allow-list draft, Cloud flows (connectors, trigger) |
| Power BI dashboard | Dashboard.html Overview (KPIs, findings, charts) plus all pages |
| DLP editor / impact analysis | Data policies, DLP impact (includes built-in HTTP, which Inventory misses) |
| Orphaned resources / set permissions | Orphaned resources (owner disabled or deleted in Entra ID, with remediation) |
| Inactivity notifications / archive | Inactive / off / suspended (with proposed action; uses Dataverse run counts when available) |
| Compliance process (highly shared) | Highly shared apps (users, groups, everyone) |
| Premium connector / licence insight | Connector usage (tier per connector) |
| Custom connectors | Custom connectors (backend URL) |
| Environment governance | Environments (Managed Env, security group, DLP coverage, capacity), Tenant settings |
| (new) Advisor | Advisor recommendations |
| (new) ALM hygiene | Solutions, Environment variables (resolves dynamic HTTP URLs), Connection references (unbound) |
| Audit log sync | Not in PPGov. Use Microsoft Purview audit (script 06 of the earlier pack, or Purview UI) |
| Nurture (welcome email, hub, surveys) | Managed Environment welcome content (native) |

## 4. Security notes

- The tool needs read-only delegated permissions only. It acts as the signed-in admin, so it never sees more than that person can.
- Tokens are held in memory only and cleared at the end of the run (`Disconnect-PPGov`). Nothing is written to disk except the report output.
- The output contains user names, URLs and configuration. Store it in a restricted location.
- Remove the test redirect URIs (`http://localhost:4411/ppgov-test`, `https://admin.powerplatform.microsoft.com/ppgov-test`) from the lab test app when testing is finished. The organisation's app only needs `http://localhost`.
