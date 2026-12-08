# Power Platform governance without the CoE Starter Kit

> **Use this when:** an organisation needs inventory, DLP impact checks, orphaned/inactive resources, HTTP endpoint discovery and a governance dashboard for Power Platform, but doesn't want to deploy and maintain the CoE Starter Kit (or a Statement of Work still lists it and you need a supported alternative).
> **Platforms:** Power Platform admin APIs, Power Platform API (Inventory / Resource Graph), Power Automate admin API, Dataverse Web API, Microsoft Graph · Windows PowerShell 5.1 / PowerShell 7 · **Effort:** ~1 h setup, 10–30 min per run · **Risk:** Low (everything is read-only)

## Repository contents
| Path | What it is |
|---|---|
| [`ppgov/`](ppgov) | **PPGov**: the main tool. One module (`PPGov.psm1`), one runner (`Invoke-PPGovAssessment.ps1`), settings file, dashboard template, app-registration permission manifest |
| [`docs/ppgov-setup.md`](docs/ppgov-setup.md) | App registration, run options, CoE Starter Kit feature mapping, security notes, troubleshooting |
| [`script-pack/`](script-pack) | The earlier command-line pack (scripts 00–06 + `Run-PPGovernance.ps1`), using the Microsoft admin modules. Useful for one-off exports and the DLP pre-check |
| [`admin-scripts/`](admin-scripts) | Small admin tasks: export environment users for access reviews, set backup retention |
| Companion repos | [power-platform-management-app](https://github.com/kumarxanuj/power-platform-management-app) (WPF admin GUI on the same data) · [power-automate-http-connector-dlp-scan](https://github.com/kumarxanuj/power-automate-http-connector-dlp-scan) (HTTP action discovery before DLP) |

---

## 1. Overview & scope
The CoE Starter Kit is a large set of solutions, flows and Power BI reports that has to be installed, licensed and kept up to date. In this engagement the team decided not to deploy it and to cover the governance needs with:
- **native admin center features** (Managed Environments, inventory, Advisor, usage reports, tenant isolation, DLP), and
- **read-only PowerShell** that produces the reports the Starter Kit used to produce.

PPGov signs in through **its own Entra app registration** with the browser (authorization code + PKCE). That matters because the tenant blocked both **device code flow** (Conditional Access) and **Azure PowerShell sign-in with user credentials**, which broke the usual admin modules.

## 2. Review / discovery
| Question | Why |
|---|---|
| Which CoE features does the SOW or the client actually use? (inventory, DLP editor, orphan clean-up, inactivity, compliance, audit) | Map each to a native feature or a PPGov report (table in [docs/ppgov-setup.md §3](docs/ppgov-setup.md)) |
| Conditional Access on admin sign-in (device code blocked? Azure PowerShell app blocked?) | Decides the sign-in method; PPGov uses its own app |
| Number of environments, Dataverse or not | Run time; `-IncludeDataverse` needs a role in each environment |
| Where may reports be stored? | Output holds user names, URLs and configuration |
| Planned DLP changes (e.g. blocking HTTP) | Run the HTTP endpoint and DLP impact reports first |

## 3. Planning
| Decision | Choice |
|---|---|
| Main tool | PPGov (no module dependencies, no MSAL clashes, works where CA blocks the Azure PowerShell app) |
| Frequency | Monthly assessment; extra run before any DLP or tenant-setting change |
| Unattended runs | Optional: certificate on the app + Power Platform management app registration (Inventory API stays user-only) |
| Output location | Restricted SharePoint library / file share |
| CoE features not covered | Audit log sync → Microsoft Purview audit; Nurture → Managed Environment welcome content |

## 4. Deployment / configuration
1. **App registration** (once per tenant): follow [docs/ppgov-setup.md §1](docs/ppgov-setup.md). Paste [`AppRegistration.requiredResourceAccess.json`](ppgov/AppRegistration.requiredResourceAccess.json) into the manifest, grant admin consent, redirect URI `http://localhost` (public client).
2. **Settings**: put the tenant ID and client ID into [`PPGov.settings.psd1`](ppgov/PPGov.settings.psd1); optional `ReportTitle`, `OutputRoot`, `InactiveDays`, `HighlySharedUsers`.
3. **Run**:
   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
   cd C:\Tools\PPGov
   .\Invoke-PPGovAssessment.ps1                      # uses the settings file
   .\Invoke-PPGovAssessment.ps1 -Environments 'Prod' -InactiveDays 120 -IncludeDataverse
   ```
4. Open `Output\<date>\Dashboard.html` (works offline; filter, sort, export).

### Script pack (alternative, module based)
```powershell
.\script-pack\00-Install-Prerequisites.ps1                 # once
.\script-pack\Run-PPGovernance.ps1 -UsageCsv .\Usage_Apps.csv, .\Usage_Flows.csv   # monthly, into Out\yyyy-MM
# before a DLP change
.\script-pack\01-Export-PPInventory.ps1 -OutputFolder .\Out\precheck
.\script-pack\03-Export-HttpEndpoints.ps1 -OutputFolder .\Out\precheck -ScanAllFlows
.\script-pack\04-Export-DlpImpact.ps1   -OutputFolder .\Out\precheck -SimulateBlock 'HTTP','HTTP Webhook'
```
| Script | Replaces (CoE) | Output |
|---|---|---|
| 01-Export-PPInventory | Core inventory sync | Inventory_AllResources, ConnectorUsage, TopConnectors |
| 02-Export-PPAdminDetail | Sync detail, highly shared apps | Environments, Apps, AppShares, Flows, Connections, CustomConnectors, Licenses |
| 03-Export-HttpEndpoints | Flow action details (HTTP) | HttpEndpoints, by host, DLP allow-list draft, flow definitions |
| 04-Export-DlpImpact | DLP editor / impact analysis | Policies, classification, coverage, impact (BLOCKED / MIXED) |
| 05-Export-OrphansAndInactive | Orphans, inactivity | Orphans, Inactive, Owners_Resolved |
| 06-Export-PPAuditActivity | Audit log sync | Audit_PowerPlatform, summary |

## 5. Validation & testing
- First run supervised; check `run.log` and `csv\Errors.csv`.
- Spot-check three numbers against the admin center: environment count, flows in one environment, DLP policy count.
- Owner status: pick one orphaned resource and confirm the owner is disabled/deleted in Entra ID.

## 6. Rollback
Nothing to roll back: read-only. Remove the app registration when the tool is retired.

## 7. Findings & exceptions
| # | Finding | Handling |
|---|---|---|
| F1 | **Built-in HTTP actions are not listed** in the admin center inventory connector list (documented limitation), but DLP can block them | PPGov and script 03 read the flow definition JSON to find HTTP calls; run them before any DLP change |
| F2 | Conditional Access blocked device code flow and Azure PowerShell user sign-in | Own app registration + browser sign-in; no device-code fallback (a device-code session is tracked and later refreshes fail too) |
| F3 | Az.Accounts and the PowerApps admin module ship different MSAL versions ("Method not found ... WithLogging") | PPGov uses no modules; the GUI loads Az.Accounts first |
| F4 | Inventory API / Resource Graph supports delegated sign-in only | Unattended (certificate) runs skip the inventory part |
| F5 | "Application user owner check skipped" warning | Grant Graph delegated `Application.Read.All` + consent, or accept the created-by rule |

## 8. Lessons learned
1. Decide **which CoE features are really used** before replacing them; most clients use three or four.
2. Own app registration first: it removes most sign-in problems in locked-down tenants.
3. Always run the **HTTP endpoint scan before DLP changes**. Inventory alone will tell you HTTP isn't used when it is.
4. Keep the tool read-only. Put remediation commands into the CSVs for an admin to run deliberately.

## 9. Handover
App registration details, settings file, run schedule and owner, output location, first dashboard, list of CoE features and where each is now covered.
