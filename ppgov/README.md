# Power Platform Governance Toolkit (PPGov)

Read-only PowerShell toolkit that collects Power Platform governance and inventory data and writes an HTML dashboard plus CSV reports.

Full instructions: [docs/ppgov-setup.md](../docs/ppgov-setup.md)

## Quick start

1. Create the app registration and grant admin consent (guide, section 5).
2. Download the `ppgov` folder (right-click each file > Properties > Unblock if Windows blocks it), e.g. to `C:\Tools\PPGov`.
3. Edit `PPGov.settings.psd1` and set:

   ```powershell
   TenantId = '<Directory (tenant) ID>'
   ClientId = '<Application (client) ID>'
   ```

4. Run:

   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
   cd C:\Tools\PPGov
   .\Invoke-PPGovAssessment.ps1
   ```

5. Sign in in the browser tab that opens. The dashboard opens when the run is finished.

Output: `Output\<yyyy-MM-dd_HHmm>\Dashboard.html`, `csv\*.csv`, `snapshot.json`, `run.log`

## Files

| File | Purpose |
|---|---|
| Invoke-PPGovAssessment.ps1 | Script to run |
| PPGov.psm1 | Module (sign-in, collection, reports) |
| PPGov.settings.psd1 | Tenant ID, client ID, dashboard title, thresholds |
| Dashboard.template.html | Dashboard layout |
| AppRegistration.requiredResourceAccess.json | API permissions for the app manifest |

## Common changes

| Change | Where |
|---|---|
| Dashboard title | `ReportTitle` in PPGov.settings.psd1 |
| Output folder | `OutputRoot` in PPGov.settings.psd1 |
| Thresholds | `InactiveDays`, `HighlySharedUsers` in PPGov.settings.psd1 |
| Colours, page names | Dashboard.template.html (`:root{`, `const PAGES`) |

Any setting can be overridden for one run, e.g. `.\Invoke-PPGovAssessment.ps1 -Environments 'Prod' -InactiveDays 120`.
See `Get-Help .\Invoke-PPGovAssessment.ps1 -Full` for all parameters.

## Known warning

`WARNING: Application user owner check skipped (Graph Application.Read.All not granted). Using the created-by rule instead.`

Grant Microsoft Graph delegated `Application.Read.All` to the app and admin consent to remove it. The run is complete either way. See section 11 of the guide.
