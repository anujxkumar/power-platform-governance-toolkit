<#
.SYNOPSIS
  Installs / updates the PowerShell modules used by the Contoso Power Platform governance script pack.

.NOTES
  Run in Windows PowerShell 5.1 (recommended - the Power Apps admin module is built for 5.1).
  Run once per admin workstation. CurrentUser scope, no local admin needed.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$modules = @(
    @{ Name = 'Microsoft.PowerApps.Administration.PowerShell'; Why = 'Environments, apps, flows, owners, shares, DLP, flow definitions' },
    @{ Name = 'Microsoft.PowerApps.PowerShell';                Why = 'Maker cmdlets used by the admin module' },
    @{ Name = 'Az.Accounts';                                   Why = 'Sign-in and tokens (Resource Graph, Dataverse fallback)' },
    @{ Name = 'Az.ResourceGraph';                              Why = 'PowerPlatformResources inventory table (Search-AzGraph)' },
    @{ Name = 'Microsoft.Graph.Authentication';                Why = 'Graph sign-in' },
    @{ Name = 'Microsoft.Graph.Users';                         Why = 'Resolve owners, detect disabled/deleted owners (orphans)' },
    @{ Name = 'ExchangeOnlineManagement';                      Why = 'Search-UnifiedAuditLog (Purview audit)' }
)

if (-not (Get-PSRepository -Name PSGallery -ErrorAction SilentlyContinue)) {
    Register-PSRepository -Default
}
Set-PSRepository -Name PSGallery -InstallationPolicy Trusted

foreach ($m in $modules) {
    $installed = Get-Module -ListAvailable -Name $m.Name | Sort-Object Version -Descending | Select-Object -First 1
    if ($installed) {
        Write-Host ("[update ] {0} {1}  - {2}" -f $m.Name, $installed.Version, $m.Why) -ForegroundColor Cyan
        try { Update-Module -Name $m.Name -Scope CurrentUser -ErrorAction Stop } catch { Write-Warning "Update skipped for $($m.Name): $($_.Exception.Message)" }
    } else {
        Write-Host ("[install] {0}  - {1}" -f $m.Name, $m.Why) -ForegroundColor Green
        Install-Module -Name $m.Name -Scope CurrentUser -AllowClobber -Force
    }
}

Write-Host "`nDone. Required roles for the account running the pack:" -ForegroundColor Yellow
Write-Host "  - Power Platform Administrator (or Global Admin) : scripts 01-05"
Write-Host "  - System Administrator in Dataverse environments : only for the Dataverse fallback in script 03"
Write-Host "  - Graph User.Read.All (delegated consent)         : script 05"
Write-Host "  - Purview 'Audit Logs' / View-Only Audit Logs    : script 06"
