<#
.SYNOPSIS
  Monthly run of the Contoso Power Platform governance pack (replacement for the CoE Starter Kit sync).

.DESCRIPTION
  Creates .\Out\<yyyy-MM> and runs 01 -> 06 in order. Each step is independent; a failure is logged and the
  run continues. Keep every monthly folder - PPAC Usage only holds 28 days, so these folders ARE the history.

.EXAMPLE
  .\Run-PPGovernance.ps1
.EXAMPLE
  .\Run-PPGovernance.ps1 -UsageCsv 'C:\Exports\Usage_Apps.csv','C:\Exports\Usage_Flows.csv' -SkipAudit
#>
[CmdletBinding()]
param(
    [string]$OutputRoot = (Join-Path $PSScriptRoot 'Out'),
    [string]$TenantId,
    [string[]]$UsageCsv,
    [switch]$SkipAudit,
    [switch]$ScanAllFlows
)
$folder = Join-Path $OutputRoot (Get-Date -Format 'yyyy-MM')
New-Item -ItemType Directory -Path $folder -Force | Out-Null
Start-Transcript -Path (Join-Path $folder 'run.log') -Append | Out-Null

$steps = @(
    @{ Name = '01 Inventory (Resource Graph)'; Run = { & "$PSScriptRoot\01-Export-PPInventory.ps1" -OutputFolder $folder -TenantId $TenantId } },
    @{ Name = '02 Admin detail';               Run = { & "$PSScriptRoot\02-Export-PPAdminDetail.ps1" -OutputFolder $folder -IncludeShares -IncludeFlowOwners -IncludeLicenses } },
    @{ Name = '03 HTTP endpoints';             Run = { & "$PSScriptRoot\03-Export-HttpEndpoints.ps1" -OutputFolder $folder -SaveDefinitions -ScanAllFlows:$ScanAllFlows -IncludeDataverseScan -TenantId $TenantId } },
    @{ Name = '04 DLP impact';                 Run = { & "$PSScriptRoot\04-Export-DlpImpact.ps1" -OutputFolder $folder } },
    @{ Name = '05 Orphans and inactive';       Run = { & "$PSScriptRoot\05-Export-OrphansAndInactive.ps1" -OutputFolder $folder -UsageCsv $UsageCsv } }
)
if (-not $SkipAudit) { $steps += @{ Name = '06 Purview audit'; Run = { & "$PSScriptRoot\06-Export-PPAuditActivity.ps1" -OutputFolder $folder -Days 31 } } }

$log = foreach ($s in $steps) {
    Write-Host "`n===== $($s.Name) =====" -ForegroundColor Magenta
    $t = [Diagnostics.Stopwatch]::StartNew()
    try { & $s.Run; $status = 'OK' } catch { $status = 'FAILED: ' + $_.Exception.Message; Write-Warning $status }
    [pscustomobject]@{ Step = $s.Name; Status = $status; Minutes = [math]::Round($t.Elapsed.TotalMinutes, 1) }
}
$log | Format-Table -AutoSize
$log | Export-Csv (Join-Path $folder 'RunSummary.csv') -NoTypeInformation -Encoding UTF8
Stop-Transcript | Out-Null
Write-Host "`nAll outputs in $folder" -ForegroundColor Yellow
