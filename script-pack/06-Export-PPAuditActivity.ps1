<#
.SYNOPSIS
  Power Platform activity from the Microsoft Purview unified audit log. Replaces CoE "Audit Log sync".

.DESCRIPTION
  Exports create / edit / publish / share / delete / launch events for Power Apps and Power Automate,
  plus Power Platform admin activity (environment, data policy and tenant setting changes).
  Record types that are not valid in your tenant are skipped with a warning.

.OUTPUTS  Audit_PowerPlatform.csv, Audit_Summary.csv

.EXAMPLE
  .\06-Export-PPAuditActivity.ps1 -OutputFolder .\Out\2026-11 -Days 30
#>
[CmdletBinding()]
param(
    [string]$OutputFolder,
    [int]$Days = 30,
    [string[]]$RecordTypes = @('PowerAppsApp', 'MicrosoftFlow', 'PowerPlatformAdminActivity', 'PowerPlatformAdministratorActivity'),
    [string]$UserPrincipalName
)
$ErrorActionPreference = 'Stop'
Import-Module "$PSScriptRoot\PPGov.Common.psm1" -Force
$out = New-PPGovOutputFolder $OutputFolder

Import-Module ExchangeOnlineManagement -ErrorAction Stop
if (-not (Get-ConnectionInformation -ErrorAction SilentlyContinue)) {
    if ($UserPrincipalName) { Connect-ExchangeOnline -UserPrincipalName $UserPrincipalName -ShowBanner:$false }
    else { Connect-ExchangeOnline -ShowBanner:$false }
}

$end = (Get-Date).ToUniversalTime(); $start = $end.AddDays(-$Days)
$rows = New-Object System.Collections.Generic.List[object]

foreach ($rt in $RecordTypes) {
    Write-Host "Searching $rt ($Days days)..." -ForegroundColor Cyan
    $session = "PPGov-$rt-" + [guid]::NewGuid()
    $count = 0
    try {
        do {
            $batch = @(Search-UnifiedAuditLog -StartDate $start -EndDate $end -RecordType $rt -SessionId $session -SessionCommand ReturnLargeSet -ResultSize 5000 -ErrorAction Stop)
            foreach ($b in $batch) {
                $d = $null; try { $d = $b.AuditData | ConvertFrom-Json } catch { }
                $rows.Add([pscustomobject]@{
                    CreationDate = $b.CreationDate; RecordType = $b.RecordType; Operation = $b.Operations; UserId = $b.UserIds
                    EnvironmentName = Get-PPGovProp $d 'EnvironmentName'
                    ItemId    = (@((Get-PPGovProp $d 'AppName'), (Get-PPGovProp $d 'FlowConnectorNames'), (Get-PPGovProp $d 'ObjectId')) | Where-Object { $_ } | Select-Object -First 1)
                    ItemName  = (@((Get-PPGovProp $d 'AdditionalInfo'), (Get-PPGovProp $d 'FlowDetailsUrl'), (Get-PPGovProp $d 'ObjectDisplayName')) | Where-Object { $_ } | Select-Object -First 1)
                    ClientIP  = Get-PPGovProp $d 'ClientIP'
                    AuditData = $b.AuditData
                })
            }
            $count += $batch.Count
        } while ($batch.Count -eq 5000 -and $count -lt 50000)
        Write-Host "  $count events"
    } catch { Write-Warning "  $rt skipped: $($_.Exception.Message)" }
}

$rows = $rows | Sort-Object CreationDate
Export-PPGovCsv $rows $out 'Audit_PowerPlatform.csv' | Out-Null
$sum = $rows | Group-Object RecordType, Operation | ForEach-Object {
    [pscustomobject]@{ RecordType = $_.Group[0].RecordType; Operation = $_.Group[0].Operation; Events = $_.Count
                       DistinctUsers = @($_.Group | Select-Object -ExpandProperty UserId -Unique).Count }
} | Sort-Object Events -Descending
Export-PPGovCsv $sum $out 'Audit_Summary.csv' | Out-Null
Write-Host "Audit export complete: $out" -ForegroundColor Yellow
