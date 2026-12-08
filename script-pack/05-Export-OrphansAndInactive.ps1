<#
.SYNOPSIS
  Orphaned and inactive resources. Replaces CoE "Set app/flow permissions" orphan views and the
  "Inactivity notifications / Archive and clean up" processes.

.DESCRIPTION
  Inputs (same -OutputFolder): Inventory_AllResources.csv (01). Optional: FlowOwners.csv and AppShares.csv (02),
  and one or more CSV exports from PPAC > Manage > Usage (-UsageCsv) to confirm real usage in the last 28 days.

  Orphan  = owner object ID is deleted or disabled in Entra ID.
            For flows, co-owners from FlowOwners.csv are checked - if an active co-owner exists the flow is
            flagged 'Owner gone - co-owner active' rather than orphaned.
  Inactive = not modified for -InactiveDays AND not present in the Usage export (when supplied).
  ProposedAction follows the draft policy: Notify owner (>= 90 d), Quarantine/Turn off (>= 120 d), Delete candidate (>= 180 d).

.OUTPUTS  Orphans.csv, Inactive.csv, Owners_Resolved.csv

.EXAMPLE
  .\05-Export-OrphansAndInactive.ps1 -OutputFolder .\Out\2026-11 -UsageCsv .\Usage_PowerApps.csv, .\Usage_PowerAutomate.csv
#>
[CmdletBinding()]
param(
    [string]$OutputFolder,
    [int]$InactiveDays = 90,
    [string[]]$UsageCsv
)
$ErrorActionPreference = 'Stop'
Import-Module "$PSScriptRoot\PPGov.Common.psm1" -Force
$out = New-PPGovOutputFolder $OutputFolder

$invFile = Join-Path $out 'Inventory_AllResources.csv'
if (-not (Test-Path $invFile)) { throw "Inventory_AllResources.csv not found in $out - run 01 first." }
$resTypes = 'microsoft.powerapps/canvasapps','microsoft.powerapps/modeldrivenapps','microsoft.powerapps/codeapps','microsoft.powerapps/apps',
            'microsoft.powerautomate/cloudflows','microsoft.powerautomate/agentflows','microsoft.copilotstudio/agents','microsoft.powerpages/sites'
$inv = @(Import-Csv $invFile | Where-Object { $resTypes -contains $_.resourceType })

# ---------- resolve owners in Entra ID ----------
Import-Module Microsoft.Graph.Users -ErrorAction Stop
if (-not (Get-MgContext)) { Connect-MgGraph -Scopes 'User.Read.All' -NoWelcome | Out-Null }

$ownerIds = @($inv | ForEach-Object { $_.ownerId; $_.createdBy } | Where-Object { $_ -match '^[0-9a-fA-F-]{36}$' } | Sort-Object -Unique)
$flowOwnersFile = Join-Path $out 'FlowOwners.csv'
$flowOwners = @(); if (Test-Path $flowOwnersFile) { $flowOwners = @(Import-Csv $flowOwnersFile) }
$ownerIds = @($ownerIds + @($flowOwners | Where-Object { $_.PrincipalType -eq 'User' } | ForEach-Object { $_.PrincipalObjectId }) | Sort-Object -Unique)

Write-Host ("Resolving {0} owner IDs in Entra ID..." -f $ownerIds.Count) -ForegroundColor Cyan
$owners = @{}
foreach ($id in $ownerIds) {
    try {
        $u = Get-MgUser -UserId $id -Property 'id,displayName,userPrincipalName,accountEnabled,department' -ErrorAction Stop
        $owners[$id] = [pscustomobject]@{ ObjectId = $id; UPN = $u.UserPrincipalName; DisplayName = $u.DisplayName
                                          Department = $u.Department; Status = if ($u.AccountEnabled) { 'Active' } else { 'Disabled' } }
    } catch {
        $owners[$id] = [pscustomobject]@{ ObjectId = $id; UPN = ''; DisplayName = ''; Department = ''; Status = 'Deleted/NotFound' }
    }
}
Export-PPGovCsv @($owners.Values) $out 'Owners_Resolved.csv' | Out-Null

# ---------- orphans ----------
$orphans = foreach ($r in $inv) {
    $oid = if ($r.ownerId) { $r.ownerId } else { $r.createdBy }
    if (-not $oid -or -not $owners.ContainsKey($oid)) { continue }
    $o = $owners[$oid]
    if ($o.Status -eq 'Active') { continue }
    $finding = 'Orphaned'
    if ($r.resourceType -like 'microsoft.powerautomate/*' -and $flowOwners.Count) {
        $co = @($flowOwners | Where-Object { $_.FlowId -eq $r.resourceId -and $_.PrincipalObjectId -ne $oid })
        $activeCo = @($co | Where-Object { $_.PrincipalType -ne 'User' -or ($owners.ContainsKey($_.PrincipalObjectId) -and $owners[$_.PrincipalObjectId].Status -eq 'Active') })
        if ($activeCo.Count) { $finding = 'Owner gone - co-owner active' }
    }
    [pscustomobject]@{
        Finding = $finding; ResourceType = $r.resourceType; ResourceId = $r.resourceId; DisplayName = $r.displayName
        EnvironmentId = $r.environmentId; OwnerObjectId = $oid; OwnerStatus = $o.Status; OwnerUPN = $o.UPN
        LastModifiedAt = $r.lastModifiedAt
        Remediation = if ($r.resourceType -like 'microsoft.powerapps/*') { 'Set-AdminPowerAppOwner -AppName <id> -AppOwner <newOwnerObjectId> -EnvironmentName <env>' }
                      elseif ($r.resourceType -like 'microsoft.powerautomate/*') { 'Set-AdminFlowOwnerRole -EnvironmentName <env> -FlowName <id> -PrincipalType User -PrincipalObjectId <newOwner> -RoleName CanEdit' }
                      else { 'Reassign in PPAC / maker portal' }
    }
}
Export-PPGovCsv $orphans $out 'Orphans.csv' | Out-Null

# ---------- inactivity ----------
$used = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($f in @($UsageCsv)) {
    if (-not $f) { continue }
    if (-not (Test-Path $f)) { Write-Warning "Usage CSV not found: $f"; continue }
    foreach ($row in (Import-Csv $f)) { foreach ($pr in $row.PSObject.Properties) { if ($pr.Value) { [void]$used.Add(([string]$pr.Value).Trim()) } } }
}
$now = Get-Date
$inactive = foreach ($r in $inv) {
    if (-not $r.lastModifiedAt) { continue }
    $age = [int]($now - [datetime]$r.lastModifiedAt).TotalDays
    if ($age -lt $InactiveDays) { continue }
    $inUsage = $used.Count -gt 0 -and ($used.Contains($r.resourceId) -or $used.Contains($r.displayName))
    if ($inUsage) { continue }
    $oid = if ($r.ownerId) { $r.ownerId } else { $r.createdBy }
    [pscustomobject]@{
        ResourceType = $r.resourceType; ResourceId = $r.resourceId; DisplayName = $r.displayName; EnvironmentId = $r.environmentId
        OwnerUPN = if ($owners.ContainsKey($oid)) { $owners[$oid].UPN } else { '' }
        LastModifiedAt = $r.lastModifiedAt; DaysSinceModified = $age
        UsageChecked = ($used.Count -gt 0)
        ProposedAction = if ($age -ge 180) { 'Delete candidate (after owner sign-off)' } elseif ($age -ge 120) { 'Quarantine / turn off' } else { 'Notify owner' }
    }
}
Export-PPGovCsv ($inactive | Sort-Object DaysSinceModified -Descending) $out 'Inactive.csv' | Out-Null
if ($used.Count -eq 0) { Write-Warning 'No -UsageCsv supplied: inactivity is based on last-modified date only. Export PPAC > Manage > Usage and re-run for accuracy.' }
Write-Host "Orphan / inactivity export complete: $out" -ForegroundColor Yellow
