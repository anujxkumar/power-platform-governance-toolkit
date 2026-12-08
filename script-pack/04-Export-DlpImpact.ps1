<#
.SYNOPSIS
  DLP (data policy) documentation and impact analysis. Replaces the CoE "DLP Editor / DLP impact analysis".

.DESCRIPTION
  1. Exports every data policy, its environment scope and the classification of every connector
     (Business = Confidential, Non-business = General, Blocked).
  2. Shows which environments have no policy, or more than one.
  3. Cross-references actual usage - connectors from 01 (Inventory_ConnectorUsage.csv) PLUS built-in HTTP
     calls from 03 (HttpEndpoints.csv) - against each policy in scope, and flags resources that would be:
        BLOCKED      uses a connector in the Blocked group
        MIXED        uses Business and Non-business connectors together (flow is suspended / app blocked)
  4. -SimulateBlock lets you test a change BEFORE you make it (e.g. -SimulateBlock 'HTTP','shared_dropbox').

  Run 01 and 03 first, into the same -OutputFolder.

.EXAMPLE
  .\04-Export-DlpImpact.ps1 -OutputFolder .\Out\2026-11
.EXAMPLE
  .\04-Export-DlpImpact.ps1 -OutputFolder .\Out\2026-11 -SimulateBlock 'HTTP','HTTP Webhook'
#>
[CmdletBinding()]
param(
    [string]$OutputFolder,
    [string[]]$SimulateBlock
)
$ErrorActionPreference = 'Stop'
Import-Module "$PSScriptRoot\PPGov.Common.psm1" -Force
$out = New-PPGovOutputFolder $OutputFolder
Connect-PPGovPowerApps

function Get-ShortId([string]$id) { if (-not $id) { return '' }; return ($id -split '/')[-1].ToLower() }
$classMap = @{ 'Confidential' = 'Business'; 'General' = 'Non-business'; 'Blocked' = 'Blocked' }

# ---------- 1. Policies ----------
$raw = Get-DlpPolicy
$policies = if ($raw.PSObject.Properties['value']) { @($raw.value) } else { @($raw) }
Write-Host ("{0} data policies found" -f $policies.Count) -ForegroundColor Cyan

$polRows = @(); $matrix = @()
foreach ($p in $policies) {
    $envList = @($p.environments | ForEach-Object { $_.name })
    $polRows += [pscustomobject]@{
        PolicyId = $p.name; DisplayName = $p.displayName; Scope = $p.environmentType
        Environments = ($envList -join '; '); DefaultClassification = $classMap[[string]$p.defaultConnectorsClassification]
        CreatedBy = Get-PPGovProp $p 'createdBy.displayName'; LastModified = $p.lastModifiedTime
    }
    foreach ($g in $p.connectorGroups) {
        foreach ($c in $g.connectors) {
            $matrix += [pscustomobject]@{
                PolicyId = $p.name; PolicyName = $p.displayName; ConnectorId = Get-ShortId $c.id
                ConnectorName = $c.name; Classification = $classMap[[string]$g.classification]
            }
        }
    }
}
Export-PPGovCsv $polRows $out 'Dlp_Policies.csv' | Out-Null
Export-PPGovCsv $matrix  $out 'Dlp_ConnectorClassification.csv' | Out-Null

# ---------- 2. Environment coverage ----------
$envs = @(Get-PPGovEnvironments)
function Get-PoliciesForEnv($envId) {
    $policies | Where-Object {
        $ids = @($_.environments | ForEach-Object { $_.name })
        switch ($_.environmentType) {
            'AllEnvironments'    { $true }
            'ExceptEnvironments' { $ids -notcontains $envId }
            'OnlyEnvironments'   { $ids -contains $envId }
            default              { $false }
        }
    }
}
$coverage = foreach ($e in $envs) {
    $ps = @(Get-PoliciesForEnv $e.EnvironmentName)
    [pscustomobject]@{ Environment = $e.DisplayName; EnvironmentId = $e.EnvironmentName; IsManaged = $e.IsManaged
                       PolicyCount = $ps.Count; Policies = (@($ps | ForEach-Object { $_.displayName }) -join '; ')
                       Finding = if ($ps.Count -eq 0) { 'NO DATA POLICY' } else { '' } }
}
Export-PPGovCsv $coverage $out 'Dlp_EnvironmentCoverage.csv' | Out-Null

# ---------- 3. Usage (connectors + built-in HTTP) ----------
$usage = New-Object System.Collections.Generic.List[object]
$connFile = Join-Path $out 'Inventory_ConnectorUsage.csv'
$httpFile = Join-Path $out 'HttpEndpoints.csv'
if (Test-Path $connFile) {
    foreach ($r in (Import-Csv $connFile)) {
        $usage.Add([pscustomobject]@{ EnvironmentId = $r.environmentId; ResourceId = $r.resourceId; ResourceName = $r.displayName
                                      ResourceType = $r.resourceType; ConnectorKey = (Get-ShortId $r.connectorId); ConnectorLabel = $r.connectorId })
    }
} else { Write-Warning "Inventory_ConnectorUsage.csv not found - run 01 first. Only HTTP usage will be analysed." }

# built-in HTTP types are governed in DLP under these display names
$httpLabel = @{ 'HTTP (built-in)' = 'HTTP'; 'HTTP Webhook (subscribe)' = 'HTTP Webhook'; 'HTTP Webhook (unsubscribe)' = 'HTTP Webhook'
                'When a HTTP request is received (trigger)' = 'When a HTTP request is received'
                'HTTP with Microsoft Entra ID (connector)' = 'HTTP with Microsoft Entra ID' }
if (Test-Path $httpFile) {
    foreach ($r in (Import-Csv $httpFile | Where-Object { $httpLabel.ContainsKey($_.ActionType) })) {
        $usage.Add([pscustomobject]@{ EnvironmentId = $r.EnvironmentId; ResourceId = $r.FlowId; ResourceName = $r.FlowName
                                      ResourceType = 'microsoft.powerautomate/cloudflows'; ConnectorKey = ''; ConnectorLabel = $httpLabel[$r.ActionType] })
    }
} else { Write-Warning "HttpEndpoints.csv not found - run 03 first, otherwise built-in HTTP usage is invisible (the original incident)." }

# ---------- 4. Impact per resource x policy ----------
$sim = @($SimulateBlock | ForEach-Object { $_.ToLower() })
$impact = New-Object System.Collections.Generic.List[object]
foreach ($grp in ($usage | Group-Object EnvironmentId, ResourceId)) {
    $first = $grp.Group[0]
    foreach ($p in @(Get-PoliciesForEnv $first.EnvironmentId)) {
        $rows = $matrix | Where-Object { $_.PolicyId -eq $p.name }
        $classes = @{}
        foreach ($u in $grp.Group) {
            $hit = $null
            if ($u.ConnectorKey) { $hit = $rows | Where-Object { $_.ConnectorId -eq $u.ConnectorKey } | Select-Object -First 1 }
            if (-not $hit)      { $hit = $rows | Where-Object { $_.ConnectorName -eq $u.ConnectorLabel } | Select-Object -First 1 }
            $cls = if ($hit) { $hit.Classification } else { $classMap[[string]$p.defaultConnectorsClassification] }
            if ($sim -contains ([string]$u.ConnectorKey).ToLower() -or $sim -contains ([string]$u.ConnectorLabel).ToLower()) { $cls = 'Blocked (simulated)' }
            $classes[$u.ConnectorLabel] = $cls
        }
        $blocked = @($classes.GetEnumerator() | Where-Object { $_.Value -like 'Blocked*' } | ForEach-Object { $_.Key })
        $biz     = @($classes.GetEnumerator() | Where-Object { $_.Value -eq 'Business' } | ForEach-Object { $_.Key })
        $nonbiz  = @($classes.GetEnumerator() | Where-Object { $_.Value -eq 'Non-business' } | ForEach-Object { $_.Key })
        $status = if ($blocked.Count) { 'BLOCKED' } elseif ($biz.Count -and $nonbiz.Count) { 'MIXED' } else { 'OK' }
        if ($status -ne 'OK') {
            $impact.Add([pscustomobject]@{
                Status = $status; Policy = $p.displayName; EnvironmentId = $first.EnvironmentId
                ResourceType = $first.ResourceType; ResourceId = $first.ResourceId; ResourceName = $first.ResourceName
                BlockedConnectors = ($blocked -join '; '); BusinessConnectors = ($biz -join '; '); NonBusinessConnectors = ($nonbiz -join '; ')
            })
        }
    }
}
Export-PPGovCsv $impact $out 'Dlp_Impact.csv' | Out-Null
Write-Host ("DLP impact: {0} BLOCKED, {1} MIXED" -f @($impact | Where-Object Status -eq 'BLOCKED').Count, @($impact | Where-Object Status -eq 'MIXED').Count) -ForegroundColor Yellow
