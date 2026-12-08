<#
.SYNOPSIS
  Per-environment detail that the Inventory page does not show: share counts, owners/co-owners,
  flow state & suspension reason, connections, custom connectors (and their hosts), licences.
  Replaces CoE "Admin | Sync Template" detail flows and the Compliance (highly shared apps) report.

.OUTPUTS
  Environments.csv, Apps.csv, AppShares.csv, Flows.csv, FlowOwners.csv, Connections.csv,
  CustomConnectors.csv, Licenses.csv (optional)

.PARAMETER Environments        Optional list of environment IDs or display names. Default = all.
.PARAMETER IncludeShares       Collect per-app role assignments (slower, 1 call per app).
.PARAMETER IncludeFlowOwners   Collect per-flow owner roles (slower, 1 call per flow).
.PARAMETER IncludeLicenses     Export Power Apps / Power Automate licence assignments.

.EXAMPLE
  .\02-Export-PPAdminDetail.ps1 -OutputFolder .\Out\2026-11 -IncludeShares -IncludeFlowOwners
#>
[CmdletBinding()]
param(
    [string]$OutputFolder,
    [string[]]$Environments,
    [switch]$IncludeShares,
    [switch]$IncludeFlowOwners,
    [switch]$IncludeLicenses
)
$ErrorActionPreference = 'Stop'
Import-Module "$PSScriptRoot\PPGov.Common.psm1" -Force
$out = New-PPGovOutputFolder $OutputFolder
Connect-PPGovPowerApps

$envs = @(Get-PPGovEnvironments -Filter $Environments)
Export-PPGovCsv $envs $out 'Environments.csv' | Out-Null

$apps = New-Object System.Collections.Generic.List[object]
$shares = New-Object System.Collections.Generic.List[object]
$flows = New-Object System.Collections.Generic.List[object]
$flowOwners = New-Object System.Collections.Generic.List[object]
$conns = New-Object System.Collections.Generic.List[object]
$customs = New-Object System.Collections.Generic.List[object]

$i = 0
foreach ($e in $envs) {
    $i++
    Write-Progress -Activity 'Power Platform admin detail' -Status $e.DisplayName -PercentComplete (100 * $i / [math]::Max($envs.Count,1))
    Write-Host ("[{0}/{1}] {2}" -f $i, $envs.Count, $e.DisplayName) -ForegroundColor Cyan

    # ---- Apps ----
    try {
        foreach ($a in @(Get-AdminPowerApp -EnvironmentName $e.EnvironmentName)) {
            $connRefs = Get-PPGovProp $a 'Internal.properties.connectionReferences'
            $connList = @()
            if ($connRefs) { $connList = @($connRefs.PSObject.Properties | ForEach-Object { $_.Value.displayName }) }
            $apps.Add([pscustomobject]@{
                EnvironmentName   = $e.DisplayName
                EnvironmentId     = $e.EnvironmentName
                AppId             = $a.AppName
                DisplayName       = $a.DisplayName
                AppType           = Get-PPGovProp $a 'Internal.properties.appType'
                OwnerId           = Get-PPGovProp $a 'Owner.id'
                OwnerUPN          = Get-PPGovProp $a 'Owner.userPrincipalName'
                OwnerDisplayName  = Get-PPGovProp $a 'Owner.displayName'
                CreatedTime       = $a.CreatedTime
                LastModifiedTime  = $a.LastModifiedTime
                LastPublishTime   = Get-PPGovProp $a 'Internal.properties.lastPublishTime'
                SharedUsersCount  = Get-PPGovProp $a 'Internal.properties.sharedUsersCount'
                SharedGroupsCount = Get-PPGovProp $a 'Internal.properties.sharedGroupsCount'
                BypassConsent     = Get-PPGovProp $a 'Internal.properties.bypassConsent'
                IsSolutionAware   = [bool](Get-PPGovProp $a 'Internal.properties.solutionId')
                Connectors        = ($connList -join '; ')
            })
            if ($IncludeShares) {
                foreach ($r in @(Get-AdminPowerAppRoleAssignment -EnvironmentName $e.EnvironmentName -AppName $a.AppName -ErrorAction SilentlyContinue)) {
                    $shares.Add([pscustomobject]@{
                        EnvironmentId = $e.EnvironmentName; AppId = $a.AppName; AppName = $a.DisplayName
                        PrincipalType = $r.PrincipalType; PrincipalObjectId = $r.PrincipalObjectId
                        PrincipalDisplayName = $r.PrincipalDisplayName; PrincipalEmail = $r.PrincipalEmail; RoleType = $r.RoleType
                    })
                }
            }
        }
    } catch { Write-Warning "Apps in $($e.DisplayName): $($_.Exception.Message)" }

    # ---- Flows ----
    try {
        foreach ($f in @(Get-AdminFlow -EnvironmentName $e.EnvironmentName)) {
            $actionTypes = @()
            $ds = Get-PPGovProp $f 'Internal.properties.definitionSummary'
            if ($ds -and $ds.actions) { $actionTypes = @($ds.actions | ForEach-Object { $_.type } | Sort-Object -Unique) }
            $flows.Add([pscustomobject]@{
                EnvironmentName  = $e.DisplayName
                EnvironmentId    = $e.EnvironmentName
                FlowId           = $f.FlowName
                DisplayName      = $f.DisplayName
                Enabled          = $f.Enabled
                State            = Get-PPGovProp $f 'Internal.properties.state'
                SuspensionReason = Get-PPGovProp $f 'Internal.properties.flowSuspensionReason'
                CreatorObjectId  = Get-PPGovProp $f 'CreatedBy.userId'
                CreatedTime      = $f.CreatedTime
                LastModifiedTime = $f.LastModifiedTime
                IsSolutionAware  = [bool](Get-PPGovProp $f 'Internal.properties.workflowEntityId')
                ActionTypes      = ($actionTypes -join '; ')
                HasHttpAction    = [bool]($actionTypes | Where-Object { $_ -match '^Http' })
            })
            if ($IncludeFlowOwners) {
                foreach ($o in @(Get-AdminFlowOwnerRole -EnvironmentName $e.EnvironmentName -FlowName $f.FlowName -ErrorAction SilentlyContinue)) {
                    $flowOwners.Add([pscustomobject]@{
                        EnvironmentId = $e.EnvironmentName; FlowId = $f.FlowName; FlowName = $f.DisplayName
                        PrincipalType = $o.PrincipalType; PrincipalObjectId = $o.PrincipalObjectId; RoleType = $o.RoleType
                    })
                }
            }
        }
    } catch { Write-Warning "Flows in $($e.DisplayName): $($_.Exception.Message)" }

    # ---- Connections ----
    try {
        foreach ($c in @(Get-AdminPowerAppConnection -EnvironmentName $e.EnvironmentName)) {
            $status = @($c.Statuses | ForEach-Object { $_.status }) -join '; '
            $conns.Add([pscustomobject]@{
                EnvironmentId = $e.EnvironmentName; ConnectionId = $c.ConnectionName; DisplayName = $c.DisplayName
                ConnectorName = $c.ConnectorName; CreatedByUPN = Get-PPGovProp $c 'CreatedBy.userPrincipalName'
                CreatedTime = $c.CreatedTime; Status = $status
            })
        }
    } catch { Write-Warning "Connections in $($e.DisplayName): $($_.Exception.Message)" }

    # ---- Custom connectors (record the backend host) ----
    try {
        foreach ($cc in @(Get-AdminPowerAppConnector -EnvironmentName $e.EnvironmentName)) {
            $customs.Add([pscustomobject]@{
                EnvironmentId = $e.EnvironmentName; ConnectorId = $cc.ConnectorName; DisplayName = $cc.DisplayName
                CreatedByUPN  = Get-PPGovProp $cc 'CreatedBy.userPrincipalName'; CreatedTime = $cc.CreatedTime
                RuntimeUrl    = Get-PPGovProp $cc 'Internal.properties.primaryRuntimeUrl'
                BackendHost   = Get-PPGovProp $cc 'Internal.properties.swagger.host'
            })
        }
    } catch { Write-Warning "Custom connectors in $($e.DisplayName): $($_.Exception.Message)" }
}
Write-Progress -Activity 'Power Platform admin detail' -Completed

Export-PPGovCsv $apps $out 'Apps.csv' | Out-Null
if ($IncludeShares) { Export-PPGovCsv $shares $out 'AppShares.csv' | Out-Null }
Export-PPGovCsv $flows $out 'Flows.csv' | Out-Null
if ($IncludeFlowOwners) { Export-PPGovCsv $flowOwners $out 'FlowOwners.csv' | Out-Null }
Export-PPGovCsv $conns $out 'Connections.csv' | Out-Null
Export-PPGovCsv $customs $out 'CustomConnectors.csv' | Out-Null

if ($IncludeLicenses) {
    $lic = Join-Path $out 'Licenses.csv'
    Get-AdminPowerAppLicenses -OutputFilePath $lic
    Write-Host "  -> Licenses.csv" -ForegroundColor Green
}

# Highly shared apps (CoE Compliance process replacement)
$highlyShared = $apps | Where-Object { ([int]$_.SharedUsersCount -ge 20) -or ([int]$_.SharedGroupsCount -ge 1) }
Export-PPGovCsv $highlyShared $out 'Apps_HighlyShared.csv' | Out-Null

Write-Host "Admin detail export complete: $out" -ForegroundColor Yellow
