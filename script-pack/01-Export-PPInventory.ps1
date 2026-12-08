<#
.SYNOPSIS
  Tenant-wide Power Platform inventory from the PowerPlatformResources table (Azure Resource Graph).
  Replaces CoE "Admin | Sync Template" inventory flows.

.DESCRIPTION
  Same data source as PPAC > Manage > Inventory, but scriptable, paged past the 1,000-row grid limit, and
  kept as monthly snapshots. Produces:
    Inventory_AllResources.csv        one row per app / flow / agent / site / environment / connector
    Inventory_ConnectorUsage.csv      one row per resource x connector (powerPlatformConnectors exploded)
    Inventory_SummaryByType.csv       counts by resource type and environment
    Inventory_TopConnectors.csv       connectors ranked by number of resources using them

  NOTE: built-in actions (HTTP, Control, Data operations) are NOT in powerPlatformConnectors by design.
        Use 03-Export-HttpEndpoints.ps1 for HTTP URLs.

.PARAMETER OutputFolder  Folder for CSVs (created if missing).
.PARAMETER TenantId      Optional. Entra tenant ID for sign-in.

.EXAMPLE
  .\01-Export-PPInventory.ps1 -OutputFolder .\Out\2026-11
#>
[CmdletBinding()]
param(
    [string]$OutputFolder,
    [string]$TenantId
)
$ErrorActionPreference = 'Stop'
Import-Module "$PSScriptRoot\PPGov.Common.psm1" -Force
Import-Module Az.ResourceGraph -ErrorAction Stop
$out = New-PPGovOutputFolder $OutputFolder
Connect-PPGovAz -TenantId $TenantId

function Invoke-PPGovGraphQuery {
    param([string]$Query)
    $all = New-Object System.Collections.Generic.List[object]
    $skip = $null
    do {
        $params = @{ Query = $Query; First = 1000; UseTenantScope = $true }
        if ($skip) { $params.SkipToken = $skip }
        $res = Search-AzGraph @params
        $rows = if ($res.PSObject.Properties['Data']) { $res.Data } else { $res }
        foreach ($r in $rows) { $all.Add($r) }
        $skip = if ($res.PSObject.Properties['SkipToken']) { $res.SkipToken } else { $null }
        Write-Verbose ("  fetched {0} rows" -f $all.Count)
    } while ($skip)
    return $all
}

Write-Host 'Querying PowerPlatformResources (all resources)...' -ForegroundColor Cyan
$qAll = @'
PowerPlatformResources
| extend p = parse_json(properties)
| project
    resourceId      = name,
    resourceType    = type,
    displayName     = tostring(p.displayName),
    subType         = tostring(p.subType),
    environmentId   = tostring(p.environmentId),
    location,
    ownerId         = tostring(p.ownerId),
    createdBy       = tostring(p.createdBy),
    createdAt       = todatetime(p.createdAt),
    lastModifiedAt  = todatetime(p.lastModifiedAt),
    lastModifiedBy  = tostring(p.lastModifiedBy),
    isQuarantined   = tobool(p.isQuarantined),
    trigger         = tostring(p.trigger),
    triggerOperation= tostring(p.triggerOperation),
    workflowEntityId= tostring(p.workflowEntityId),
    connectorCount  = array_length(p.powerPlatformConnectors),
    connectors      = tostring(p.powerPlatformConnectors),
    environmentType = tostring(p.environmentType),
    isManagedEnv    = tobool(p.isManaged),
    environmentGroup= tostring(p.environmentGroup),
    connectorTier   = tostring(p.tier),
    connectorPublisher = tostring(p.publisher),
    connectorDeprecated = tobool(p.isDeprecated),
    siteUrl         = tostring(p.siteUrl),
    anonymousAccess = tobool(p.anonymousAccessAllowed)
'@
$all = Invoke-PPGovGraphQuery $qAll

# connectors column: replace raw JSON blob with a readable list
$allOut = foreach ($r in $all) {
    $ids = ''
    if ($r.connectors) {
        try { $ids = ((($r.connectors | ConvertFrom-Json) | ForEach-Object { $_.connectorId }) -join '; ') } catch { $ids = $r.connectors }
    }
    $r | Select-Object * -ExcludeProperty connectors | Add-Member -NotePropertyName connectorIds -NotePropertyValue $ids -PassThru
}
Export-PPGovCsv $allOut $out 'Inventory_AllResources.csv' | Out-Null

Write-Host 'Querying connector usage per resource...' -ForegroundColor Cyan
$qConn = @'
PowerPlatformResources
| where type in ("microsoft.powerapps/canvasapps","microsoft.powerapps/modeldrivenapps","microsoft.powerapps/apps",
                 "microsoft.powerautomate/cloudflows","microsoft.powerautomate/agentflows","microsoft.powerautomate/m365agentflows",
                 "microsoft.copilotstudio/agents")
| extend p = parse_json(properties)
| mv-expand c = p.powerPlatformConnectors
| extend connectorId = tostring(c.connectorId)
| where isnotempty(connectorId)
| extend ops = c.operations
| project resourceId = name, resourceType = type, displayName = tostring(p.displayName),
          environmentId = tostring(p.environmentId), ownerId = tostring(p.ownerId),
          connectorId, operations = tostring(ops)
'@
$conn = Invoke-PPGovGraphQuery $qConn
$connOut = foreach ($r in $conn) {
    $opsTxt = ''
    if ($r.operations) { try { $opsTxt = ((($r.operations | ConvertFrom-Json) | ForEach-Object { $_.operationId }) -join '; ') } catch { $opsTxt = $r.operations } }
    [pscustomobject]@{
        resourceId = $r.resourceId; resourceType = $r.resourceType; displayName = $r.displayName
        environmentId = $r.environmentId; ownerId = $r.ownerId; connectorId = $r.connectorId; operations = $opsTxt
    }
}
Export-PPGovCsv $connOut $out 'Inventory_ConnectorUsage.csv' | Out-Null

$summary = $allOut | Group-Object resourceType, environmentId | ForEach-Object {
    [pscustomobject]@{ resourceType = $_.Group[0].resourceType; environmentId = $_.Group[0].environmentId; count = $_.Count }
} | Sort-Object resourceType, count -Descending
Export-PPGovCsv $summary $out 'Inventory_SummaryByType.csv' | Out-Null

$top = $connOut | Group-Object connectorId | ForEach-Object {
    [pscustomobject]@{ connectorId = $_.Name; resources = @($_.Group | Select-Object -ExpandProperty resourceId -Unique).Count }
} | Sort-Object resources -Descending
Export-PPGovCsv $top $out 'Inventory_TopConnectors.csv' | Out-Null

Write-Host "Inventory export complete: $out" -ForegroundColor Yellow
