<#
.SYNOPSIS
  Finds every HTTP call in cloud flows and extracts the target URL from the flow definition JSON.
  Closes the gap where PPAC Inventory does not list the built-in HTTP action (it is not a connector),
  while the DLP policy still governs "HTTP" - the cause of the earlier DLP incident.

.DESCRIPTION
  For each environment:
    1. Builds a candidate list of flows that use HTTP (Get-AdminFlowWithHttpAction + definitionSummary),
       or every flow when -ScanAllFlows is used.
    2. Retrieves each candidate's full definition (Get-AdminFlow -FlowName -> Internal.properties.definition).
    3. Walks the definition recursively (Scopes, Conditions, Switch, Apply to each, Do until) and records:
         Http           built-in HTTP action          -> inputs.uri
         HttpWebhook    built-in HTTP Webhook          -> inputs.subscribe.uri / unsubscribe.uri
         Request        "When a HTTP request is received" trigger (inbound) + its auth setting
         shared_webcontents  "HTTP with Microsoft Entra ID" connector -> request/url parameter
    4. Classifies each URL as Static or Dynamic (expression / environment variable) and extracts the host.
  Optional: -IncludeDataverseScan also reads the Dataverse 'workflow' table (clientdata JSON) for
  solution-aware flows - useful when the Flow API returns no definition.

.OUTPUTS
  HttpEndpoints.csv                 one row per HTTP action/trigger
  HttpEndpoints_ByHost.csv          hosts ranked by number of flows
  HttpEndpoints_DlpAllowListDraft.txt  draft endpoint-filtering rules for the DLP HTTP connector
  FlowDefinitions\<env>\<flow>.json (with -SaveDefinitions)

.EXAMPLE
  .\03-Export-HttpEndpoints.ps1 -OutputFolder .\Out\2026-11 -SaveDefinitions
.EXAMPLE
  .\03-Export-HttpEndpoints.ps1 -Environments 'Default-<tenantId>' -ScanAllFlows -IncludeDataverseScan
#>
[CmdletBinding()]
param(
    [string]$OutputFolder,
    [string[]]$Environments,
    [switch]$ScanAllFlows,
    [switch]$SaveDefinitions,
    [switch]$IncludeDataverseScan,
    [string]$TenantId
)
$ErrorActionPreference = 'Stop'
Import-Module "$PSScriptRoot\PPGov.Common.psm1" -Force
$out = New-PPGovOutputFolder $OutputFolder
Connect-PPGovPowerApps
if ($IncludeDataverseScan) { Connect-PPGovAz -TenantId $TenantId }

$results = New-Object System.Collections.Generic.List[object]

function Get-UriInfo {
    param([string]$Uri)
    $info = [ordered]@{ Host = ''; UriKind = 'Static'; EnvVars = '' }
    if ([string]::IsNullOrWhiteSpace($Uri)) { $info.UriKind = 'Empty'; return $info }
    if ($Uri -match '@\{|^@|parameters\(|variables\(|body\(|outputs\(|triggerBody\(') { $info.UriKind = 'Dynamic' }
    $vars = [regex]::Matches($Uri, "parameters\('([^']+)'\)") | ForEach-Object { $_.Groups[1].Value }
    $info.EnvVars = (@($vars) | Sort-Object -Unique) -join '; '
    $m = [regex]::Match($Uri, '^(?<s>https?)://(?<h>[^/\?@\{\}''"]+)', 'IgnoreCase')
    if ($m.Success) { $info.Host = ($m.Groups['s'].Value + '://' + $m.Groups['h'].Value).ToLower() }
    elseif ($info.UriKind -eq 'Dynamic') { $info.Host = '(dynamic)' }
    return $info
}

function Add-HttpRow {
    param($Ctx, [string]$Name, [string]$Path, [string]$Type, [string]$Direction, [string]$Method, [string]$Uri, [string]$Auth, [string]$Source)
    $u = Get-UriInfo $Uri
    if ($Direction -eq 'Inbound') { $u.UriKind = 'Callback'; $u.Host = '' }
    $results.Add([pscustomobject]@{
        EnvironmentName = $Ctx.EnvName;  EnvironmentId = $Ctx.EnvId
        FlowId          = $Ctx.FlowId;   FlowName      = $Ctx.FlowName
        FlowEnabled     = $Ctx.Enabled;  CreatorObjectId = $Ctx.Creator
        ActionName      = $Name;         ActionPath    = $Path
        ActionType      = $Type;         Direction     = $Direction
        Method          = $Method;       Uri           = $Uri
        Host            = $u.Host;       UriKind       = $u.UriKind
        EnvVarsReferenced = $u.EnvVars;  Authentication = $Auth
        Source          = $Source
    })
}

function Find-HttpNodes {
    # Recursively walk a flow definition (PSCustomObject from ConvertFrom-Json)
    param($Node, [string]$Path, $Ctx, [string]$Source)
    if ($null -eq $Node) { return }
    if ($Node -is [System.Collections.IEnumerable] -and $Node -isnot [string] -and $Node -isnot [System.Management.Automation.PSCustomObject]) {
        foreach ($item in $Node) { Find-HttpNodes $item $Path $Ctx $Source }
        return
    }
    if ($Node -isnot [System.Management.Automation.PSCustomObject]) { return }

    foreach ($p in $Node.PSObject.Properties) {
        $v = $p.Value
        if ($v -is [System.Management.Automation.PSCustomObject] -and $v.PSObject.Properties['type']) {
            $type   = [string]$v.type
            $inputs = $v.inputs
            $here   = if ($Path) { "$Path/$($p.Name)" } else { $p.Name }
            switch -Regex ($type) {
                '^Http$' {
                    Add-HttpRow $Ctx $p.Name $here 'HTTP (built-in)' 'Outbound' ([string]$inputs.method) ([string]$inputs.uri) ([string](Get-PPGovProp $inputs 'authentication.type')) $Source
                }
                '^HttpWebhook$' {
                    Add-HttpRow $Ctx $p.Name $here 'HTTP Webhook (subscribe)' 'Outbound' ([string](Get-PPGovProp $inputs 'subscribe.method')) ([string](Get-PPGovProp $inputs 'subscribe.uri')) ([string](Get-PPGovProp $inputs 'subscribe.authentication.type')) $Source
                    $un = [string](Get-PPGovProp $inputs 'unsubscribe.uri')
                    if ($un) { Add-HttpRow $Ctx $p.Name $here 'HTTP Webhook (unsubscribe)' 'Outbound' ([string](Get-PPGovProp $inputs 'unsubscribe.method')) $un '' $Source }
                }
                '^Request$' {
                    $auth = [string]$inputs.triggerAuthenticationType
                    if (-not $auth) { $auth = 'Anyone (no auth setting found - verify)' }
                    Add-HttpRow $Ctx $p.Name $here 'When a HTTP request is received (trigger)' 'Inbound' ([string]$inputs.method) '(generated callback URL)' $auth $Source
                }
                '^(OpenApiConnection|ApiConnection|OpenApiConnectionWebhook)$' {
                    $api = [string](Get-PPGovProp $inputs 'host.apiId') + ' ' + [string](Get-PPGovProp $inputs 'host.connectionName') + ' ' + [string](Get-PPGovProp $inputs 'host.connection.name')
                    if ($api -match 'webcontents') {
                        $params = $inputs.parameters
                        $url = ''; $method = ''
                        if ($params) {
                            $up = $params.PSObject.Properties | Where-Object { $_.Name -match 'url' } | Select-Object -First 1
                            $mp = $params.PSObject.Properties | Where-Object { $_.Name -match 'method' } | Select-Object -First 1
                            if ($up) { $url = [string]$up.Value }; if ($mp) { $method = [string]$mp.Value }
                        }
                        Add-HttpRow $Ctx $p.Name $here 'HTTP with Microsoft Entra ID (connector)' 'Outbound' $method $url 'Entra ID (connection)' $Source
                    }
                }
            }
            Find-HttpNodes $v $here $Ctx $Source      # nested actions (scope/condition/foreach/switch/until)
        } else {
            Find-HttpNodes $v $Path $Ctx $Source
        }
    }
}

function Save-Definition {
    param($Def, $Ctx)
    if (-not $SaveDefinitions -or $null -eq $Def) { return }
    $dir = Join-Path $out ("FlowDefinitions\" + ($Ctx.EnvName -replace '[\\/:*?"<>|]', '_'))
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $file = Join-Path $dir (($Ctx.FlowName -replace '[\\/:*?"<>|]', '_') + "_" + $Ctx.FlowId + '.json')
    $Def | ConvertTo-Json -Depth 100 | Set-Content -Path $file -Encoding UTF8
}

$envs = @(Get-PPGovEnvironments -Filter $Environments)
$i = 0
foreach ($e in $envs) {
    $i++
    Write-Host ("[{0}/{1}] {2}" -f $i, $envs.Count, $e.DisplayName) -ForegroundColor Cyan
    try { $allFlows = @(Get-AdminFlow -EnvironmentName $e.EnvironmentName) } catch { Write-Warning $_.Exception.Message; continue }

    # ---- candidate list ----
    $candidates = @{}
    if ($ScanAllFlows) {
        foreach ($f in $allFlows) { $candidates[$f.FlowName] = $f }
    } else {
        try {
            foreach ($h in @(Get-AdminFlowWithHttpAction -EnvironmentName $e.EnvironmentName -ErrorAction Stop)) {
                $id = if ($h -is [string]) { $h } elseif ($h.FlowName) { $h.FlowName } elseif ($h.name) { $h.name } else { [string]$h }
                $match = $allFlows | Where-Object { $_.FlowName -eq $id } | Select-Object -First 1
                if ($match) { $candidates[$id] = $match }
            }
        } catch { Write-Verbose "Get-AdminFlowWithHttpAction unavailable: $($_.Exception.Message)" }
        foreach ($f in $allFlows) {
            $ds = Get-PPGovProp $f 'Internal.properties.definitionSummary'
            $txt = if ($ds) { $ds | ConvertTo-Json -Depth 10 -Compress } else { '' }
            if ($txt -match '"type":"(Http|HttpWebhook|Request)"' -or $txt -match 'webcontents') { $candidates[$f.FlowName] = $f }
        }
    }
    Write-Host ("    {0} flows, {1} to inspect" -f $allFlows.Count, $candidates.Count)

    foreach ($f in $candidates.Values) {
        $ctx = [pscustomobject]@{ EnvName = $e.DisplayName; EnvId = $e.EnvironmentName; FlowId = $f.FlowName
                                  FlowName = $f.DisplayName; Enabled = $f.Enabled; Creator = (Get-PPGovProp $f 'CreatedBy.userId') }
        try {
            $full = Get-AdminFlow -EnvironmentName $e.EnvironmentName -FlowName $f.FlowName
            $def  = Get-PPGovProp $full 'Internal.properties.definition'
            if ($null -eq $def) {
                Add-HttpRow $ctx '(definition not returned)' '' 'UNKNOWN' '' '' '' '' 'FlowApi'
                continue
            }
            Save-Definition $def $ctx
            Find-HttpNodes $def.triggers 'triggers' $ctx 'FlowApi'
            Find-HttpNodes $def.actions  'actions'  $ctx 'FlowApi'
        } catch { Write-Warning "  $($f.DisplayName): $($_.Exception.Message)" }
    }

    # ---- optional Dataverse pass (solution-aware flows; needs System Administrator in the env) ----
    if ($IncludeDataverseScan -and $e.DataverseUrl) {
        try {
            $base  = $e.DataverseUrl.TrimEnd('/')
            $token = Get-PPGovAccessToken -ResourceUrl $base
            $hdr   = @{ Authorization = "Bearer $token"; Accept = 'application/json'; 'OData-MaxVersion' = '4.0'; 'OData-Version' = '4.0'; Prefer = 'odata.maxpagesize=200' }
            $url   = "$base/api/data/v9.2/workflows?`$select=workflowid,name,statecode,clientdata,_ownerid_value&`$filter=category eq 5"
            while ($url) {
                $page = Invoke-RestMethod -Uri $url -Headers $hdr -Method Get
                foreach ($w in $page.value) {
                    if (-not $w.clientdata -or $w.clientdata -notmatch '"type"\s*:\s*"(Http|HttpWebhook|Request)"|webcontents') { continue }
                    $cd  = $w.clientdata | ConvertFrom-Json
                    $def = Get-PPGovProp $cd 'properties.definition'
                    $ctx = [pscustomobject]@{ EnvName = $e.DisplayName; EnvId = $e.EnvironmentName; FlowId = $w.workflowid
                                              FlowName = $w.name; Enabled = ($w.statecode -eq 1); Creator = $w._ownerid_value }
                    Save-Definition $def $ctx
                    Find-HttpNodes $def.triggers 'triggers' $ctx 'Dataverse'
                    Find-HttpNodes $def.actions  'actions'  $ctx 'Dataverse'
                }
                $url = $page.'@odata.nextLink'
            }
        } catch { Write-Warning "  Dataverse scan $($e.DisplayName): $($_.Exception.Message)" }
    }
}

Export-PPGovCsv $results $out 'HttpEndpoints.csv' | Out-Null

$byHost = $results | Where-Object { $_.Direction -eq 'Outbound' } | Group-Object Host | ForEach-Object {
    [pscustomobject]@{
        Host         = $_.Name
        Flows        = @($_.Group | Select-Object -ExpandProperty FlowId -Unique).Count
        Calls        = $_.Count
        Environments = (@($_.Group | Select-Object -ExpandProperty EnvironmentName -Unique) -join '; ')
        DynamicCalls = @($_.Group | Where-Object { $_.UriKind -eq 'Dynamic' }).Count
    }
} | Sort-Object Flows -Descending
Export-PPGovCsv $byHost $out 'HttpEndpoints_ByHost.csv' | Out-Null

# Draft endpoint-filtering rules for the DLP "HTTP" connector (review before applying!)
$hosts = $byHost | Where-Object { $_.Host -and $_.Host -notmatch '^\(' } | Select-Object -ExpandProperty Host
$lines = @('# DRAFT endpoint filtering rules for the HTTP connector (DLP policy > HTTP > Configure connector > Connector endpoints)',
           '# Review with the platform team. Dynamic URLs (expressions / environment variables) are NOT evaluated by endpoint filtering.',
           '# Order  Behavior  Endpoint')
$n = 1
foreach ($h in $hosts) { $lines += ('{0,-6} Allow     {1}/*' -f $n, $h); $n++ }
$lines += ('{0,-6} Deny      *' -f $n)
$lines | Set-Content -Path (Join-Path $out 'HttpEndpoints_DlpAllowListDraft.txt') -Encoding UTF8
Write-Host '  -> HttpEndpoints_DlpAllowListDraft.txt' -ForegroundColor Green

$inboundAnon = @($results | Where-Object { $_.Direction -eq 'Inbound' -and $_.Authentication -match 'Anyone' })
if ($inboundAnon.Count) { Write-Warning ("{0} HTTP-request triggers accept anonymous calls - review HttpEndpoints.csv (Direction = Inbound)." -f $inboundAnon.Count) }
Write-Host "HTTP endpoint export complete: $out" -ForegroundColor Yellow
