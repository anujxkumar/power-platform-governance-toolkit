<#
.SYNOPSIS
    Runs the Power Platform governance assessment and writes the dashboard and CSV reports.

.DESCRIPTION
    Signs in through the PPGov app registration and collects (read-only):
      - environments, capacity, Managed Environment, security group, CMK and backup settings
      - tenant settings, data policies (DLP) and Advisor recommendations
      - tenant inventory: apps, flows, agents, Power Pages sites
      - apps and app sharing, cloud flows with their definitions (connectors, triggers, HTTP calls)
      - connections, custom connectors and the connector catalog
      - Dataverse (optional): agents, desktop flows, solutions, environment variables,
        connection references, users and roles, application users, teams, audit settings, run history
      - Entra ID: owner status, last sign-in, security group names

    Default values come from PPGov.settings.psd1 in the same folder. Any parameter passed on the
    command line overrides the value in the settings file.

    Output folder (Output\yyyy-MM-dd_HHmm):
      Dashboard.html, csv\*.csv, snapshot.json, run.log

.PARAMETER TenantId
    Entra ID tenant ID (or the tenant's primary domain name).

.PARAMETER ClientId
    Application (client) ID of the PPGov app registration.

.PARAMETER CertificateThumbprint
    Run app-only with the app's certificate (for scheduled runs). The inventory API is skipped in this mode.

.PARAMETER Environments
    Only collect these environments (environment IDs or display names).

.PARAMETER ReportTitle
    Title shown on the dashboard.

.PARAMETER SettingsFile
    Settings file to use. Default: PPGov.settings.psd1 next to this script.

.EXAMPLE
    .\Invoke-PPGovAssessment.ps1
    Uses everything from PPGov.settings.psd1.

.EXAMPLE
    .\Invoke-PPGovAssessment.ps1 -Environments 'Prod-Env', 'Testing Prod' -SkipFlowDefinitions
    Quick run for two environments.

.EXAMPLE
    .\Invoke-PPGovAssessment.ps1 -CertificateThumbprint 1A2B3C... -OutputRoot D:\Reports\PPGov
    Unattended run with a certificate.

.NOTES
    Version : 1.1.0
#>
[CmdletBinding()]
param(
    [string]$TenantId,
    [string]$ClientId,
    [string]$CertificateThumbprint,
    [string]$LoginHint,
    [string[]]$Environments,
    [string]$ReportTitle,
    [switch]$IncludeDataverse,
    [switch]$IncludeAppShares,
    [switch]$SkipFlowDefinitions,
    [switch]$SkipInventory,
    [int]$RunHistoryDays,
    [int]$InactiveDays,
    [int]$HighlySharedUsers,
    [int]$Throttle,
    [string]$OutputRoot,
    [string]$SettingsFile = (Join-Path $PSScriptRoot 'PPGov.settings.psd1')
)

$ErrorActionPreference = 'Stop'

# Load settings. Anything passed on the command line wins over the file.
$settings = @{}
if (Test-Path $SettingsFile) {
    $settings = Import-PowerShellDataFile -Path $SettingsFile
}
else {
    Write-Warning "Settings file not found: $SettingsFile. Using parameters and built-in defaults."
}
$bound = $PSBoundParameters

function Get-Setting {
    param([string]$Name, $Default)
    if ($bound.ContainsKey($Name)) { return $bound[$Name] }
    if ($settings.ContainsKey($Name) -and "$($settings[$Name])" -ne '') { return $settings[$Name] }
    return $Default
}

$TenantId          = Get-Setting 'TenantId' ''
$ClientId          = Get-Setting 'ClientId' ''
$ReportTitle       = Get-Setting 'ReportTitle' 'Power Platform Governance'
$OutputRoot        = Get-Setting 'OutputRoot' (Join-Path $PSScriptRoot 'Output')
$IncludeDataverse  = [bool](Get-Setting 'IncludeDataverse' $false)
$IncludeAppShares  = [bool](Get-Setting 'IncludeAppShares' $false)
$RunHistoryDays    = [int](Get-Setting 'RunHistoryDays' 30)
$InactiveDays      = [int](Get-Setting 'InactiveDays' 90)
$HighlySharedUsers = [int](Get-Setting 'HighlySharedUsers' 20)
$Throttle          = [int](Get-Setting 'Throttle' 8)

$emptyGuid = '00000000-0000-0000-0000-000000000000'
if (-not $TenantId -or $TenantId -eq $emptyGuid) { throw "TenantId is not set. Add it to $SettingsFile or pass -TenantId." }
if (-not $ClientId -or $ClientId -eq $emptyGuid) { throw "ClientId is not set. Add it to $SettingsFile or pass -ClientId." }

# Files copied from a zip or email are blocked by Windows; unblock them first.
Get-ChildItem -Path $PSScriptRoot -Include *.ps1, *.psm1, *.psd1 -Recurse -ErrorAction SilentlyContinue |
    Unblock-File -ErrorAction SilentlyContinue

# Remove any copy of the module already loaded in this session (for example an older version)
foreach ($m in @(Get-Module -Name PPGov)) {
    Remove-Module -ModuleInfo $m -Force -ErrorAction SilentlyContinue
}
$ppgov = @(Import-Module (Join-Path $PSScriptRoot 'PPGov.psm1') -Force -DisableNameChecking -PassThru)[0]

$folder = Join-Path $OutputRoot (Get-Date -Format 'yyyy-MM-dd_HHmm')
New-Item -ItemType Directory -Path $folder -Force | Out-Null
$logFile = Join-Path $folder 'run.log'
& $ppgov { param($f) $script:PPGov.LogFile = $f } $logFile

$timer = [Diagnostics.Stopwatch]::StartNew()

if ($CertificateThumbprint) {
    Connect-PPGov -TenantId $TenantId -ClientId $ClientId -CertificateThumbprint $CertificateThumbprint | Out-Null
}
else {
    $connectParams = @{ TenantId = $TenantId; ClientId = $ClientId }
    if ($LoginHint) { $connectParams.LoginHint = $LoginHint }
    Connect-PPGov @connectParams | Out-Null
}

$collectParams = @{
    Environments        = $Environments
    IncludeDataverse    = $IncludeDataverse
    IncludeAppShares    = $IncludeAppShares
    SkipFlowDefinitions = $SkipFlowDefinitions
    SkipInventory       = $SkipInventory
    RunHistoryDays      = $RunHistoryDays
    Throttle            = $Throttle
}
$snapshot  = Invoke-PPGovCollection @collectParams
$reports   = Get-PPGovReports -Snapshot $snapshot -InactiveDays $InactiveDays -HighlySharedUsers $HighlySharedUsers
$dashboard = Export-PPGovReport -Snapshot $snapshot -Reports $reports -Folder $folder -Title $ReportTitle

Disconnect-PPGov

Write-Host ''
$reports.Summary | Format-Table -AutoSize
Write-Host ("Finished in {0:n1} min. Output: {1}" -f $timer.Elapsed.TotalMinutes, $folder) -ForegroundColor Green

try { Invoke-Item $dashboard } catch { }
