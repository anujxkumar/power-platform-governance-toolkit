# Shared helpers for the Contoso Power Platform governance script pack.
# Imported by every numbered script: Import-Module "$PSScriptRoot\PPGov.Common.psm1" -Force

function New-PPGovOutputFolder {
    param([string]$Root)
    if (-not $Root) { $Root = Join-Path (Get-Location) ("PPGov-Output-{0}" -f (Get-Date -Format 'yyyyMMdd')) }
    if (-not (Test-Path $Root)) { New-Item -ItemType Directory -Path $Root -Force | Out-Null }
    return (Resolve-Path $Root).Path
}

function Export-PPGovCsv {
    param(
        [Parameter(Mandatory)] $Data,
        [Parameter(Mandatory)] [string]$Folder,
        [Parameter(Mandatory)] [string]$Name
    )
    $path = Join-Path $Folder $Name
    $rows = @($Data)
    if ($rows.Count -eq 0) {
        Write-Warning "$Name : no rows."
        '' | Set-Content -Path $path -Encoding UTF8
    } else {
        $rows | Export-Csv -Path $path -NoTypeInformation -Encoding UTF8
        Write-Host ("  -> {0} ({1} rows)" -f $Name, $rows.Count) -ForegroundColor Green
    }
    return $path
}

function Connect-PPGovPowerApps {
    # Interactive sign-in for Microsoft.PowerApps.Administration.PowerShell (MFA supported).
    param([string]$Endpoint = 'prod')
    Import-Module Microsoft.PowerApps.Administration.PowerShell -ErrorAction Stop
    try {
        $null = Get-AdminPowerAppEnvironment -Default -ErrorAction Stop
        Write-Verbose 'Already signed in to Power Apps admin.'
    } catch {
        Add-PowerAppsAccount -Endpoint $Endpoint | Out-Null
    }
}

function Connect-PPGovAz {
    param([string]$TenantId, [switch]$DeviceCode)
    Import-Module Az.Accounts -ErrorAction Stop
    # WAM (Windows broker, default since 2024) fails in elevated / non-interactive hosts - use browser, then device code.
    try { Update-AzConfig -EnableLoginByWam $false -Scope Process -WarningAction SilentlyContinue | Out-Null } catch { }
    $ctx = Get-AzContext -ErrorAction SilentlyContinue
    if (-not $ctx -or ($TenantId -and $ctx.Tenant.Id -ne $TenantId)) {
        $p = @{ ErrorAction = 'Stop' }
        if ($TenantId) { $p.TenantId = $TenantId }
        if ($DeviceCode) { Connect-AzAccount @p -UseDeviceAuthentication | Out-Null; return }
        try { Connect-AzAccount @p | Out-Null }
        catch {
            Write-Warning "Browser sign-in failed ($($_.Exception.Message)). Falling back to device code - follow the instructions below."
            Connect-AzAccount @p -UseDeviceAuthentication | Out-Null
        }
    }
}

function Get-PPGovAccessToken {
    # Returns a plain-text bearer token for a resource; handles Az.Accounts versions that return SecureString.
    param([Parameter(Mandatory)][string]$ResourceUrl)
    $t = Get-AzAccessToken -ResourceUrl $ResourceUrl -ErrorAction Stop
    if ($t.Token -is [System.Security.SecureString]) {
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($t.Token)
        try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    }
    return $t.Token
}

function Get-PPGovProp {
    # Null-safe nested property read: Get-PPGovProp $obj 'Internal.properties.state'
    param($Object, [string]$Path)
    $cur = $Object
    foreach ($seg in $Path.Split('.')) {
        if ($null -eq $cur) { return $null }
        if ($cur -is [System.Collections.IDictionary]) { $cur = $cur[$seg] }
        else {
            $p = $cur.PSObject.Properties[$seg]
            if ($null -eq $p) { return $null }
            $cur = $p.Value
        }
    }
    return $cur
}

function Get-PPGovEnvironments {
    # All environments with the fields the other scripts need.
    param([string[]]$Filter)
    $envs = Get-AdminPowerAppEnvironment
    if ($Filter) { $envs = $envs | Where-Object { $Filter -contains $_.EnvironmentName -or $Filter -contains $_.DisplayName } }
    foreach ($e in $envs) {
        [pscustomobject]@{
            EnvironmentName = $e.EnvironmentName
            DisplayName     = $e.DisplayName
            IsDefault       = $e.IsDefault
            EnvironmentType = (Get-PPGovProp $e 'Internal.properties.environmentSku')
            Location        = $e.Location
            IsManaged       = ((Get-PPGovProp $e 'Internal.properties.governanceConfiguration.protectionLevel') -eq 'Standard')
            DataverseUrl    = (Get-PPGovProp $e 'Internal.properties.linkedEnvironmentMetadata.instanceUrl')
            CreatedTime     = $e.CreatedTime
            CreatedBy       = (Get-PPGovProp $e 'CreatedBy.userPrincipalName')
        }
    }
}

Export-ModuleMember -Function *
