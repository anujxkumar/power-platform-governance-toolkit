<#
.SYNOPSIS
    PPGov - Power Platform governance and inventory module.

.DESCRIPTION
    Collects tenant, environment, DLP, app, flow, connector, agent and Dataverse security
    information from the Power Platform admin APIs and builds CSV reports and an HTML dashboard.

    Sign-in uses a dedicated Entra ID app registration (see the deployment guide), so the module
    does not depend on the Az, Microsoft.PowerApps.Administration or Microsoft.Graph modules.
    Supported sign-in methods:
        Interactive - browser sign-in (authorization code with PKCE, loopback redirect)
        Certificate - app-only sign-in with a certificate, for scheduled runs
        DeviceCode  - only where Conditional Access allows device code flow

    All calls are read-only.

.NOTES
    Version : 1.1.0
    Requires: Windows PowerShell 5.1 or PowerShell 7.x
#>

#region State and constants
$script:ModuleVersion = '1.1.0'

$script:PPGov = @{
    TenantId = $null; ClientId = $null; Mode = $null; RefreshToken = $null; Certificate = $null
    Tokens = @{}; Account = $null; LogFile = $null; Verbose = $false
}
$script:Scopes = @{
    PowerApps = 'https://service.powerapps.com//.default'
    Flow      = 'https://service.flow.microsoft.com//.default'
    PPAPI     = 'https://api.powerplatform.com/.default'
    Graph     = 'https://graph.microsoft.com/.default'
}
$script:Bap   = 'https://api.bap.microsoft.com'
$script:PApi  = 'https://api.powerapps.com'
$script:FApi  = 'https://api.flow.microsoft.com'
$script:PPApi = 'https://api.powerplatform.com'
#endregion

#region Helpers
function Write-PPGovLog {
    param([string]$Message, [ValidateSet('Info','Warn','Error','Debug')][string]$Level = 'Info')
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'HH:mm:ss'), $Level.ToUpper(), $Message
    if ($script:PPGov.LogFile) { try { Add-Content -Path $script:PPGov.LogFile -Value $line -Encoding UTF8 } catch { } }
    switch ($Level) {
        'Warn'  { Write-Warning $Message }
        'Error' { Write-Host $line -ForegroundColor Red }
        'Debug' { Write-Verbose $Message }
        default { Write-Host $line }
    }
}

function Get-PPGovProp {
    # Null-safe nested property read: Get-PPGovProp $obj 'properties.owner.displayName'
    param($Object, [string]$Path)
    $cur = $Object
    foreach ($seg in $Path.Split('.')) {
        if ($null -eq $cur) { return $null }
        if ($cur -is [System.Collections.IDictionary]) { $cur = $cur[$seg] }
        else { $p = $cur.PSObject.Properties[$seg]; if ($null -eq $p) { return $null }; $cur = $p.Value }
    }
    return $cur
}

function ConvertTo-PPGovBase64Url([byte[]]$Bytes) { [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_') }

function Get-PPGovJwtClaims([string]$Jwt) {
    try {
        $p = $Jwt.Split('.')[1].Replace('-', '+').Replace('_', '/')
        switch ($p.Length % 4) { 2 { $p += '==' } 3 { $p += '=' } }
        return ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json)
    } catch { return $null }
}

function Get-PPGovLastSegment([string]$Id) { if (-not $Id) { return '' }; return ($Id.TrimEnd('/') -split '/')[-1].ToLower() }
#endregion

#region Authentication
function Get-PPGovTokenEndpoint { "https://login.microsoftonline.com/$($script:PPGov.TenantId)/oauth2/v2.0/token" }

function Save-PPGovTokenResponse {
    param($Response, [string]$Scope)
    if ($Response.refresh_token) { $script:PPGov.RefreshToken = $Response.refresh_token }
    $script:PPGov.Tokens[$Scope] = @{ Token = $Response.access_token; Expires = (Get-Date).AddSeconds([int]$Response.expires_in - 120) }
    if (-not $script:PPGov.Account) {
        $c = Get-PPGovJwtClaims $Response.access_token
        if ($c) { $script:PPGov.Account = if ($c.upn) { $c.upn } elseif ($c.unique_name) { $c.unique_name } else { "app:$($c.appid)" } }
    }
}

function Connect-PPGov {
    <#
    .SYNOPSIS Sign in through your own app registration.
    .EXAMPLE Connect-PPGov -TenantId <tenant-guid> -ClientId <app-guid>                       # browser
    .EXAMPLE Connect-PPGov -TenantId <tenant-guid> -ClientId <app-guid> -CertificateThumbprint ABC123...  # unattended
    #>
    [CmdletBinding(DefaultParameterSetName = 'Interactive')]
    param(
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][string]$ClientId,
        [Parameter(ParameterSetName = 'Certificate', Mandatory)][string]$CertificateThumbprint,
        [Parameter(ParameterSetName = 'DeviceCode', Mandatory)][switch]$DeviceCode,
        [Parameter(ParameterSetName = 'Interactive')][string]$LoginHint,
        [int]$TimeoutSeconds = 300
    )
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $script:PPGov.TenantId = $TenantId; $script:PPGov.ClientId = $ClientId
    $script:PPGov.Tokens = @{}; $script:PPGov.RefreshToken = $null; $script:PPGov.Account = $null
    $first = $script:Scopes.PowerApps

    switch ($PSCmdlet.ParameterSetName) {
        'Certificate' {
            $cert = Get-Item -Path "Cert:\CurrentUser\My\$CertificateThumbprint" -ErrorAction SilentlyContinue
            if (-not $cert) { $cert = Get-Item -Path "Cert:\LocalMachine\My\$CertificateThumbprint" -ErrorAction SilentlyContinue }
            if (-not $cert -or -not $cert.HasPrivateKey) { throw "Certificate $CertificateThumbprint with private key not found in CurrentUser\My or LocalMachine\My." }
            $script:PPGov.Certificate = $cert; $script:PPGov.Mode = 'Certificate'
            $null = Get-PPGovToken -Scope $first
        }
        'DeviceCode' {
            $script:PPGov.Mode = 'DeviceCode'
            $dc = Invoke-RestMethod -Method Post -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/devicecode" -Body @{ client_id = $ClientId; scope = "$first offline_access openid profile" }
            Write-Host $dc.message -ForegroundColor Yellow
            $deadline = (Get-Date).AddSeconds([int]$dc.expires_in)
            while ((Get-Date) -lt $deadline) {
                Start-Sleep -Seconds ([int]$dc.interval)
                try {
                    $r = Invoke-RestMethod -Method Post -Uri (Get-PPGovTokenEndpoint) -Body @{ grant_type = 'urn:ietf:params:oauth:grant-type:device_code'; client_id = $ClientId; device_code = $dc.device_code }
                    Save-PPGovTokenResponse $r $first; break
                } catch {
                    $e = $_.ErrorDetails.Message
                    if ($e -notmatch 'authorization_pending|slow_down') { throw "Device code sign-in failed: $e" }
                }
            }
            if (-not $script:PPGov.RefreshToken) { throw 'Device code sign-in timed out.' }
        }
        default {
            $script:PPGov.Mode = 'Interactive'
            # PKCE
            $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
            $buf = New-Object byte[] 48; $rng.GetBytes($buf); $verifier = ConvertTo-PPGovBase64Url $buf
            $sha = [Security.Cryptography.SHA256]::Create()
            $challenge = ConvertTo-PPGovBase64Url ($sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($verifier)))
            $state = [guid]::NewGuid().ToString('N')
            # loopback listener on a free port (TcpListener needs no admin rights / URL ACL)
            $listener = New-Object System.Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0)
            $listener.Start()
            $port = ([Net.IPEndPoint]$listener.LocalEndpoint).Port
            $redirect = "http://localhost:$port"
            $q = @{
                client_id = $ClientId; response_type = 'code'; redirect_uri = $redirect; response_mode = 'query'
                scope = "$first offline_access openid profile"; code_challenge = $challenge; code_challenge_method = 'S256'
                state = $state; prompt = 'select_account'
            }
            if ($LoginHint) { $q.login_hint = $LoginHint }
            $qs = ($q.GetEnumerator() | ForEach-Object { '{0}={1}' -f $_.Key, [Uri]::EscapeDataString([string]$_.Value) }) -join '&'
            $authUrl = "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/authorize?$qs"
            Write-PPGovLog 'Opening the browser for sign-in (complete it there; this window waits).'
            try { Start-Process $authUrl } catch { Write-Host "Open this URL in a browser:`n$authUrl" -ForegroundColor Yellow }
            try {
                $task = $listener.AcceptTcpClientAsync()
                if (-not $task.Wait([TimeSpan]::FromSeconds($TimeoutSeconds))) { throw "Sign-in not completed within $TimeoutSeconds seconds." }
                $client = $task.Result
                $stream = $client.GetStream()
                $reader = New-Object IO.StreamReader($stream)
                $requestLine = $reader.ReadLine()
                $query = @{}
                if ($requestLine -match '^GET\s+[^?\s]*\?(\S*)\s') {
                    foreach ($pair in $Matches[1].Split('&')) { $kv = $pair.Split('=', 2); if ($kv.Count -eq 2) { $query[$kv[0]] = [Uri]::UnescapeDataString($kv[1].Replace('+', ' ')) } }
                }
                $ok = $query.code -and $query.state -eq $state
                $html = if ($ok) { '<html><body style="font-family:Segoe UI;padding:40px"><h2>Sign-in complete</h2><p>You can close this tab and return to PowerShell.</p></body></html>' }
                        else { '<html><body style="font-family:Segoe UI;padding:40px"><h2>Sign-in failed</h2><p>' + [Net.WebUtility]::HtmlEncode("$($query.error): $($query.error_description)") + '</p></body></html>' }
                $bytes = [Text.Encoding]::UTF8.GetBytes($html)
                $hdr = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 OK`r`nContent-Type: text/html; charset=utf-8`r`nContent-Length: $($bytes.Length)`r`nConnection: close`r`n`r`n")
                $stream.Write($hdr, 0, $hdr.Length); $stream.Write($bytes, 0, $bytes.Length); $stream.Flush()
                $client.Close()
            } finally { $listener.Stop() }
            if ($query.error) { throw "Sign-in failed: $($query.error) - $($query.error_description)" }
            if (-not $ok) { throw 'Sign-in failed: no authorization code returned (or state mismatch).' }
            $r = Invoke-RestMethod -Method Post -Uri (Get-PPGovTokenEndpoint) -Body @{
                client_id = $ClientId; grant_type = 'authorization_code'; code = $query.code; redirect_uri = $redirect
                code_verifier = $verifier; scope = "$first offline_access openid profile"
            }
            Save-PPGovTokenResponse $r $first
        }
    }
    Write-PPGovLog ("Signed in as {0} via app {1} ({2})" -f $script:PPGov.Account, $ClientId, $script:PPGov.Mode)
    [pscustomobject]@{ Account = $script:PPGov.Account; TenantId = $TenantId; ClientId = $ClientId; Mode = $script:PPGov.Mode }
}

function New-PPGovClientAssertion {
    $cert = $script:PPGov.Certificate
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $header = @{ alg = 'RS256'; typ = 'JWT'; x5t = (ConvertTo-PPGovBase64Url $cert.GetCertHash()) } | ConvertTo-Json -Compress
    $payload = @{ aud = (Get-PPGovTokenEndpoint); iss = $script:PPGov.ClientId; sub = $script:PPGov.ClientId; jti = [guid]::NewGuid().ToString(); nbf = $now; exp = $now + 600 } | ConvertTo-Json -Compress
    $unsigned = (ConvertTo-PPGovBase64Url ([Text.Encoding]::UTF8.GetBytes($header))) + '.' + (ConvertTo-PPGovBase64Url ([Text.Encoding]::UTF8.GetBytes($payload)))
    $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
    $sig = $rsa.SignData([Text.Encoding]::UTF8.GetBytes($unsigned), [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    return $unsigned + '.' + (ConvertTo-PPGovBase64Url $sig)
}

function Get-PPGovToken {
    param([Parameter(Mandatory)][string]$Scope)
    $c = $script:PPGov.Tokens[$Scope]
    if ($c -and $c.Expires -gt (Get-Date)) { return $c.Token }
    if (-not $script:PPGov.ClientId) { throw 'Not signed in. Run Connect-PPGov first.' }
    if ($script:PPGov.Mode -eq 'Certificate') {
        $body = @{ client_id = $script:PPGov.ClientId; grant_type = 'client_credentials'; scope = $Scope
                   client_assertion_type = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'; client_assertion = (New-PPGovClientAssertion) }
    } else {
        if (-not $script:PPGov.RefreshToken) { throw 'No refresh token - run Connect-PPGov again.' }
        $body = @{ client_id = $script:PPGov.ClientId; grant_type = 'refresh_token'; refresh_token = $script:PPGov.RefreshToken; scope = "$Scope offline_access" }
    }
    try { $r = Invoke-RestMethod -Method Post -Uri (Get-PPGovTokenEndpoint) -Body $body -ErrorAction Stop }
    catch { throw "Token request for '$Scope' failed: $($_.ErrorDetails.Message)" }
    Save-PPGovTokenResponse $r $Scope
    return $r.access_token
}

function Disconnect-PPGov { $script:PPGov.Tokens = @{}; $script:PPGov.RefreshToken = $null; $script:PPGov.Certificate = $null; $script:PPGov.Account = $null; Write-PPGovLog 'Signed out (tokens cleared from memory).' }
#endregion

#region REST
function Get-PPGovHttpStatus($ErrorRecord) {
    try { $r = $ErrorRecord.Exception.Response; if ($r) { return [int]$r.StatusCode } } catch { }
    return 0
}
function Get-PPGovRetryAfter($ErrorRecord, [int]$Attempt) {
    try {
        $h = $ErrorRecord.Exception.Response.Headers
        $v = $null
        try { $v = $h['Retry-After'] } catch { }
        if (-not $v) { try { $v = $h.RetryAfter.Delta.TotalSeconds } catch { } }
        if ($v) { return [int][double]"$v" }
    } catch { }
    return [int][math]::Min(60, [math]::Pow(2, $Attempt))
}

function Invoke-PPGovApi {
    <#
    .SYNOPSIS Authenticated REST call with retry (429/5xx) and paging (value + @odata.nextLink / nextLink).
    #>
    param(
        [Parameter(Mandatory)][string]$Scope,
        [Parameter(Mandatory)][string]$Uri,
        [string]$Method = 'GET',
        $Body,
        [hashtable]$Headers,
        [switch]$All,
        [int]$MaxPages = 500,
        [int]$MaxRetries = 6
    )
    $items = New-Object System.Collections.Generic.List[object]
    $next = $Uri; $page = 0; $last = $null
    while ($next -and $page -lt $MaxPages) {
        $page++; $attempt = 0
        while ($true) {
            $h = @{ Authorization = 'Bearer ' + (Get-PPGovToken -Scope $Scope); Accept = 'application/json' }
            if ($Headers) { foreach ($k in $Headers.Keys) { $h[$k] = $Headers[$k] } }
            $p = @{ Uri = $next; Method = $Method; Headers = $h; ErrorAction = 'Stop' }
            if ($null -ne $Body) { $p.Body = if ($Body -is [string]) { $Body } else { $Body | ConvertTo-Json -Depth 30 -Compress }; $p.ContentType = 'application/json; charset=utf-8' }
            try { $resp = Invoke-RestMethod @p; break }
            catch {
                $code = Get-PPGovHttpStatus $_
                if (($code -eq 429 -or $code -ge 500) -and $attempt -lt $MaxRetries) {
                    $attempt++; $wait = Get-PPGovRetryAfter $_ $attempt
                    Write-PPGovLog "HTTP $code on $next - retry $attempt in ${wait}s" 'Debug'; Start-Sleep -Seconds $wait; continue
                }
                $detail = $_.ErrorDetails.Message
                if (-not $detail) { try { $rs = $_.Exception.Response.GetResponseStream(); $rs.Position = 0; $detail = (New-Object IO.StreamReader($rs)).ReadToEnd() } catch { } }
                if (-not $detail) { $detail = $_.Exception.Message }
                $err = New-Object System.Exception ("HTTP {0} {1} {2} :: {3}" -f $code, $Method, ($next -replace '\?.*$', ''), ($detail -replace '\s+', ' ').Substring(0, [math]::Min(400, ($detail -replace '\s+', ' ').Length)))
                $err.Data['StatusCode'] = $code
                throw $err
            }
        }
        $last = $resp
        if (-not $All) { return $resp }
        if ($resp -and $resp.PSObject.Properties['value']) { foreach ($i in @($resp.value)) { $items.Add($i) } }
        elseif ($resp) { $items.Add($resp) }
        $next = $null
        if ($resp) {
            if ($resp.PSObject.Properties['@odata.nextLink']) { $next = $resp.'@odata.nextLink' }
            elseif ($resp.PSObject.Properties['nextLink']) { $next = $resp.nextLink }
        }
        $Method = 'GET'; $Body = $null
    }
    return ,$items.ToArray()
}

function Invoke-PPGovSafe {
    # Run a collector; on failure log a warning and record it instead of stopping the run.
    param([string]$Name, [scriptblock]$Script, [System.Collections.Generic.List[object]]$Errors)
    try { return (& $Script) }
    catch {
        $code = $_.Exception.Data['StatusCode']
        $msg = $_.Exception.Message
        Write-PPGovLog "$Name : $msg" 'Warn'
        if ($null -ne $Errors) { $Errors.Add([pscustomobject]@{ Area = $Name; Status = $code; Message = $msg }) }
        return @()
    }
}
#endregion

#region Collectors: tenant / environments / policy
function Format-PPGovEnterprisePolicy($Policy) {
    # e.g. "customerManagedKeys: ep-cmk-test (Linked)"
    $v = $Policy.Value
    $name = Get-PPGovLastSegment (Get-PPGovProp $v 'id')
    $status = @('status', 'linkStatus', 'state' | ForEach-Object { Get-PPGovProp $v $_ } | Where-Object { $_ })[0]
    if ($status) { '{0}: {1} ({2})' -f $Policy.Name, $name, $status } else { '{0}: {1}' -f $Policy.Name, $name }
}

function Get-PPGovEnvironments {
    $u = "$script:Bap/providers/Microsoft.BusinessAppPlatform/scopes/admin/environments?api-version=2021-04-01&`$expand=properties.capacity,properties.addons,properties.enterprisePolicies"
    foreach ($e in (Invoke-PPGovApi -Scope $script:Scopes.PowerApps -Uri $u -All)) {
        $p = $e.properties
        $db = @($p.capacity | Where-Object { $_.capacityType -eq 'Database' }) | Select-Object -First 1
        $file = @($p.capacity | Where-Object { $_.capacityType -eq 'File' }) | Select-Object -First 1
        $log = @($p.capacity | Where-Object { $_.capacityType -eq 'Log' }) | Select-Object -First 1
        [pscustomobject]@{
            EnvironmentId    = $e.name
            DisplayName      = $p.displayName
            Type             = $p.environmentSku
            IsDefault        = [bool]$p.isDefault
            Region           = $e.location
            AzureRegion      = $p.azureRegion
            IsManaged        = ((Get-PPGovProp $p 'governanceConfiguration.protectionLevel') -eq 'Standard')
            HasDataverse     = [bool](Get-PPGovProp $p 'linkedEnvironmentMetadata.instanceUrl')
            DataverseUrl     = Get-PPGovProp $p 'linkedEnvironmentMetadata.instanceUrl'
            DataverseVersion = Get-PPGovProp $p 'linkedEnvironmentMetadata.version'
            SecurityGroupId  = Get-PPGovProp $p 'linkedEnvironmentMetadata.securityGroupId'
            EnvironmentGroupId = Get-PPGovProp $p 'parentEnvironmentGroup.id'
            State            = Get-PPGovProp $p 'states.management.id'
            CreatedTime      = $p.createdTime
            CreatedBy        = (@((Get-PPGovProp $p 'createdBy.userPrincipalName'), (Get-PPGovProp $p 'createdBy.displayName')) | Where-Object { $_ } | Select-Object -First 1)
            KeyManagedBy     = Get-PPGovProp $p 'protectionStatus.keyManagedBy'
            EnterprisePolicies = $(if ($p.enterprisePolicies) { (@($p.enterprisePolicies.PSObject.Properties | ForEach-Object { Format-PPGovEnterprisePolicy $_ }) -join '; ') } else { '' })
            EnterprisePolicyIds = $(if ($p.enterprisePolicies) { (@($p.enterprisePolicies.PSObject.Properties | ForEach-Object { Get-PPGovProp $_.Value 'id' } | Where-Object { $_ }) -join '; ') } else { '' })
            BackupRetention  = $(if ($p.retentionPeriod -match '^P(\d+)D$') { "$($Matches[1]) days" } else { $p.retentionPeriod })
            BackupsAvailableFrom = Get-PPGovProp $p 'retentionDetails.backupsAvailableFromDateTime'
            RuntimeState     = Get-PPGovProp $p 'states.runtime.id'
            UpdateCadence    = Get-PPGovProp $p 'updateCadence.id'
            DataverseDomain  = Get-PPGovProp $p 'linkedEnvironmentMetadata.domainName'
            IsDormant        = Get-PPGovProp $p 'linkedEnvironmentMetadata.isDormant'
            DatabaseMB       = if ($db) { [math]::Round([double]$db.actualConsumption, 1) } else { $null }
            FileMB           = if ($file) { [math]::Round([double]$file.actualConsumption, 1) } else { $null }
            LogMB            = if ($log) { [math]::Round([double]$log.actualConsumption, 1) } else { $null }
        }
    }
}

function ConvertTo-PPGovFlatRows {
    # Flattens nested settings objects into Setting / Value rows.
    param($Object, [string]$Prefix = '')
    foreach ($p in $Object.PSObject.Properties) {
        $name = if ($Prefix) { "$Prefix.$($p.Name)" } else { $p.Name }
        if ($p.Value -is [System.Management.Automation.PSCustomObject]) { ConvertTo-PPGovFlatRows $p.Value $name }
        else { [pscustomobject]@{ Setting = $name; Value = if ($p.Value -is [array]) { ($p.Value -join '; ') } else { $p.Value } } }
    }
}

$script:TenantSettingInfo = @{
    # key (leaf or full path) = Category | Plain-language setting | Meaning when TRUE | Meaning when FALSE | Recommended (True/False/blank) | Why
    'walkMeOptOut'                                   = 'Help & feedback|Guided in-product help tours (WalkMe)|Guided help tours are turned OFF for users|Users see guided help tours||Cosmetic - no governance impact'
    'disableNPSCommentsReachout'                     = 'Help & feedback|Microsoft may contact users about their survey comments|Microsoft will NOT contact users about survey comments|Microsoft may contact users about their survey comments||Privacy preference'
    'disableNewsletterSendout'                       = 'Help & feedback|Microsoft newsletter emails to makers|Newsletter emails are BLOCKED|Users can receive Microsoft newsletters||Preference'
    'disableSurveyFeedback'                          = 'Help & feedback|In-product satisfaction surveys|Surveys are turned OFF|Users may see surveys||Preference'
    'disableSurveyScreenshots'                       = 'Help & feedback|Screenshots attached to feedback|Users can NOT attach screenshots to feedback|Users can attach screenshots (may contain business data)|True|Screenshots can leak sensitive / PHI data to Microsoft feedback'
    'disableUserInitiatedFeedback'                   = 'Help & feedback|Users can send feedback to Microsoft|Feedback is turned OFF|Users can send feedback||Preference'
    'disableEnvironmentCreationByNonAdminUsers'      = 'Environments|Who can create production and sandbox environments|Only admins can create production/sandbox environments|ANY licensed user can create production/sandbox environments|True|Prevents uncontrolled environment sprawl outside DLP and governance'
    'disableTrialEnvironmentCreationByNonAdminUsers' = 'Environments|Who can create trial environments|Only admins can create trial environments|ANY user can create trial environments|True|Trials bypass governance and can hold data'
    'disableDeveloperEnvironmentCreationByNonAdminUsers' = 'Environments|Who can create developer environments|Only admins can create developer environments|ANY user can create developer environments||Consider with environment routing (developer environments are often wanted for makers)'
    'disableTeamsEnvironmentCreationByNonAdminUsers' = 'Environments|Who can create Dataverse for Teams environments|Only admins can create Teams environments|Teams owners can create Dataverse for Teams environments||Decide per organisation'
    'disablePortalsCreationByNonAdminUsers'          = 'Power Pages|Who can create Power Pages websites|Only admins can create websites|ANY maker can create public websites|True|Public websites can expose data externally'
    'disableCapacityAllocationByEnvironmentAdmins'   = 'Licensing & capacity|Environment admins can allocate add-on capacity|Only tenant admins can allocate capacity|Environment admins can allocate capacity|True|Keeps capacity spend under central control'
    'disableSupportTicketsVisibleByAllUsers'         = 'Support|Visibility of support tickets|Tickets are visible only to the creator and tenant admins|All admins can see all support tickets||Preference'
    'disableM365Consent'                             = 'Integrations|Microsoft 365 consent prompts for Power Platform|M365 consent is turned OFF|M365 consent is on||Review with Microsoft documentation'
    'disableTeamsConsent'                            = 'Integrations|Teams consent prompts for Power Platform apps|Teams consent is turned OFF|Teams consent is on||Review with Microsoft documentation'
    'fedRampCompliance'                              = 'Compliance|FedRAMP compliance mode|Tenant runs in FedRAMP mode|Standard commercial mode||Information only'
    'disableShareWithEveryone'                       = 'Sharing|Makers can share canvas apps with Everyone|Sharing apps with Everyone is BLOCKED|Makers CAN share apps with the whole organisation|True|Oversharing exposes apps (and the data behind them) to every user, including guests'
    'disableConnectionSharingWithEveryone'           = 'Sharing|Makers can share connections with Everyone|Sharing connections with Everyone is BLOCKED|Makers CAN share their connections (credentials) with everyone|True|A shared connection lets others act with the owner''s credentials'
    'enableGuestsToMake'                             = 'Sharing|Guest users can create apps|Guests CAN create apps|Guests cannot create apps|False|Guests should consume, not build'
    'shareWithColleaguesUserLimit'                   = 'Sharing|Maximum people an app can be shared with from Teams|||10000|Limits oversharing from Teams'
    'disableMakerMatch'                              = 'Help & feedback|Maker matching (connect makers with experts)|Turned OFF|Turned on||Preference'
    'disableUnusedLicenseAssignment'                 = 'Licensing & capacity|Automatic assignment of unused Power Apps licences|Automatic assignment is OFF|Unused licences can be auto-assigned||Decide per licensing model'
    'disableCreateFromImage'                         = 'Copilot & AI|Create apps from an image (AI)|Turned OFF|Makers can create apps from images||Decide per AI policy'
    'disableCreateFromFigma'                         = 'Copilot & AI|Create apps from Figma designs|Turned OFF|Makers can create apps from Figma||Preference'
    'enableCanvasAppInsights'                        = 'Monitoring|Application Insights telemetry for canvas apps|Makers can send telemetry to Application Insights|Not allowed|True|Supports monitoring of business-critical apps'
    'disableCopilot'                                 = 'Copilot & AI|Copilot in this product|Copilot is turned OFF|Copilot is available to makers||Decide per AI policy'
    'disableCopilotWithBing'                         = 'Copilot & AI|Copilot can use Bing web search|Bing search for Copilot is OFF|Copilot may use Bing web search|True|Prevents prompts / data being sent to web search'
    'disableDocsSearch'                              = 'Help & feedback|Search Microsoft docs from the product|Turned OFF|Turned on||Preference'
    'disableCommunitySearch'                         = 'Help & feedback|Search the community forum from the product|Turned OFF|Turned on||Preference'
    'disableBingVideoSearch'                         = 'Help & feedback|Bing video search in help|Turned OFF|Turned on||Preference'
    'disableAdminDigest'                             = 'Governance|Weekly admin digest email|Admins do NOT receive the weekly digest|Admins receive the weekly digest|False|The digest highlights inactive and popular resources'
    'enableDefaultEnvironmentRouting'                = 'Governance|Environment routing (send new makers to their own developer environment)|New makers are routed to personal developer environments|New makers build in the Default environment|True|Keeps the Default environment clean'
    'environmentRoutingAllMakers'                    = 'Governance|Environment routing applies to all makers|Applies to all makers|Applies only to new makers||Decide per rollout'
    'environmentRoutingTargetEnvironmentGroupId'     = 'Governance|Environment group used for routed developer environments|||| '
    'environmentRoutingTargetSecurityGroupId'        = 'Governance|Security group whose members are routed|||| '
    'enableDesktopFlowDataPolicyManagement'          = 'Governance|Data policies apply to desktop flow actions|DLP controls desktop flow modules|DLP does NOT control desktop flows|True|Closes a DLP gap for RPA'
    'disableBillingPolicyCreationByNonAdminUsers'    = 'Licensing & capacity|Who can create pay-as-you-go billing policies|Only admins can create billing policies|Non-admins can create billing policies|True|Prevents unplanned Azure charges'
    'enableTenantCapacityReportForEnvironmentAdmins' = 'Licensing & capacity|Environment admins can see tenant capacity report|Visible to environment admins|Only tenant admins||Preference'
    'enableTenantLicensingReportForEnvironmentAdmins' = 'Licensing & capacity|Environment admins can see tenant licensing report|Visible to environment admins|Only tenant admins||Preference'
    'storageCapacityConsumptionWarningThreshold'     = 'Licensing & capacity|Storage warning threshold (%)|||| '
    'disableUseOfUnassignedAIBuilderCredits'         = 'Licensing & capacity|Use of unassigned AI Builder credits|Unassigned credits can NOT be used|Unassigned credits can be consumed by any environment||Decide per licensing'
    'enableGenerativeAIFeaturesForSiteUsers'         = 'Copilot & AI|Generative AI features for Power Pages site visitors|Turned ON for site visitors|Off|False|External visitors would interact with AI features'
    'disableChampionsInvitationReachout'             = 'Help & feedback|Invitations to the Power Platform champions programme|Turned OFF|Turned on||Preference'
    'disableSkillsMatchInvitationReachout'           = 'Help & feedback|Skills-match invitations|Turned OFF|Turned on||Preference'
    'enableOpenAiBotPublishing'                      = 'Copilot & AI|Publishing agents that use generative AI|Allowed|Not allowed||Decide per AI policy'
    'enableModelDataSharing'                         = 'Copilot & AI|Share data with Microsoft to improve AI models|Data IS shared with Microsoft|Not shared|False|Data residency / PHI'
    'disableDataLogging'                             = 'Copilot & AI|Logging of AI prompts and responses by Microsoft|Logging OFF|Logging on|True|Data residency / PHI'
    'enableDeleteDisabledUserinAllEnvironments'      = 'Users|Remove disabled users from all environments|Disabled users are removed from environments|Disabled users stay in environments||Hygiene'
    'disablePreferredDataLocationForTeamsEnvironment' = 'Environments|Use the user''s preferred data location for Teams environments|Turned OFF|Turned on||Data residency'
    'powerCatalogAudienceSetting'                    = 'Sharing|Who can see the Power Platform catalog|||| '
}

function ConvertTo-PPGovFriendlyName([string]$Name) {
    $leaf = ($Name -split '\.')[-1]
    $t = ($leaf -creplace '([a-z0-9])([A-Z])', '$1 $2') -replace '^disable ', 'Disable ' -replace '^enable ', 'Enable '
    return $t.Substring(0, 1).ToUpper() + $t.Substring(1)
}

function Get-PPGovTenantSettings {
    $r = Invoke-PPGovApi -Scope $script:Scopes.PowerApps -Uri "$script:Bap/providers/Microsoft.BusinessAppPlatform/listTenantSettings?api-version=2020-10-01" -Method POST -Body '{}'
    foreach ($row in @(ConvertTo-PPGovFlatRows $r)) {
        $leaf = ($row.Setting -split '\.')[-1]
        $info = $script:TenantSettingInfo[$row.Setting]; if (-not $info) { $info = $script:TenantSettingInfo[$leaf] }
        $v = $row.Value
        $isBool = $v -is [bool] -or "$v" -in 'True', 'False'
        $b = if ($isBool) { "$v" -eq 'True' } else { $null }
        if ($info) {
            $f = $info.Split('|')
            $meaning = if ($isBool) { if ($b) { $f[2] } else { $f[3] } } else { '' }
            $rec = $f[4]; $why = $f[5]
            $status = if (-not $rec) { 'Info' } elseif ($isBool) { if (("$b" -eq $rec)) { 'OK' } else { 'Review' } } else { 'Info' }
            $cat = $f[0]; $friendly = $f[1]
        } else {
            $segs = $row.Setting -split '\.'
            $cat = if ($segs.Count -gt 2) { (ConvertTo-PPGovFriendlyName $segs[1]) } else { 'Other' }
            $friendly = ConvertTo-PPGovFriendlyName $row.Setting
            $meaning = if ($isBool) { if ($leaf -match '^disable') { if ($b) { 'Feature is turned OFF' } else { 'Feature is turned ON' } } else { if ($b) { 'Turned ON' } else { 'Turned OFF' } } } else { '' }
            $rec = ''; $why = 'Not in the PPGov dictionary - check PPAC > Settings > Tenant settings'; $status = 'Info'
        }
        [pscustomobject]@{
            Category = $cat; Setting = $friendly
            CurrentValue = if ($isBool) { if ($b) { 'Yes (true)' } else { 'No (false)' } } else { $v }
            WhatItMeans = $meaning; Recommended = if ($rec -in 'True', 'False') { if ($rec -eq 'True') { 'Yes (true)' } else { 'No (false)' } } else { $rec }
            Status = $status; Why = $why; TechnicalName = $row.Setting
        }
    }
}

function Get-PPGovDlpPolicies {
    # The v2 list call doesn't return connector groups, so each policy is read separately.
    # Falls back to the older apiPolicies endpoint if v2 fails.
    $map = @{ Confidential = 'Business'; General = 'Non-business'; Blocked = 'Blocked'; hbi = 'Business'; lbi = 'Non-business' }
    $out = New-Object System.Collections.Generic.List[object]
    $list = Invoke-PPGovApi -Scope $script:Scopes.PowerApps -Uri "$script:Bap/providers/PowerPlatform.Governance/v2/policies" -All
    foreach ($item in $list) {
        if (-not $item) { continue }
        $pd = if ($item.PSObject.Properties['policyDefinition']) { $item.policyDefinition } else { $item }
        if (-not $pd.name) { continue }
        $full = $null
        try { $full = Invoke-PPGovApi -Scope $script:Scopes.PowerApps -Uri "$script:Bap/providers/PowerPlatform.Governance/v2/policies/$($pd.name)" } catch { Write-PPGovLog "DLP policy $($pd.displayName): $($_.Exception.Message)" 'Warn' }
        $fd = if ($full -and $full.PSObject.Properties['policyDefinition']) { $full.policyDefinition } elseif ($full) { $full } else { $pd }
        $conns = foreach ($g in @($fd.connectorGroups)) { if ($g) { foreach ($c in @($g.connectors)) { if ($c) { [pscustomobject]@{ Id = Get-PPGovLastSegment $c.id; Name = $c.name; Classification = $map[[string]$g.classification] } } } } }
        $rules = @(Get-PPGovProp $full 'customConnectorUrlPatternsDefinition.rules') | Where-Object { $_ } | ForEach-Object {
            [pscustomobject]@{ Order = $_.order; Pattern = $_.pattern; Classification = $map[[string]$_.customConnectorRuleClassification] } }
        $out.Add([pscustomobject]@{
            PolicyId = $pd.name; DisplayName = $fd.displayName; Scope = $fd.environmentType
            Environments = @(@($fd.environments) | Where-Object { $_ } | ForEach-Object { if ($_.name) { $_.name } else { Get-PPGovLastSegment $_.id } })
            Default = $map[[string]$fd.defaultConnectorsClassification]; Connectors = @($conns); CustomConnectorRules = @($rules)
            CreatedBy = Get-PPGovProp $fd 'createdBy.displayName'; CreatedTime = $fd.createdTime
            LastModifiedBy = Get-PPGovProp $fd 'lastModifiedBy.displayName'; LastModified = $fd.lastModifiedTime; Source = 'v2'
        })
    }
    if ($out.Count -eq 0) {
        # legacy schema fallback
        foreach ($l in (Invoke-PPGovApi -Scope $script:Scopes.PowerApps -Uri "$script:Bap/providers/Microsoft.BusinessAppPlatform/scopes/admin/apiPolicies?api-version=2016-11-01" -All)) {
            if (-not $l -or -not $l.properties) { continue }
            $d = $l.properties.definition
            $conns = foreach ($gp in @($d.apiGroups.PSObject.Properties)) { foreach ($c in @($gp.Value.apis)) { if ($c) { [pscustomobject]@{ Id = Get-PPGovLastSegment $c.id; Name = $c.name; Classification = $map[$gp.Name] } } } }
            $flt = Get-PPGovProp $d 'constraints.environmentFilter1.parameters'
            $scope = if (-not $flt) { 'AllEnvironments' } elseif ($flt.filterType -eq 'include') { 'OnlyEnvironments' } else { 'ExceptEnvironments' }
            $out.Add([pscustomobject]@{
                PolicyId = $l.name; DisplayName = $l.properties.displayName; Scope = $scope
                Environments = @(@($flt.environments) | Where-Object { $_ } | ForEach-Object { Get-PPGovLastSegment $_.id })
                Default = $map[[string]$d.defaultApiGroup]; Connectors = @($conns); CustomConnectorRules = @()
                CreatedBy = Get-PPGovProp $l 'properties.createdBy.displayName'; CreatedTime = $l.properties.createdTime
                LastModifiedBy = Get-PPGovProp $l 'properties.lastModifiedBy.displayName'; LastModified = $l.properties.lastModifiedTime; Source = 'legacy'
            })
        }
    }
    return $out.ToArray()
}

$script:AdvisorInfo = @(
    # regex on scenario name | plain title | what it means | what to do
    ,@('copilot|agent', 'Set up data policies for Copilot Studio agents', 'Agents can use connectors and knowledge sources that no data policy controls.', 'Add Copilot Studio connectors / knowledge sources to your data policies (PPAC > Security > Data policies).')
    ,@('dlp|datapolic|dataloss', 'Create data (DLP) policies', 'No data policy covers some or all environments, so makers can combine any connectors (e.g. business data with personal email).', 'Create a tenant data policy that classifies Business / Non-business / Blocked connectors (PPAC > Security > Data policies).')
    ,@('owner|orphan', 'Assign valid owners to apps', 'Apps used in the last 90 days whose owner has left or is disabled - nobody can maintain or support them.', 'Assign a new owner or promote a co-owner (PPAC > Actions, or the Orphaned resources page).')
    ,@('everyone|overshar', 'Apps shared with Everyone', 'Actively used apps are shared with the entire organisation (including guests).', 'Review the audience; replace Everyone with security groups.')
    ,@('quarantin', 'Clean up quarantined apps', 'Apps were quarantined (blocked) and are still in the tenant.', 'Delete or restore quarantined apps.')
    ,@('unused|inactive|stale', 'Clean up unused apps', 'Apps not opened in the last 60 days.', 'Notify owners, then quarantine or delete (PPAC > Actions, or the Inactive page).')
    ,@('alm|highvalue|high_value|defaultenv|default', 'Protect high-value apps', 'Apps used by 100+ people a month live in the Default environment / without ALM, so one change can break them for everyone.', 'Move them to a managed environment and deploy with pipelines / solutions.')
    ,@('waf|firewall', 'Turn on the web application firewall for Power Pages', 'Production websites run without the web application firewall.', 'Enable WAF for the site (Power Pages > Security).')
    ,@('ssl|cert', 'Renew Power Pages SSL certificates', 'Website SSL certificates have expired or expire within 90 days.', 'Renew the certificate for the custom domain.')
    ,@('authkey|authenticationkey|auth_key|key', 'Renew Power Pages authentication keys', 'Website authentication keys expire within 90 days; the site stops working when they expire.', 'Renew the key in PPAC > Power Pages > site > Manage authentication key.')
    ,@('trial', 'Convert expiring trial websites', 'Trial websites expire within 7 days.', 'Convert to production or let them expire.')
    ,@('traffic', 'Shut down websites without traffic', 'Websites had no visitors in the last 30 days.', 'Shut down sites that are no longer needed.')
    ,@('analytic', 'Turn on tenant-wide analytics', 'Tenant-level analytics is off, so usage reports and some recommendations are limited.', 'Turn on tenant analytics in PPAC > Settings.')
    ,@('managedenv|managed', 'Turn on Managed Environments', 'Some environments are not managed, so recommendations, sharing limits and weekly digest do not apply to them.', 'Enable Managed Environments on the listed environments.')
    ,@('flow|automation|machine|queue', 'Improve flow / automation health', 'Flows or desktop automation have failures, inefficiencies or no owner.', 'Open PPAC > Actions or Power Automate > Automation center for the affected flows.')
)

function Get-PPGovAdvisorText([string]$Scenario) {
    $k = $Scenario.ToLower()
    foreach ($m in $script:AdvisorInfo) { if ($k -match $m[0]) { return $m } }
    return @('', (ConvertTo-PPGovFriendlyName $Scenario), 'See PPAC > Actions for the description of this recommendation.', 'Open the recommendation in PPAC > Actions.')
}

function Get-PPGovAdvisor {
    # Advisor recommendations (PPAC > Actions), with a short explanation for each one.
    param([switch]$WithResources, [System.Collections.Generic.List[object]]$ResourcesOut)
    $r = Invoke-PPGovApi -Scope $script:Scopes.PPAPI -Uri "$script:PPApi/analytics/advisorRecommendations?api-version=2022-03-01-preview" -All
    foreach ($a in $r) {
        if (-not $a -or -not $a.scenario) { continue }
        $d = $a.details; $txt = Get-PPGovAdvisorText $a.scenario
        $count = @((Get-PPGovProp $d 'resourceCount'), (Get-PPGovProp $d 'affectedResourceCount'), (Get-PPGovProp $d 'count')) | Where-Object { $null -ne $_ } | Select-Object -First 1
        if ($WithResources -and $null -ne $ResourcesOut) {
            try {
                $res = Invoke-PPGovApi -Scope $script:Scopes.PPAPI -Uri "$script:PPApi/analytics/advisorRecommendations/$($a.scenario)/resources?api-version=2022-03-01-preview" -All
                foreach ($x in $res) {
                    if (-not $x) { continue }
                    $row = [ordered]@{ Recommendation = $txt[1]; Scenario = $a.scenario }
                    foreach ($pp in $x.PSObject.Properties) {
                        if ($pp.Value -is [System.Management.Automation.PSCustomObject]) { foreach ($q in $pp.Value.PSObject.Properties) { if ($q.Value -isnot [System.Management.Automation.PSCustomObject] -and $q.Value -isnot [array]) { $row["$($pp.Name).$($q.Name)"] = $q.Value } } }
                        elseif ($pp.Value -is [array]) { $row[$pp.Name] = ($pp.Value | ForEach-Object { "$_" }) -join '; ' }
                        else { $row[$pp.Name] = $pp.Value }
                    }
                    $ResourcesOut.Add([pscustomobject]$row)
                }
            } catch { Write-PPGovLog "Advisor resources for $($a.scenario): $($_.Exception.Message)" 'Debug' }
        }
        [pscustomobject]@{
            Recommendation = $txt[1]; Category = $a.category; Severity = $a.impact; Scope = $a.scope
            WhatItMeans = $txt[2]; WhatToDo = $txt[3]; AffectedResources = $count
            ResourceType = Get-PPGovProp $d 'resourceType'; Scenario = $a.scenario; Source = $a.source
            Details = if ($d) { ($d | ConvertTo-Json -Depth 5 -Compress) } else { '' }
        }
    }
}
#endregion

#region Collectors: capacity and licences
function Get-PPGovTenantCapacity {
    # Dataverse storage entitlement and consumption for the tenant (same data as PPAC > Licensing > Dataverse)
    Invoke-PPGovApi -Scope $script:Scopes.PPAPI -Uri "$script:PPApi/licensing/tenantCapacity?api-version=2024-10-01"
}

$script:SkuNames = @{
    'POWERAPPS_PER_USER'            = 'Power Apps Premium'
    'POWERAPPS_PER_APP_NEW'         = 'Power Apps per app'
    'POWERAPPS_PER_APP'             = 'Power Apps per app (legacy)'
    'POWERAPPS_VIRAL'               = 'Power Apps Plan 2 Trial'
    'POWERAPPS_DEV'                 = 'Power Apps Developer Plan'
    'POWERAPPS_P2'                  = 'Power Apps Plan 2 (legacy)'
    'FLOW_PER_USER'                 = 'Power Automate Premium'
    'POWERAUTOMATE_ATTENDED_RPA'    = 'Power Automate Premium (RPA)'
    'POWER_AUTOMATE_UNATTENDED_RPA' = 'Power Automate unattended RPA add-on'
    'FLOW_BUSINESS_PROCESS'         = 'Power Automate Process'
    'FLOW_PER_FLOW'                 = 'Power Automate per flow (legacy)'
    'FLOW_FREE'                     = 'Power Automate Free'
    'FLOW_P2'                       = 'Power Automate Plan 2 (legacy)'
    'CDS_DB_CAPACITY'               = 'Dataverse Database Capacity add-on'
    'CDS_FILE_CAPACITY'             = 'Dataverse File Capacity add-on'
    'CDS_LOG_CAPACITY'              = 'Dataverse Log Capacity add-on'
    'VIRTUAL_AGENT_BASE'            = 'Copilot Studio'
    'VIRTUAL_AGENT_USL'             = 'Copilot Studio User License'
    'CCIBOTS_PRIVPREV_VIRAL'        = 'Copilot Studio Trial'
    'POWER_PAGES_VTRIAL_FOR_MAKERS' = 'Power Pages Trial for Makers'
    'AI_BUILDER_CAPACITY'           = 'AI Builder Capacity add-on'
}

function Get-PPGovLicenses {
    # Power Platform related subscriptions from Microsoft 365 (purchased vs assigned)
    $pattern = '(?i)POWERAPPS|POWER_?APPS|FLOW|POWER_?AUTOMATE|CDS_|DATAVERSE|DYN365|DYNAMICS|CRM|VIRTUAL_AGENT|CCIBOTS|COPILOT_STUDIO|POWER_PAGES|PORTAL|AI_BUILDER|RPA'
    $skus = Invoke-PPGovApi -Scope $script:Scopes.Graph -Uri 'https://graph.microsoft.com/v1.0/subscribedSkus?$select=skuId,skuPartNumber,capabilityStatus,consumedUnits,prepaidUnits,appliesTo' -All
    foreach ($k in @($skus | Where-Object { $_.skuPartNumber -match $pattern })) {
        $enabled = [int]$k.prepaidUnits.enabled
        $name = $script:SkuNames[[string]$k.skuPartNumber]
        if (-not $name) { $name = $k.skuPartNumber }
        [pscustomobject]@{
            License   = $name
            Purchased = $enabled
            Assigned  = [int]$k.consumedUnits
            Available = $enabled - [int]$k.consumedUnits
            Warning   = [int]$k.prepaidUnits.warning
            Suspended = [int]$k.prepaidUnits.suspended
            Status    = $k.capabilityStatus
            AppliesTo = $k.appliesTo
            SkuPartNumber = $k.skuPartNumber
            SkuId     = $k.skuId
        }
    }
}
#endregion

#region Collectors: inventory (Power Platform API resource query)
function Get-PPGovInventory {
    # Same data as PPAC > Manage > Inventory. Only works with a signed-in user, not app-only.
    param([int]$PageSize = 1000, [int]$MaxRecords = 200000)
    $all = New-Object System.Collections.Generic.List[object]
    $skip = $null
    do {
        $types = @('microsoft.powerapps/canvasapps', 'microsoft.powerapps/modeldrivenapps', 'microsoft.powerapps/codeapps', 'microsoft.powerapps/apps',
                   'microsoft.powerautomate/cloudflows', 'microsoft.powerautomate/agentflows', 'microsoft.powerautomate/m365agentflows',
                   'microsoft.copilotstudio/agents', 'microsoft.powerpages/sites', 'microsoft.powerplatform/environments', 'microsoft.powerplatform/environmentgroups')
        $body = [ordered]@{
            TableName = 'PowerPlatformResources'
            Clauses   = @(
                [ordered]@{ '$type' = 'where'; FieldName = 'type'; Operator = 'in~'; Values = @($types | ForEach-Object { "'$_'" }) },
                [ordered]@{ '$type' = 'orderby'; FieldNamesAscDesc = [ordered]@{ 'tostring(properties.createdAt)' = 'desc' } }
            )
            Options   = [ordered]@{ Top = $PageSize; Skip = 0; SkipToken = $(if ($skip) { $skip } else { '' }) }
        }
        $r = Invoke-PPGovApi -Scope $script:Scopes.PPAPI -Uri "$script:PPApi/resourcequery/resources/query?api-version=2024-10-01" -Method POST -Body $body
        foreach ($d in @($r.data)) { $all.Add($d) }
        $skip = $r.skipToken
        Write-PPGovLog ("  inventory: {0} records" -f $all.Count) 'Debug'
        if ($all.Count -ge $MaxRecords) { break }
    } while ($skip)
    foreach ($d in $all) {
        $p = $d.properties
        $conns = @($p.powerPlatformConnectors | ForEach-Object { $_.connectorId } | Where-Object { $_ })
        [pscustomobject]@{
            ResourceId = $d.name; Type = $d.type; Kind = ($d.type -split '/')[-1]; SubType = $p.subType
            DisplayName = $p.displayName; EnvironmentId = $p.environmentId; Location = $d.location
            OwnerId = $p.ownerId; CreatedBy = $p.createdBy; CreatedAt = $p.createdAt
            LastModifiedAt = $p.lastModifiedAt; LastModifiedBy = $p.lastModifiedBy
            IsQuarantined = $p.isQuarantined; Trigger = $p.trigger; TriggerOperation = $p.triggerOperation
            WorkflowEntityId = $p.workflowEntityId; Connectors = ($conns -join '; '); ConnectorCount = $conns.Count
            SiteUrl = $p.siteUrl; AnonymousAccess = $p.anonymousAccessAllowed; SiteStatus = $p.status
            EnvironmentType = $p.environmentType; IsManagedEnvironment = $p.isManaged
            Tier = $p.tier; Publisher = $p.publisher; IsDeprecated = $p.isDeprecated
            Raw = ($p | ConvertTo-Json -Depth 8 -Compress)
        }
    }
}
#endregion

#region Collectors: per environment (apps, flows, connections, connectors)
function Get-PPGovConnectorCatalog {
    param([Parameter(Mandatory)][string]$EnvironmentId)
    $u = "$script:PApi/providers/Microsoft.PowerApps/apis?api-version=2016-11-01&`$filter=environment%20eq%20'$EnvironmentId'"
    foreach ($a in (Invoke-PPGovApi -Scope $script:Scopes.PowerApps -Uri $u -All)) {
        [pscustomobject]@{ ConnectorId = $a.name.ToLower(); DisplayName = $a.properties.displayName; Tier = $a.properties.tier
                           Publisher = $a.properties.publisher; IsCustom = [bool]$a.properties.isCustomApi
                           ReleaseTag = Get-PPGovProp $a 'properties.metadata.source'; Description = ([string]$a.properties.description) -replace '\s+', ' ' }
    }
}

function Get-PPGovApps {
    param([Parameter(Mandatory)]$Environment)
    $u = "$script:PApi/providers/Microsoft.PowerApps/scopes/admin/environments/$($Environment.EnvironmentId)/apps?api-version=2016-11-01"
    foreach ($a in (Invoke-PPGovApi -Scope $script:Scopes.PowerApps -Uri $u -All)) {
        $p = $a.properties
        $refs = @()
        if ($p.connectionReferences) { $refs = @($p.connectionReferences.PSObject.Properties | ForEach-Object { $_.Value }) }
        [pscustomobject]@{
            EnvironmentId = $Environment.EnvironmentId; Environment = $Environment.DisplayName
            AppId = $a.name; DisplayName = $p.displayName; AppType = $p.appType; Description = $p.description
            OwnerId = Get-PPGovProp $p 'owner.id'; OwnerName = Get-PPGovProp $p 'owner.displayName'; OwnerUPN = Get-PPGovProp $p 'owner.userPrincipalName'
            CreatedTime = $p.createdTime; LastModifiedTime = $p.lastModifiedTime; LastPublishTime = $p.lastPublishTime; AppVersion = $p.appVersion
            LastModifiedBy = Get-PPGovProp $p 'lastModifiedBy.userPrincipalName'
            SharedUsers = [int]$p.sharedUsersCount; SharedGroups = [int]$p.sharedGroupsCount
            IsFeatured = [bool]$p.isFeaturedApp; IsHero = [bool]$p.isHeroApp; BypassConsent = [bool]$p.bypassConsent
            Connectors = (@($refs | ForEach-Object { Get-PPGovLastSegment $_.id } | Where-Object { $_ } | Sort-Object -Unique) -join '; ')
            ConnectorNames = (@($refs | ForEach-Object { $_.displayName } | Sort-Object -Unique) -join '; ')
            UsesPremium = [bool](@($refs | Where-Object { $_.apiTier -eq 'Premium' -or $_.isCustomApiConnection }).Count)
            UsesCustomConnector = [bool](@($refs | Where-Object { $_.isCustomApiConnection }).Count)
            UsesOnPremGateway = [bool](@($refs | Where-Object { $_.isOnPremiseConnection }).Count)
            PlayUri = $p.appPlayUri
        }
    }
}

function Get-PPGovAppShares {
    param([Parameter(Mandatory)][string]$EnvironmentId, [Parameter(Mandatory)][string]$AppId)
    $u = "$script:PApi/providers/Microsoft.PowerApps/scopes/admin/environments/$EnvironmentId/apps/$AppId/permissions?api-version=2016-11-01"
    foreach ($r in (Invoke-PPGovApi -Scope $script:Scopes.PowerApps -Uri $u -All)) {
        $pr = $r.properties.principal
        [pscustomobject]@{ EnvironmentId = $EnvironmentId; AppId = $AppId; Role = $r.properties.roleName
                           PrincipalType = $pr.type; PrincipalId = $pr.id; PrincipalName = (@($pr.displayName, $pr.email) | Where-Object { $_ } | Select-Object -First 1)
                           Email = $pr.email; SharedOn = $r.properties.createdOn }
    }
}

function Get-PPGovFlows {
    param([Parameter(Mandatory)]$Environment)
    $u = "$script:FApi/providers/Microsoft.ProcessSimple/scopes/admin/environments/$($Environment.EnvironmentId)/v2/flows?api-version=2016-11-01"
    foreach ($f in (Invoke-PPGovApi -Scope $script:Scopes.Flow -Uri $u -All)) {
        $p = $f.properties
        [pscustomobject]@{
            EnvironmentId = $Environment.EnvironmentId; Environment = $Environment.DisplayName
            FlowId = $f.name; DisplayName = $p.displayName; State = $p.state; SuspensionReason = $p.flowSuspensionReason
            CreatorId = (@((Get-PPGovProp $p 'creator.objectId'), (Get-PPGovProp $p 'creator.userId')) | Where-Object { $_ } | Select-Object -First 1)
            CreatorType = Get-PPGovProp $p 'creator.userType'
            CreatedTime = $p.createdTime; LastModifiedTime = $p.lastModifiedTime
            WorkflowEntityId = $p.workflowEntityId; IsSolutionAware = [bool]$p.workflowEntityId; IsManaged = [bool]$p.isManaged
            FailureAlerts = [bool]$p.flowFailureAlertSubscribed
            # filled by Get-PPGovFlowDetail:
            TriggerType = $null; TriggerConnector = $null; Connectors = $null; UsesPremium = $null; ActionCount = $null
            HttpOutbound = $null; HttpTrigger = $null; HttpTriggerAuth = $null; SharingType = $null; DataverseOwnerId = $null
        }
    }
}

function Find-PPGovHttpNodes {
    # Recursive walk of a flow definition. Adds HTTP calls to $Http and connector ids to $Conns.
    param($Node, [string]$Path, [System.Collections.Generic.List[object]]$Http, [System.Collections.Generic.HashSet[string]]$Conns, [hashtable]$RefMap)
    if ($null -eq $Node) { return }
    if ($Node -is [System.Collections.IEnumerable] -and $Node -isnot [string] -and $Node -isnot [System.Management.Automation.PSCustomObject]) {
        foreach ($i in $Node) { Find-PPGovHttpNodes $i $Path $Http $Conns $RefMap }; return
    }
    if ($Node -isnot [System.Management.Automation.PSCustomObject]) { return }
    foreach ($p in $Node.PSObject.Properties) {
        $v = $p.Value
        if ($v -is [System.Management.Automation.PSCustomObject] -and $v.PSObject.Properties['type'] -and $v.type -is [string]) {
            $t = $v.type; $in = $v.inputs
            $here = if ($Path) { "$Path/$($p.Name)" } else { $p.Name }
            switch -Regex ($t) {
                '^Http$' {
                    [void]$Conns.Add('builtin:http')
                    $Http.Add([pscustomobject]@{ Action = $p.Name; Path = $here; Kind = 'HTTP (built-in)'; Direction = 'Outbound'; Method = [string](Get-PPGovProp $in 'method'); Uri = [string](Get-PPGovProp $in 'uri'); Auth = [string](Get-PPGovProp $in 'authentication.type') })
                }
                '^HttpWebhook$' {
                    [void]$Conns.Add('builtin:httpwebhook')
                    $Http.Add([pscustomobject]@{ Action = $p.Name; Path = $here; Kind = 'HTTP Webhook (subscribe)'; Direction = 'Outbound'; Method = [string](Get-PPGovProp $in 'subscribe.method'); Uri = [string](Get-PPGovProp $in 'subscribe.uri'); Auth = [string](Get-PPGovProp $in 'subscribe.authentication.type') })
                    $un = [string](Get-PPGovProp $in 'unsubscribe.uri')
                    if ($un) { $Http.Add([pscustomobject]@{ Action = $p.Name; Path = $here; Kind = 'HTTP Webhook (unsubscribe)'; Direction = 'Outbound'; Method = [string](Get-PPGovProp $in 'unsubscribe.method'); Uri = $un; Auth = '' }) }
                }
                '^Request$' {
                    if (-not $v.kind -or [string]$v.kind -match '^(?i)http$') {
                        [void]$Conns.Add('builtin:request')
                        $a = [string](Get-PPGovProp $in 'triggerAuthenticationType'); if (-not $a) { $a = 'Anyone (not set)' }
                        $Http.Add([pscustomobject]@{ Action = $p.Name; Path = $here; Kind = 'When a HTTP request is received (trigger)'; Direction = 'Inbound'; Method = [string](Get-PPGovProp $in 'method'); Uri = '(generated callback URL)'; Auth = $a })
                    }
                }
                '^(OpenApiConnection|ApiConnection|OpenApiConnectionWebhook|ApiConnectionWebhook|OpenApiConnectionNotification)$' {
                    $api = Get-PPGovLastSegment (Get-PPGovProp $in 'host.apiId')
                    if (-not $api) { $cn = [string](Get-PPGovProp $in 'host.connectionName'); if ($cn -and $RefMap.ContainsKey($cn)) { $api = $RefMap[$cn] } }
                    if (-not $api) { $h = (Get-PPGovProp $in 'host') | ConvertTo-Json -Depth 5 -Compress; if ($h -match "\['(shared_[^']+)'\]") { $api = $Matches[1].ToLower() } }
                    if ($api) { [void]$Conns.Add($api) }
                    if ($api -match 'webcontents') {
                        $url = ''; $method = ''
                        if ($in.parameters) {
                            $up = $in.parameters.PSObject.Properties | Where-Object { $_.Name -match 'url' } | Select-Object -First 1
                            $mp = $in.parameters.PSObject.Properties | Where-Object { $_.Name -match 'method' } | Select-Object -First 1
                            if ($up) { $url = [string]$up.Value }; if ($mp) { $method = [string]$mp.Value }
                        }
                        $Http.Add([pscustomobject]@{ Action = $p.Name; Path = $here; Kind = 'HTTP with Microsoft Entra ID (connector)'; Direction = 'Outbound'; Method = $method; Uri = $url; Auth = 'Entra ID (connection)' })
                    }
                }
            }
            Find-PPGovHttpNodes $v $here $Http $Conns $RefMap
        } else {
            Find-PPGovHttpNodes $v $Path $Http $Conns $RefMap
        }
    }
}

function Get-PPGovUriInfo {
    param([string]$Uri)
    $r = [ordered]@{ Host = ''; UriKind = 'Static'; EnvVars = '' }
    if ([string]::IsNullOrWhiteSpace($Uri)) { $r.UriKind = 'Empty'; return $r }
    if ($Uri -match '@\{|^@|parameters\(|variables\(|body\(|outputs\(|triggerBody\(') { $r.UriKind = 'Dynamic' }
    $r.EnvVars = (@([regex]::Matches($Uri, "parameters\('([^']+)'\)") | ForEach-Object { $_.Groups[1].Value }) | Sort-Object -Unique) -join '; '
    $m = [regex]::Match($Uri, '^(?<s>https?)://(?<h>[^/\?@\{\}''"]+)', 'IgnoreCase')
    if ($m.Success) { $r.Host = ($m.Groups['s'].Value + '://' + $m.Groups['h'].Value).ToLower() } elseif ($r.UriKind -eq 'Dynamic') { $r.Host = '(dynamic)' }
    return $r
}

function Get-PPGovFlowDetail {
    # Gets one flow definition and pulls out the trigger, connectors and HTTP calls.
    param([Parameter(Mandatory)]$Flow, [hashtable]$Tiers, $Response)
    if ($Response) { $d = $Response }
    else {
        $u = "$script:FApi/providers/Microsoft.ProcessSimple/scopes/admin/environments/$($Flow.EnvironmentId)/flows/$($Flow.FlowId)?api-version=2016-11-01"
        $d = Invoke-PPGovApi -Scope $script:Scopes.Flow -Uri $u
    }
    $p = $d.properties
    $refMap = @{}
    if ($p.connectionReferences) {
        foreach ($cr in $p.connectionReferences.PSObject.Properties) {
            $id = Get-PPGovLastSegment (@((Get-PPGovProp $cr.Value 'id'), (Get-PPGovProp $cr.Value 'apiDefinition.name'), (Get-PPGovProp $cr.Value 'api.name'), $cr.Name) | Where-Object { $_ } | Select-Object -First 1)
            $refMap[$cr.Name] = $id
        }
    }
    $http = New-Object System.Collections.Generic.List[object]
    $conns = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($v in $refMap.Values) { if ($v) { [void]$conns.Add($v) } }
    $def = $p.definition
    if ($def) { Find-PPGovHttpNodes $def.triggers 'triggers' $http $conns $refMap; Find-PPGovHttpNodes $def.actions 'actions' $http $conns $refMap }
    $trig = @($p.definitionSummary.triggers) | Select-Object -First 1
    $Flow.TriggerType = (@([string]$trig.type, [string]$trig.kind) | Where-Object { $_ }) -join '/'
    $Flow.TriggerConnector = Get-PPGovLastSegment (Get-PPGovProp $trig 'api.id')
    $Flow.ActionCount = @($p.definitionSummary.actions).Count
    $Flow.Connectors = (@($conns) | Sort-Object) -join '; '
    $Flow.UsesPremium = [bool](@($conns | Where-Object { $Tiers -and $Tiers[$_] -eq 'Premium' }).Count -or @($conns | Where-Object { $_ -like 'builtin:*' }).Count)
    $Flow.HttpOutbound = @($http | Where-Object { $_.Direction -eq 'Outbound' }).Count
    $Flow.HttpTrigger = [bool](@($http | Where-Object { $_.Direction -eq 'Inbound' }).Count)
    $Flow.HttpTriggerAuth = (@($http | Where-Object { $_.Direction -eq 'Inbound' } | ForEach-Object { $_.Auth }) -join '; ')
    $Flow.SharingType = $p.sharingType
    $Flow.DataverseOwnerId = Get-PPGovProp $p 'owningUser.id'   # Dataverse systemuserid, not the Entra object id
    $rows = foreach ($h in $http) {
        $ui = Get-PPGovUriInfo $h.Uri
        if ($h.Direction -eq 'Inbound') { $ui.UriKind = 'Callback'; $ui.Host = '' }
        [pscustomobject]@{
            EnvironmentId = $Flow.EnvironmentId; Environment = $Flow.Environment; FlowId = $Flow.FlowId; Flow = $Flow.DisplayName; FlowState = $Flow.State
            Direction = $h.Direction; Kind = $h.Kind; Method = $h.Method; Host = $ui.Host; UriKind = $ui.UriKind; Uri = $h.Uri
            EnvVars = $ui.EnvVars; Auth = $h.Auth; ActionPath = $h.Path; CreatorId = $Flow.CreatorId
        }
    }
    return @{ Flow = $Flow; Http = @($rows); Definition = $def }
}

function Get-PPGovFlowDefinitionsParallel {
    # Reads flow definitions in parallel using a runspace pool. Returns FlowId -> response.
    param([Parameter(Mandatory)][object[]]$Flows, [int]$Throttle = 8)
    $results = @{}
    if (-not $Flows.Count) { return $results }
    $pool = [runspacefactory]::CreateRunspacePool(1, [math]::Max(1, $Throttle)); $pool.Open()
    $worker = {
        param($Uri, $Token)
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $attempt = 0
        while ($true) {
            try { return (Invoke-RestMethod -Uri $Uri -Headers @{ Authorization = "Bearer $Token"; Accept = 'application/json' } -ErrorAction Stop) }
            catch {
                $c = 0; try { $c = [int]$_.Exception.Response.StatusCode } catch { }
                if (($c -eq 429 -or $c -ge 500) -and $attempt -lt 6) { $attempt++; Start-Sleep -Seconds ([int][math]::Min(60, [math]::Pow(2, $attempt))); continue }
                return [pscustomobject]@{ __error = "HTTP $c $($_.Exception.Message)"; __status = $c }
            }
        }
    }
    try {
        for ($i = 0; $i -lt $Flows.Count; $i += 200) {
            $chunk = $Flows[$i..([math]::Min($i + 199, $Flows.Count - 1))]
            $token = Get-PPGovToken -Scope $script:Scopes.Flow     # refreshed per 200 flows
            $jobs = foreach ($f in $chunk) {
                $u = "$script:FApi/providers/Microsoft.ProcessSimple/scopes/admin/environments/$($f.EnvironmentId)/flows/$($f.FlowId)?api-version=2016-11-01"
                $ps = [powershell]::Create(); $ps.RunspacePool = $pool
                [void]$ps.AddScript($worker).AddArgument($u).AddArgument($token)
                [pscustomobject]@{ Id = $f.FlowId; PS = $ps; Handle = $ps.BeginInvoke() }
            }
            $done = 0
            foreach ($j in $jobs) {
                $out = $j.PS.EndInvoke($j.Handle)
                $results[$j.Id] = if ($out -and $out.Count) { $out[0] } else { $null }
                $j.PS.Dispose(); $done++
                if ((($i + $done) % 50) -eq 0) { Write-PPGovLog ("    flow definitions {0}/{1}" -f ($i + $done), $Flows.Count) }
            }
        }
    } finally { $pool.Close(); $pool.Dispose() }
    return $results
}

function Get-PPGovConnections {
    param([Parameter(Mandatory)]$Environment)
    $u = "$script:PApi/providers/Microsoft.PowerApps/scopes/admin/environments/$($Environment.EnvironmentId)/connections?api-version=2016-11-01"
    foreach ($c in (Invoke-PPGovApi -Scope $script:Scopes.PowerApps -Uri $u -All)) {
        $p = $c.properties
        [pscustomobject]@{
            EnvironmentId = $Environment.EnvironmentId; Environment = $Environment.DisplayName; ConnectionId = $c.name
            Connector = Get-PPGovLastSegment $p.apiId; DisplayName = $p.displayName; AccountName = $p.accountName
            Status = (@($p.statuses | ForEach-Object { $_.status }) -join '; ')
            CreatedByUPN = Get-PPGovProp $p 'createdBy.userPrincipalName'; CreatedById = Get-PPGovProp $p 'createdBy.id'
            CreatedTime = $p.createdTime; LastModifiedTime = $p.lastModifiedTime; ExpirationTime = $p.expirationTime
            AllowSharing = $p.allowSharing; IsSso = $p.isSsoConnection
        }
    }
}

function Get-PPGovCustomConnectors {
    param([Parameter(Mandatory)]$Environment)
    $u = "$script:PApi/providers/Microsoft.PowerApps/scopes/admin/environments/$($Environment.EnvironmentId)/apis?api-version=2016-11-01"
    foreach ($a in (Invoke-PPGovApi -Scope $script:Scopes.PowerApps -Uri $u -All)) {
        $p = $a.properties
        if (-not $p.isCustomApi) { continue }
        [pscustomobject]@{
            EnvironmentId = $Environment.EnvironmentId; Environment = $Environment.DisplayName; ConnectorId = $a.name; DisplayName = $p.displayName
            BackendUrl = (@((Get-PPGovProp $p 'backendService.serviceUrl'), (Get-PPGovProp $p 'apiDefinitions.originalSwaggerUrl')) | Where-Object { $_ } | Select-Object -First 1)
            CreatedBy = (@((Get-PPGovProp $p 'createdBy.userPrincipalName'), (Get-PPGovProp $p 'createdBy.displayName')) | Where-Object { $_ } | Select-Object -First 1)
            CreatedTime = $p.createdTime; ChangedTime = $p.changedTime; AuthType = (Get-PPGovProp $p 'connectionParameters.token.oAuthSettings.identityProvider')
            IsSolutionAware = [bool]$p.xrmConnectorId
        }
    }
}
#endregion

#region Collectors: Dataverse (per environment, optional)
function Invoke-PPGovDataverse {
    param([Parameter(Mandatory)][string]$Url, [Parameter(Mandatory)][string]$Path)
    $base = $Url.TrimEnd('/')
    Invoke-PPGovApi -Scope "$base/.default" -Uri "$base/api/data/v9.2/$Path" -All -Headers @{ Prefer = 'odata.include-annotations="OData.Community.Display.V1.FormattedValue",odata.maxpagesize=5000' }
}

function Get-PPGovDataverseInventory {
    # Dataverse data for one environment: agents, desktop flows, solutions, env variables,
    # connection references, users/roles, teams, audit settings and flow run counts.
    param([Parameter(Mandatory)]$Environment, [int]$RunHistoryDays = 30, [System.Collections.Generic.List[object]]$Errors)
    $url = $Environment.DataverseUrl; $env = $Environment.DisplayName; $eid = $Environment.EnvironmentId
    $fv = 'OData.Community.Display.V1.FormattedValue'
    $out = @{ Bots = @(); DesktopFlows = @(); Solutions = @(); EnvVars = @(); ConnRefs = @(); DisabledUsers = @(); FlowRuns = @(); Users = @(); Teams = @(); Audit = @() }

    $out.Bots = @(Invoke-PPGovSafe "Dataverse bots ($env)" {
        foreach ($b in (Invoke-PPGovDataverse $url 'bots?$select=botid,name,schemaname,statecode,publishedon,createdon,modifiedon,_ownerid_value,authenticationmode,accesscontrolpolicy,language')) {
            [pscustomobject]@{ EnvironmentId = $eid; Environment = $env; BotId = $b.botid; Name = $b.name; SchemaName = $b.schemaname
                State = $b."statecode@$fv"; PublishedOn = $b.publishedon; CreatedOn = $b.createdon; ModifiedOn = $b.modifiedon
                Owner = $b."_ownerid_value@$fv"; AuthenticationMode = $b."authenticationmode@$fv"; AuthenticationModeValue = $b.authenticationmode
                AccessControl = $b."accesscontrolpolicy@$fv"; NoAuthentication = ($b.authenticationmode -eq 1) }
        } } $Errors)

    $out.DesktopFlows = @(Invoke-PPGovSafe "Dataverse desktop flows ($env)" {
        foreach ($w in (Invoke-PPGovDataverse $url 'workflows?$select=workflowid,name,statecode,createdon,modifiedon,_ownerid_value,ismanaged&$filter=category eq 6')) {
            [pscustomobject]@{ EnvironmentId = $eid; Environment = $env; WorkflowId = $w.workflowid; Name = $w.name; State = $w."statecode@$fv"
                Owner = $w."_ownerid_value@$fv"; CreatedOn = $w.createdon; ModifiedOn = $w.modifiedon; IsManaged = $w.ismanaged }
        } } $Errors)

    $out.Solutions = @(Invoke-PPGovSafe "Dataverse solutions ($env)" {
        foreach ($s in (Invoke-PPGovDataverse $url 'solutions?$select=friendlyname,uniquename,ismanaged,version,installedon,modifiedon,_publisherid_value&$filter=isvisible eq true')) {
            [pscustomobject]@{ EnvironmentId = $eid; Environment = $env; Name = $s.friendlyname; UniqueName = $s.uniquename; IsManaged = $s.ismanaged
                Version = $s.version; InstalledOn = $s.installedon; ModifiedOn = $s.modifiedon; Publisher = $s."_publisherid_value@$fv" }
        } } $Errors)

    $out.EnvVars = @(Invoke-PPGovSafe "Dataverse environment variables ($env)" {
        $vals = @{}
        foreach ($v in (Invoke-PPGovDataverse $url 'environmentvariablevalues?$select=value,_environmentvariabledefinitionid_value')) { $vals[[string]$v._environmentvariabledefinitionid_value] = $v.value }
        foreach ($d in (Invoke-PPGovDataverse $url 'environmentvariabledefinitions?$select=environmentvariabledefinitionid,schemaname,displayname,type,defaultvalue')) {
            $cur = $vals[[string]$d.environmentvariabledefinitionid]
            [pscustomobject]@{ EnvironmentId = $eid; Environment = $env; SchemaName = $d.schemaname; DisplayName = $d.displayname; Type = $d."type@$fv"
                DefaultValue = $d.defaultvalue; CurrentValue = $cur; EffectiveValue = if ($null -ne $cur) { $cur } else { $d.defaultvalue } }
        } } $Errors)

    $out.ConnRefs = @(Invoke-PPGovSafe "Dataverse connection references ($env)" {
        foreach ($c in (Invoke-PPGovDataverse $url 'connectionreferences?$select=connectionreferencelogicalname,connectionreferencedisplayname,connectorid,connectionid,_ownerid_value')) {
            [pscustomobject]@{ EnvironmentId = $eid; Environment = $env; LogicalName = $c.connectionreferencelogicalname; DisplayName = $c.connectionreferencedisplayname
                Connector = Get-PPGovLastSegment $c.connectorid; ConnectionId = $c.connectionid; Owner = $c."_ownerid_value@$fv"; Unbound = -not $c.connectionid }
        } } $Errors)

    $out.DisabledUsers = @(Invoke-PPGovSafe "Dataverse disabled users ($env)" {
        foreach ($u in (Invoke-PPGovDataverse $url 'systemusers?$select=fullname,internalemailaddress,azureactivedirectoryobjectid&$filter=isdisabled eq true and accessmode ne 3 and accessmode ne 5')) {
            [pscustomobject]@{ EnvironmentId = $eid; FullName = $u.fullname; Email = $u.internalemailaddress; ObjectId = $u.azureactivedirectoryobjectid }
        } } $Errors)


    $out.Users = @(Invoke-PPGovSafe "Dataverse users and roles ($env)" {
        $q = 'systemusers?$select=fullname,domainname,internalemailaddress,isdisabled,accessmode,applicationid,azureactivedirectoryobjectid,islicensed,_businessunitid_value,createdon,_createdby_value&$expand=systemuserroles_association($select=name)'
        foreach ($u in (Invoke-PPGovDataverse $url $q)) {
            $roles = @($u.systemuserroles_association | ForEach-Object { $_.name } | Sort-Object -Unique)
            $isApp = [bool]$u.applicationid
            if ($u.accessmode -in 3, 5 -and -not $roles.Count) { continue }   # skip support / delegated-admin system accounts with no roles
            [pscustomobject]@{ EnvironmentId = $eid; Environment = $env; Type = if ($isApp) { 'Application user' } else { 'User' }
                Name = $u.fullname; UPN = $u.domainname; Email = $u.internalemailaddress; ApplicationId = $u.applicationid
                ObjectId = $u.azureactivedirectoryobjectid; Enabled = -not $u.isdisabled; AccessMode = $u."accessmode@$fv"
                Licensed = $u.islicensed; BusinessUnit = $u."_businessunitid_value@$fv"; Roles = ($roles -join '; '); RoleCount = $roles.Count
                SystemAdministrator = ($roles -contains 'System Administrator')
                CreatedOn = $u.createdon; CreatedBy = $u."_createdby_value@$fv"
                AppOwner = ''
                # App users all get a '# ' name prefix in Dataverse, so check who created them instead.
                # Platform app users are created by SYSTEM/INTEGRATION. Checked again against Entra ID later.
                IsSystem = $(if ($isApp) { [string]$u."_createdby_value@$fv" -match '^\s*$|^\s*(SYSTEM|INTEGRATION|#)' }
                             else { [string]$u.fullname -match '^\s*#' -or [string]$u.fullname -in 'SYSTEM', 'INTEGRATION' -or $u.accessmode -in 3, 5 }) }
        } } $Errors)

    $out.Teams = @(Invoke-PPGovSafe "Dataverse teams ($env)" {
        foreach ($t in (Invoke-PPGovDataverse $url 'teams?$select=name,teamtype,azureactivedirectoryobjectid,membershiptype,isdefault&$expand=teamroles_association($select=name)')) {
            $roles = @($t.teamroles_association | ForEach-Object { $_.name } | Sort-Object -Unique)
            if (-not $roles.Count -and $t.isdefault) { continue }
            [pscustomobject]@{ EnvironmentId = $eid; Environment = $env; Team = $t.name; TeamType = $t."teamtype@$fv"; MembershipType = $t."membershiptype@$fv"
                EntraGroupId = $t.azureactivedirectoryobjectid; Roles = ($roles -join '; '); IsDefault = $t.isdefault }
        } } $Errors)

    $out.Audit = @(Invoke-PPGovSafe "Dataverse audit settings ($env)" {
        $org = $null
        try { $orgs = Invoke-PPGovDataverse $url 'organizations?$select=isauditenabled,auditretentionperiodv2,isuseraccessauditenabled,useraccessauditinginterval,isreadauditenabled' }
        catch { $orgs = Invoke-PPGovDataverse $url 'organizations?$select=isauditenabled,auditretentionperiodv2,isuseraccessauditenabled,useraccessauditinginterval' }
        $org = @($orgs | ForEach-Object { $_ })[0]
        $tables = @()
        try { $defs = Invoke-PPGovDataverse $url 'EntityDefinitions?$select=LogicalName,IsAuditEnabled,IsCustomEntity'; $tables = @($defs | ForEach-Object { $_ } | Where-Object { Get-PPGovProp $_ 'IsAuditEnabled.Value' }) } catch { }
        $ret = $org.auditretentionperiodv2
        [pscustomobject]@{ EnvironmentId = $eid; Environment = $env; AuditEnabled = $org.isauditenabled
            AuditRetention = if ($null -eq $ret) { '' } elseif ($ret -eq -1) { 'Forever' } else { "$ret days" }
            LogAccess = $org.isuseraccessauditenabled; LogReadAccess = $org.isreadauditenabled
            AuditedTables = $tables.Count; AuditedCustomTables = @($tables | Where-Object IsCustomEntity).Count
            AuditedTableNames = (@($tables | ForEach-Object { $_.LogicalName } | Sort-Object) -join '; ') }
        } $Errors)

    if ($RunHistoryDays -gt 0) {
        $since = (Get-Date).ToUniversalTime().AddDays(-$RunHistoryDays).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $out.FlowRuns = @(Invoke-PPGovSafe "Dataverse flow run history ($env)" {
            $runs = Invoke-PPGovDataverse $url "flowruns?`$select=status,starttime,_workflow_value&`$filter=starttime ge $since"
            foreach ($g in ($runs | Group-Object _workflow_value)) {
                $st = $g.Group | Group-Object status
                [pscustomobject]@{ EnvironmentId = $eid; WorkflowEntityId = $g.Name; Runs = $g.Count
                    Succeeded = [int](@($st | Where-Object Name -eq 'Succeeded' | ForEach-Object Count) | Select-Object -First 1)
                    Failed = [int](@($st | Where-Object Name -eq 'Failed' | ForEach-Object Count) | Select-Object -First 1)
                    LastRun = ($g.Group | Sort-Object starttime -Descending | Select-Object -First 1).starttime }
            } } $Errors)
    }
    return $out
}
#endregion

#region Collectors: Microsoft Graph
function Resolve-PPGovUsers {
    # Looks up users in Entra ID. Anything not found is treated as deleted.
    param([string[]]$ObjectIds, [System.Collections.Generic.List[object]]$Errors)
    $ids = @($ObjectIds | Where-Object { $_ -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' } | ForEach-Object { $_.ToLower() } | Sort-Object -Unique)
    $result = @{}
    $withSignIn = $true
    for ($i = 0; $i -lt $ids.Count; $i += 15) {
        $chunk = $ids[$i..([math]::Min($i + 14, $ids.Count - 1))]
        $filter = 'id in (' + (($chunk | ForEach-Object { "'$_'" }) -join ',') + ')'
        $sel = 'id,displayName,userPrincipalName,mail,accountEnabled,department,jobTitle,userType,createdDateTime'
        if ($withSignIn) { $sel += ',signInActivity' }
        $u = "https://graph.microsoft.com/v1.0/users?`$filter=$([Uri]::EscapeDataString($filter))&`$select=$sel"
        try { $users = Invoke-PPGovApi -Scope $script:Scopes.Graph -Uri $u -All }
        catch {
            if ($withSignIn -and $_.Exception.Data['StatusCode'] -in 400, 403) {
                Write-PPGovLog 'Graph signInActivity not available (needs AuditLog.Read.All + Entra ID P1) - continuing without last sign-in.' 'Warn'
                $withSignIn = $false; $i -= 15; continue
            }
            if ($null -ne $Errors) { $Errors.Add([pscustomobject]@{ Area = 'Graph users'; Status = $_.Exception.Data['StatusCode']; Message = $_.Exception.Message }) }
            break
        }
        foreach ($x in $users) {
            $result[$x.id.ToLower()] = [pscustomobject]@{
                ObjectId = $x.id; DisplayName = $x.displayName; UPN = $x.userPrincipalName; Mail = $x.mail; Enabled = $x.accountEnabled
                Department = $x.department; JobTitle = $x.jobTitle; UserType = $x.userType; Created = $x.createdDateTime
                LastSignIn = Get-PPGovProp $x 'signInActivity.lastSignInDateTime'; Status = if ($x.accountEnabled) { 'Active' } else { 'Disabled' }
            }
        }
    }
    # remaining ids: not a user (group / service principal) or deleted
    $missing = @($ids | Where-Object { -not $result.ContainsKey($_) })
    for ($i = 0; $i -lt $missing.Count; $i += 1000) {
        $chunk = $missing[$i..([math]::Min($i + 999, $missing.Count - 1))]
        try {
            $objs = Invoke-PPGovApi -Scope $script:Scopes.Graph -Uri 'https://graph.microsoft.com/v1.0/directoryObjects/getByIds' -Method POST -Body @{ ids = @($chunk); types = @('group', 'servicePrincipal') } -All
            foreach ($o in $objs) {
                $t = ([string]$o.'@odata.type') -replace '#microsoft.graph.', ''
                $result[$o.id.ToLower()] = [pscustomobject]@{ ObjectId = $o.id; DisplayName = $o.displayName; UPN = $o.appId; Mail = $o.mail; Enabled = $true; Department = ''; JobTitle = ''
                    UserType = $t; Created = ''; LastSignIn = ''; Status = 'Active' }
            }
        } catch { }
    }
    foreach ($id in $ids) {
        if (-not $result.ContainsKey($id)) {
            $result[$id] = [pscustomobject]@{ ObjectId = $id; DisplayName = ''; UPN = ''; Mail = ''; Enabled = $false; Department = ''; JobTitle = ''; UserType = ''; Created = ''; LastSignIn = ''; Status = 'Deleted/NotFound' }
        }
    }
    return $result
}

function Get-PPGovGroupNames {
    param([string[]]$GroupIds)
    $ids = @($GroupIds | Where-Object { $_ } | Sort-Object -Unique)
    $map = @{}
    if (-not $ids.Count) { return $map }
    try {
        $objs = Invoke-PPGovApi -Scope $script:Scopes.Graph -Uri 'https://graph.microsoft.com/v1.0/directoryObjects/getByIds' -Method POST -Body @{ ids = $ids; types = @('group') } -All
        foreach ($o in $objs) { $map[$o.id.ToLower()] = $o.displayName }
    } catch { }
    return $map
}

function Get-PPGovAppOwners {
    # Looks up who owns each app (Microsoft / this tenant / third party).
    # Needs Graph Application.Read.All. Returns $null if that is not granted.
    param([string[]]$AppIds, $Errors)
    $ids = @($AppIds | Where-Object { $_ } | ForEach-Object { $_.ToLower() } | Sort-Object -Unique)
    $map = @{}
    if (-not $ids.Count) { return $map }
    $msTenants = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47', '33e01921-4d64-4f8c-a055-5bdaffd5e33d', 'cdc5aeea-15c5-4db6-b079-fcadd2505dc2'
    $own = ([string]$script:PPGov.TenantId).ToLower()
    for ($i = 0; $i -lt $ids.Count; $i += 15) {
        $chunk = $ids[$i..([Math]::Min($i + 14, $ids.Count - 1))]
        $f = "appId in ({0})" -f (($chunk | ForEach-Object { "'$_'" }) -join ',')
        try {
            $sps = Invoke-PPGovApi -Scope $script:Scopes.Graph -Uri ("https://graph.microsoft.com/v1.0/servicePrincipals?`$select=appId,displayName,appOwnerOrganizationId,publisherName&`$filter=" + [uri]::EscapeDataString($f)) -All
        } catch {
            if ($null -ne $Errors) { $Errors.Add([pscustomobject]@{ Area = 'Application user owner check (Graph)'; Status = 403; Message = "Application.Read.All not granted: $($_.Exception.Message)" }) }
            Write-PPGovLog 'Application user owner check skipped (Graph Application.Read.All not granted). Using the created-by rule instead.' 'Warn'
            return $null
        }
        foreach ($sp in $sps) {
            $o = ([string]$sp.appOwnerOrganizationId).ToLower()
            $owner = if ($o -in $msTenants) { 'Microsoft' } elseif ($o -eq $own) { 'This tenant' } elseif ($o) { 'Third party' } else { 'Unknown' }
            $map[([string]$sp.appId).ToLower()] = @{ Owner = $owner; Publisher = $sp.publisherName; Name = $sp.displayName }
        }
    }
    return $map
}
#endregion

#region Orchestration
function Invoke-PPGovCollection {
    <#
    .SYNOPSIS Collects everything into one snapshot object (no files written).
    #>
    param(
        [string[]]$Environments,
        [switch]$SkipInventory,
        [switch]$SkipFlowDefinitions,
        [switch]$IncludeAppShares,
        [switch]$IncludeDataverse,
        [int]$RunHistoryDays = 30,
        [switch]$SkipGraph,
        [int]$Throttle = 8
    )
    $errors = New-Object System.Collections.Generic.List[object]
    $S = [ordered]@{
        Meta = [ordered]@{ CollectedAt = (Get-Date).ToString('s'); Account = $script:PPGov.Account; TenantId = $script:PPGov.TenantId; ClientId = $script:PPGov.ClientId; Mode = $script:PPGov.Mode; TenantName = ''; Version = $script:ModuleVersion }
        Environments = @(); TenantSettings = @(); DlpPolicies = @(); Advisor = @(); Inventory = @(); ConnectorCatalog = @()
        Apps = @(); AppShares = @(); Flows = @(); HttpEndpoints = @(); Connections = @(); CustomConnectors = @()
        Bots = @(); DesktopFlows = @(); Solutions = @(); EnvVars = @(); ConnRefs = @(); DisabledUsers = @(); FlowRuns = @(); EnvUsers = @(); EnvTeams = @(); EnvAudit = @()
        AdvisorResources = @(); TenantCapacity = $null; Licenses = @(); Users = @(); Errors = $errors
    }
    Write-PPGovLog 'Environments...'
    $envs = @(Invoke-PPGovSafe 'Environments' { Get-PPGovEnvironments } $errors)
    if ($Environments) { $envs = @($envs | Where-Object { $Environments -contains $_.EnvironmentId -or $Environments -contains $_.DisplayName }) }
    $S.Environments = $envs
    Write-PPGovLog ("  {0} environments" -f $envs.Count)

    Write-PPGovLog 'Tenant settings, data policies, Advisor...'
    $S.TenantSettings = @(Invoke-PPGovSafe 'Tenant settings' { Get-PPGovTenantSettings } $errors)
    $S.DlpPolicies = @(Invoke-PPGovSafe 'Data policies' { Get-PPGovDlpPolicies } $errors)
    $advRes = New-Object System.Collections.Generic.List[object]
    $S.Advisor = @(Invoke-PPGovSafe 'Advisor recommendations' { Get-PPGovAdvisor -WithResources -ResourcesOut $advRes } $errors)
    $S.AdvisorResources = $advRes.ToArray()

    Write-PPGovLog 'Storage capacity and licences...'
    $S.TenantCapacity = Invoke-PPGovSafe 'Storage capacity (licensing API)' { Get-PPGovTenantCapacity } $errors
    if (-not $SkipGraph) { $S.Licenses = @(Invoke-PPGovSafe 'Licences (Graph subscribedSkus)' { Get-PPGovLicenses } $errors) }

    if (-not $SkipInventory -and $script:PPGov.Mode -ne 'Certificate') {
        Write-PPGovLog 'Inventory (Power Platform API)...'
        $S.Inventory = @(Invoke-PPGovSafe 'Inventory' { Get-PPGovInventory } $errors)
        Write-PPGovLog ("  {0} inventory records" -f $S.Inventory.Count)
    } elseif ($script:PPGov.Mode -eq 'Certificate') { Write-PPGovLog 'Inventory API skipped: Microsoft supports it only with delegated (user) sign-in.' 'Warn' }

    $def = $envs | Where-Object IsDefault | Select-Object -First 1
    if (-not $def) { $def = $envs | Select-Object -First 1 }
    $tiers = @{}
    if ($def) {
        $S.ConnectorCatalog = @(Invoke-PPGovSafe 'Connector catalog' { Get-PPGovConnectorCatalog -EnvironmentId $def.EnvironmentId } $errors)
        foreach ($c in $S.ConnectorCatalog) { if ($c -and $c.ConnectorId) { $tiers[$c.ConnectorId] = $c.Tier } }
    }

    $apps = New-Object System.Collections.Generic.List[object]; $shares = New-Object System.Collections.Generic.List[object]
    $flows = New-Object System.Collections.Generic.List[object]; $http = New-Object System.Collections.Generic.List[object]
    $conns = New-Object System.Collections.Generic.List[object]; $custom = New-Object System.Collections.Generic.List[object]
    $dv = @{ Bots = New-Object System.Collections.Generic.List[object]; DesktopFlows = New-Object System.Collections.Generic.List[object]; Solutions = New-Object System.Collections.Generic.List[object]
             EnvVars = New-Object System.Collections.Generic.List[object]; ConnRefs = New-Object System.Collections.Generic.List[object]; DisabledUsers = New-Object System.Collections.Generic.List[object]; FlowRuns = New-Object System.Collections.Generic.List[object]
             Users = New-Object System.Collections.Generic.List[object]; Teams = New-Object System.Collections.Generic.List[object]; Audit = New-Object System.Collections.Generic.List[object] }
    $i = 0
    foreach ($e in $envs) {
        $i++
        Write-PPGovLog ("[{0}/{1}] {2}" -f $i, $envs.Count, $e.DisplayName)
        foreach ($a in @(Invoke-PPGovSafe "Apps ($($e.DisplayName))" { Get-PPGovApps -Environment $e } $errors)) {
            if ($a) { $apps.Add($a)
                if ($IncludeAppShares) { foreach ($sh in @(Invoke-PPGovSafe "App shares ($($a.DisplayName))" { Get-PPGovAppShares -EnvironmentId $e.EnvironmentId -AppId $a.AppId } $errors)) { if ($sh) { $shares.Add($sh) } } } }
        }
        $envFlows = @(@(Invoke-PPGovSafe "Flows ($($e.DisplayName))" { Get-PPGovFlows -Environment $e } $errors) | Where-Object { $_ })
        $defs = @{}
        if (-not $SkipFlowDefinitions -and $envFlows.Count) {
            Write-PPGovLog ("    reading {0} flow definitions ({1} in parallel)..." -f $envFlows.Count, $Throttle)
            $defs = Get-PPGovFlowDefinitionsParallel -Flows $envFlows -Throttle $Throttle
        }
        foreach ($f in $envFlows) {
            if (-not $SkipFlowDefinitions) {
                $resp = $defs[$f.FlowId]
                if ($resp -and $resp.PSObject.Properties['__error']) {
                    $errors.Add([pscustomobject]@{ Area = "Flow definition ($($f.DisplayName))"; Status = $resp.__status; Message = $resp.__error })
                } elseif ($resp) {
                    $r = Invoke-PPGovSafe "Flow definition ($($f.DisplayName))" { Get-PPGovFlowDetail -Flow $f -Tiers $tiers -Response $resp } $errors
                    if ($r -and $r.Http) { foreach ($h in $r.Http) { $http.Add($h) } }
                }
            }
            $flows.Add($f)
        }
        foreach ($c in @(Invoke-PPGovSafe "Connections ($($e.DisplayName))" { Get-PPGovConnections -Environment $e } $errors)) { if ($c) { $conns.Add($c) } }
        foreach ($c in @(Invoke-PPGovSafe "Custom connectors ($($e.DisplayName))" { Get-PPGovCustomConnectors -Environment $e } $errors)) { if ($c) { $custom.Add($c) } }
        if ($IncludeDataverse -and $e.HasDataverse) {
            $d = Get-PPGovDataverseInventory -Environment $e -RunHistoryDays $RunHistoryDays -Errors $errors
            foreach ($k in @($dv.Keys)) { foreach ($x in @($d[$k])) { if ($x) { $dv[$k].Add($x) } } }
        }
    }
    $S.Apps = $apps.ToArray(); $S.AppShares = $shares.ToArray(); $S.Flows = $flows.ToArray(); $S.HttpEndpoints = $http.ToArray()
    $S.Connections = $conns.ToArray(); $S.CustomConnectors = $custom.ToArray()
    foreach ($k in @($dv.Keys)) { $target = switch ($k) { 'Users' { 'EnvUsers' } 'Teams' { 'EnvTeams' } 'Audit' { 'EnvAudit' } default { $k } }; $S[$target] = $dv[$k].ToArray() }

    if (-not $SkipGraph) {
        Write-PPGovLog 'Resolving owners and makers in Entra ID (Graph)...'
        try {
            $org = @(Invoke-PPGovApi -Scope $script:Scopes.Graph -Uri 'https://graph.microsoft.com/v1.0/organization?$select=displayName' -All)[0]
            if ($org) { $S.Meta.TenantName = $org.displayName }
        } catch {
            Write-PPGovLog "Could not read the tenant name: $($_.Exception.Message)" 'Debug'
        }
        $ids = @($S.Apps | ForEach-Object { $_.OwnerId }) + @($S.Flows | ForEach-Object { $_.CreatorId }) + @($S.Inventory | ForEach-Object { $_.OwnerId; $_.CreatedBy }) + @($S.AppShares | Where-Object PrincipalType -eq 'User' | ForEach-Object { $_.PrincipalId })
        $users = Resolve-PPGovUsers -ObjectIds $ids -Errors $errors
        $S.Users = @($users.Values)
        $groups = Get-PPGovGroupNames -GroupIds @($envs | ForEach-Object { $_.SecurityGroupId })
        foreach ($e in $envs) { $e | Add-Member -NotePropertyName SecurityGroupName -NotePropertyValue $(if ($e.SecurityGroupId) { $groups[$e.SecurityGroupId.ToLower()] } else { '' }) -Force }
        $appUsers = @($S.EnvUsers | Where-Object { $_ -and $_.Type -eq 'Application user' })
        if ($appUsers.Count) {
            $owners = Get-PPGovAppOwners -AppIds @($appUsers | ForEach-Object { $_.ApplicationId }) -Errors $errors
            foreach ($au in $appUsers) {
                $hit = if ($null -ne $owners -and $au.ApplicationId) { $owners[([string]$au.ApplicationId).ToLower()] }
                if ($hit) {
                    $au.AppOwner = if ($hit.Owner -eq 'Third party' -and $hit.Publisher) { "Third party ($($hit.Publisher))" } else { $hit.Owner }
                    # hide Microsoft first-party apps only
                    $au.IsSystem = ($hit.Owner -eq 'Microsoft') -or ($hit.Owner -eq 'Unknown' -and $au.IsSystem)
                } elseif ($null -ne $owners) {
                    $au.AppOwner = 'No service principal in tenant'
                } else { $au.AppOwner = if ($au.IsSystem) { 'Platform-provisioned' } else { 'Added by an admin' } }
            }
        }
    }
    $S['Errors'] = $errors.ToArray()
    Write-PPGovLog ("Collection done: {0} apps, {1} flows, {2} HTTP calls, {3} errors" -f $S.Apps.Count, $S.Flows.Count, $S.HttpEndpoints.Count, $errors.Count)
    return $S
}
#endregion

#region Analysis (reports)
function Get-PPGovReports {
    # Builds all report tables from the collected data.
    param([Parameter(Mandatory)]$Snapshot, [int]$InactiveDays = 90, [int]$HighlySharedUsers = 20, [int]$NewMakerDays = 30, [int]$RunDays = 30)
    $S = $Snapshot
    $now = Get-Date
    $users = @{}; foreach ($u in @($S.Users)) { if ($u.ObjectId) { $users[$u.ObjectId.ToLower()] = $u } }
    $envName = @{}; foreach ($e in @($S.Environments)) { if ($e.EnvironmentId) { $envName[([string]$e.EnvironmentId).ToLower()] = $e.DisplayName } }
    $EN = { param($id) if ($id -and $envName.ContainsKey(([string]$id).ToLower())) { $envName[([string]$id).ToLower()] } else { [string]$id } }
    $tiers = @{}; $cname = @{}; foreach ($c in @($S.ConnectorCatalog)) { if ($c -and $c.ConnectorId) { $tiers[$c.ConnectorId] = $c.Tier; $cname[$c.ConnectorId] = $c.DisplayName } }
    $builtin = @{ 'builtin:http' = 'HTTP'; 'builtin:httpwebhook' = 'HTTP Webhook'; 'builtin:request' = 'When a HTTP request is received' }
    $GetUser = { param($id) if ($id -and $users.ContainsKey(([string]$id).ToLower())) { $users[([string]$id).ToLower()] } else { $null } }
    $age = { param($d) if ($d) { try { [int]($now - [datetime]$d).TotalDays } catch { $null } } else { $null } }
    $runs = @{}; foreach ($fr in @($S.FlowRuns)) { if ($fr.WorkflowEntityId) { $runs[$fr.WorkflowEntityId.ToLower()] = $fr } }
    $R = [ordered]@{}

    # Environments (with DLP coverage)
    $polForEnv = {
        param($eid)
        @($S.DlpPolicies | Where-Object {
            $pol = $_
            switch ([string]$pol.Scope) { 'AllEnvironments' { $true } 'ExceptEnvironments' { @($pol.Environments) -notcontains $eid } 'OnlyEnvironments' { @($pol.Environments) -contains $eid } default { $false } }
        })
    }
    $R.Environments = @(foreach ($e in @($S.Environments)) {
        $pols = & $polForEnv $e.EnvironmentId
        $findings = @()
        if (-not $e.IsManaged) { $findings += 'Not a Managed Environment' }
        if (-not $pols.Count) { $findings += 'No data policy' }
        if ($e.HasDataverse -and -not $e.SecurityGroupId -and -not $e.IsDefault) { $findings += 'No security group' }
        [pscustomobject]@{
            Environment = $e.DisplayName; Type = $e.Type; Region = $e.Region; Managed = $e.IsManaged; Dataverse = $e.HasDataverse
            SecurityGroup = if ($e.SecurityGroupId) { if ($e.SecurityGroupName) { $e.SecurityGroupName } else { $e.SecurityGroupId } } else { '' }
            KeyManagedBy = $e.KeyManagedBy; BackupRetention = $e.BackupRetention
            DlpPolicies = ($pols | ForEach-Object { $_.DisplayName }) -join '; '
            Apps = @($S.Apps | Where-Object EnvironmentId -eq $e.EnvironmentId).Count
            Flows = @($S.Flows | Where-Object EnvironmentId -eq $e.EnvironmentId).Count
            Agents = @($S.Inventory | Where-Object { $_.Kind -eq 'agents' -and $_.EnvironmentId -eq $e.EnvironmentId }).Count
            DatabaseMB = $e.DatabaseMB; FileMB = $e.FileMB; LogMB = $e.LogMB
            Created = $e.CreatedTime; CreatedBy = $e.CreatedBy; Findings = ($findings -join '; '); EnvironmentId = $e.EnvironmentId; Url = $e.DataverseUrl
        }
    })

    # Apps
    $R.Apps = @(foreach ($a in @($S.Apps)) {
        $o = & $GetUser $a.OwnerId
        $everyone = @($S.AppShares | Where-Object { $_.AppId -eq $a.AppId -and $_.PrincipalType -eq 'Tenant' }).Count -gt 0
        [pscustomobject]@{
            Environment = $a.Environment; App = $a.DisplayName; Type = $a.AppType; Owner = if ($o -and $o.UPN) { $o.UPN } else { $a.OwnerUPN }
            OwnerStatus = if ($o) { $o.Status } else { '' }; SharedUsers = $a.SharedUsers; SharedGroups = $a.SharedGroups; SharedWithEveryone = $everyone
            Premium = $a.UsesPremium; CustomConnector = $a.UsesCustomConnector; Gateway = $a.UsesOnPremGateway; Connectors = $a.ConnectorNames
            Created = $a.CreatedTime; Modified = $a.LastModifiedTime; DaysSinceModified = & $age $a.LastModifiedTime; Featured = $a.IsFeatured; BypassConsent = $a.BypassConsent
            AppId = $a.AppId; EnvironmentId = $a.EnvironmentId
        }
    })

    # Flows
    $R.Flows = @(foreach ($f in @($S.Flows)) {
        $o = & $GetUser $f.CreatorId
        $run = if ($f.WorkflowEntityId) { $runs[$f.WorkflowEntityId.ToLower()] } else { $null }
        [pscustomobject]@{
            Environment = $f.Environment; Flow = $f.DisplayName; State = $f.State; Suspension = $f.SuspensionReason
            Owner = if ($o) { if ($o.UPN) { $o.UPN } else { $o.DisplayName } } else { $f.CreatorId }; OwnerStatus = if ($o) { $o.Status } else { '' }
            Trigger = $f.TriggerType; TriggerConnector = $f.TriggerConnector; Actions = $f.ActionCount
            HttpOut = $f.HttpOutbound; HttpTrigger = $f.HttpTrigger; HttpTriggerAuth = $f.HttpTriggerAuth; Premium = $f.UsesPremium
            Connectors = (@(([string]$f.Connectors) -split '; ' | Where-Object { $_ } | ForEach-Object { if ($builtin[$_]) { $builtin[$_] } elseif ($cname[$_]) { $cname[$_] } else { $_ } }) -join '; ')
            Runs = if ($run) { $run.Runs } else { $null }; FailedRuns = if ($run) { $run.Failed } else { $null }; LastRun = if ($run) { $run.LastRun } else { $null }
            SolutionAware = $f.IsSolutionAware; Created = $f.CreatedTime; Modified = $f.LastModifiedTime; DaysSinceModified = & $age $f.LastModifiedTime
            FlowId = $f.FlowId; EnvironmentId = $f.EnvironmentId; ConnectorIds = $f.Connectors
        }
    })

    # HTTP
    $R.HttpEndpoints = @($S.HttpEndpoints)
    $R.HttpHosts = @($S.HttpEndpoints | Where-Object Direction -eq 'Outbound' | Group-Object Host | ForEach-Object {
        [pscustomobject]@{ Host = $_.Name; Flows = @($_.Group | Select-Object -ExpandProperty FlowId -Unique).Count; Calls = $_.Count
            DynamicCalls = @($_.Group | Where-Object UriKind -eq 'Dynamic').Count; Environments = (@($_.Group | Select-Object -ExpandProperty Environment -Unique) -join '; ') }
    } | Sort-Object Flows -Descending)

    # connector usage (Inventory + flow definitions + apps)
    $use = @{}
    $addUse = { param($cid, $kind, $rid, $envId)
        if (-not $cid) { return }; $k = $cid.ToLower()
        if (-not $use[$k]) { $use[$k] = @{ Apps = @{}; Flows = @{}; Agents = @{}; Envs = @{} } }
        $use[$k][$kind][$rid] = 1
        if ($envId) { $use[$k].Envs[(& $EN $envId)] = 1 } }
    foreach ($a in @($S.Apps)) { foreach ($c in (([string]$a.Connectors) -split '; ')) { & $addUse $c 'Apps' $a.AppId $a.EnvironmentId } }
    foreach ($f in @($S.Flows)) { foreach ($c in (([string]$f.Connectors) -split '; ')) { & $addUse $c 'Flows' $f.FlowId $f.EnvironmentId } }
    foreach ($x in @($S.Inventory | Where-Object { $_ -and $_.Kind -eq 'agents' })) { foreach ($c in (([string]$x.Connectors) -split '; ')) { & $addUse $c 'Agents' $x.ResourceId $x.EnvironmentId } }
    $R.ConnectorUsage = @($use.GetEnumerator() | ForEach-Object {
        $k = $_.Key
        [pscustomobject]@{ Connector = if ($builtin[$k]) { $builtin[$k] } elseif ($cname[$k]) { $cname[$k] } else { $k }; ConnectorId = $k
            Tier = if ($k -like 'builtin:*') { 'Premium (built-in)' } elseif ($tiers[$k]) { $tiers[$k] } else { 'Custom/Unknown' }
            Environments = (@($_.Value.Envs.Keys) | Sort-Object) -join '; '; EnvironmentCount = $_.Value.Envs.Count
            Apps = $_.Value.Apps.Count; Flows = $_.Value.Flows.Count; Agents = $_.Value.Agents.Count; Total = $_.Value.Apps.Count + $_.Value.Flows.Count + $_.Value.Agents.Count }
    } | Sort-Object Total -Descending)

    # DLP: policy matrix + impact (includes built-in HTTP that Inventory misses)
    $R.DlpPolicies = @(foreach ($p in @($S.DlpPolicies | Where-Object { $_ })) {
        [pscustomobject]@{ Policy = $p.DisplayName; Scope = $p.Scope; Environments = (@($p.Environments | Where-Object { $_ } | ForEach-Object { & $EN $_ }) -join '; ')
            Default = $p.Default; Business = @($p.Connectors | Where-Object Classification -eq 'Business').Count; NonBusiness = @($p.Connectors | Where-Object Classification -eq 'Non-business').Count
            Blocked = @($p.Connectors | Where-Object Classification -eq 'Blocked').Count
            HttpClass = (@($p.Connectors | Where-Object { $_.Name -match '^HTTP' -or $_.Name -eq 'When a HTTP request is received' } | ForEach-Object { "$($_.Name)=$($_.Classification)" }) -join '; ')
            CustomConnectorRules = @($p.CustomConnectorRules).Count; CreatedBy = $p.CreatedBy; LastModifiedBy = $p.LastModifiedBy; LastModified = $p.LastModified; Source = $p.Source; PolicyId = $p.PolicyId }
    })
    $R.DlpImpact = @(foreach ($f in @($S.Flows)) {
        foreach ($p in (& $polForEnv $f.EnvironmentId)) {
            $cls = @{}
            foreach ($c in (([string]$f.Connectors) -split '; ' | Where-Object { $_ })) {
                $label = if ($builtin[$c]) { $builtin[$c] } elseif ($cname[$c]) { $cname[$c] } else { $c }
                $hit = $p.Connectors | Where-Object { $_.Id -eq $c -or $_.Name -eq $label -or ($builtin[$c] -and $_.Name -eq $builtin[$c]) } | Select-Object -First 1
                $cls[$label] = if ($hit) { $hit.Classification } else { $p.Default }
            }
            $bl = @($cls.Keys | Where-Object { $cls[$_] -eq 'Blocked' }); $bz = @($cls.Keys | Where-Object { $cls[$_] -eq 'Business' }); $nb = @($cls.Keys | Where-Object { $cls[$_] -eq 'Non-business' })
            $st = if ($bl.Count) { 'BLOCKED' } elseif ($bz.Count -and $nb.Count) { 'MIXED' } else { $null }
            if ($st) { [pscustomobject]@{ Status = $st; Policy = $p.DisplayName; Environment = $f.Environment; Flow = $f.DisplayName; State = $f.State
                Blocked = $bl -join '; '; Business = $bz -join '; '; NonBusiness = $nb -join '; '; FlowId = $f.FlowId } }
        }
    })

    # Makers
    $mk = @{}
    $addMk = { param($id, $kind, $when) if (-not $id) { return }; $k = ([string]$id).ToLower(); if (-not $mk[$k]) { $mk[$k] = @{ Apps = 0; Flows = 0; Agents = 0; Other = 0; First = $null; Last = $null } }
        $mk[$k][$kind]++; if ($when) { $d = [datetime]$when; if (-not $mk[$k].First -or $d -lt $mk[$k].First) { $mk[$k].First = $d }; if (-not $mk[$k].Last -or $d -gt $mk[$k].Last) { $mk[$k].Last = $d } } }
    if (@($S.Inventory).Count) {
        foreach ($x in @($S.Inventory | Where-Object { $_.Kind -notin 'environments', 'environmentgroups', 'connectors' })) {
            $kind = switch -Regex ($x.Kind) { 'apps$' { 'Apps' } 'flows$' { 'Flows' } 'agents$' { 'Agents' } default { 'Other' } }
            & $addMk $x.CreatedBy $kind $x.CreatedAt
        }
    } else {
        foreach ($a in @($S.Apps)) { & $addMk $a.OwnerId 'Apps' $a.CreatedTime }
        foreach ($f in @($S.Flows)) { & $addMk $f.CreatorId 'Flows' $f.CreatedTime }
    }
    $R.Makers = @($mk.GetEnumerator() | ForEach-Object {
        $u = & $GetUser $_.Key; $v = $_.Value
        [pscustomobject]@{ Maker = if ($u -and $u.UPN) { $u.UPN } else { $_.Key }; DisplayName = if ($u) { $u.DisplayName } else { '' }; Department = if ($u) { $u.Department } else { '' }
            Status = if ($u) { $u.Status } else { '' }; LastSignIn = if ($u) { $u.LastSignIn } else { '' }
            Apps = $v.Apps; Flows = $v.Flows; Agents = $v.Agents; Other = $v.Other; Total = $v.Apps + $v.Flows + $v.Agents + $v.Other
            FirstCreated = $v.First; LastCreated = $v.Last; IsNewMaker = ($v.First -and ($now - $v.First).TotalDays -le $NewMakerDays); ObjectId = $_.Key }
    } | Sort-Object Total -Descending)

    # Orphans (owner deleted / disabled)
    $R.Orphans = @(
        foreach ($a in @($R.Apps | Where-Object { $_.OwnerStatus -in 'Disabled', 'Deleted/NotFound' })) {
            [pscustomobject]@{ Type = 'App'; Name = $a.App; Environment = $a.Environment; Owner = $a.Owner; OwnerStatus = $a.OwnerStatus; Modified = $a.Modified
                Remediation = 'Reassign owner (PPAC > Inventory > app > Manage sharing, or Power Apps admin API setAppOwner)'; Id = $a.AppId }
        }
        foreach ($f in @($R.Flows | Where-Object { $_.OwnerStatus -in 'Disabled', 'Deleted/NotFound' })) {
            [pscustomobject]@{ Type = 'Flow'; Name = $f.Flow; Environment = $f.Environment; Owner = $f.Owner; OwnerStatus = $f.OwnerStatus; Modified = $f.Modified
                Remediation = 'Add a co-owner / change owner (Power Automate > flow > Edit owners; solution flows: change owner in Dataverse)'; Id = $f.FlowId }
        }
        foreach ($x in @($S.Inventory | Where-Object { $_.Kind -eq 'agents' })) {
            $u = & $GetUser $x.OwnerId
            if ($u -and $u.Status -ne 'Active') { [pscustomobject]@{ Type = 'Agent'; Name = $x.DisplayName; Environment = (& $EN $x.EnvironmentId); Owner = $u.UPN; OwnerStatus = $u.Status; Modified = $x.LastModifiedAt; Remediation = 'Reassign agent owner in Copilot Studio'; Id = $x.ResourceId } }
        }
    )

    # Inactive
    $R.Inactive = @(
        foreach ($a in @($R.Apps | Where-Object { $_.DaysSinceModified -ge $InactiveDays })) {
            [pscustomobject]@{ Type = 'App'; Name = $a.App; Environment = $a.Environment; Owner = $a.Owner; State = ''; Modified = $a.Modified; DaysSinceModified = $a.DaysSinceModified; Runs = ''; Evidence = "Not modified $($a.DaysSinceModified) d (app launches: see PPAC > Usage)"
                ProposedAction = if ($a.DaysSinceModified -ge 180) { 'Delete candidate (owner sign-off)' } elseif ($a.DaysSinceModified -ge 120) { 'Quarantine' } else { 'Notify owner' } }
        }
        foreach ($f in @($R.Flows | Where-Object { $_.State -ne 'Started' -or ($_.DaysSinceModified -ge $InactiveDays -and ($null -eq $_.Runs -or $_.Runs -eq 0)) })) {
            $evidence = if ($f.State -eq 'Suspended') { "Suspended ($($f.Suspension))" } elseif ($f.State -eq 'Stopped') { 'Turned off' }
                        elseif ($f.Runs -eq 0) { "No runs in $RunDays days + not modified $($f.DaysSinceModified) d" }
                        else { "Not modified $($f.DaysSinceModified) d - no run history available, verify in PPAC > Usage" }
            [pscustomobject]@{ Type = 'Flow'; Name = $f.Flow; Environment = $f.Environment; Owner = $f.Owner; State = $f.State; Modified = $f.Modified; DaysSinceModified = $f.DaysSinceModified; Runs = $f.Runs
                Evidence = $evidence
                ProposedAction = if ($f.State -eq 'Suspended') { 'Fix or delete' } elseif ($null -eq $f.Runs -and $f.State -eq 'Started') { 'Verify usage, then notify owner' } elseif ($f.DaysSinceModified -ge 180) { 'Delete candidate (owner sign-off)' } else { 'Notify owner' } }
        }
    )

    # Highly shared / everyone
    $R.HighlyShared = @($R.Apps | Where-Object { $_.SharedUsers -ge $HighlySharedUsers -or $_.SharedGroups -gt 0 -or $_.SharedWithEveryone } | Sort-Object SharedUsers -Descending)

    # Agents / sites from Inventory, enriched by Dataverse bots
    $R.Agents = @(foreach ($x in @($S.Inventory | Where-Object { $_.Kind -eq 'agents' })) {
        $u = & $GetUser $x.OwnerId
        $bot = $S.Bots | Where-Object { $_.Name -eq $x.DisplayName -and $_.EnvironmentId -eq $x.EnvironmentId } | Select-Object -First 1
        [pscustomobject]@{ Agent = $x.DisplayName; Environment = (& $EN $x.EnvironmentId); Owner = if ($u) { $u.UPN } else { $x.OwnerId }; OwnerStatus = if ($u) { $u.Status } else { '' }
            Created = $x.CreatedAt; Modified = $x.LastModifiedAt; Quarantined = $x.IsQuarantined; Connectors = $x.Connectors
            Authentication = if ($bot) { $bot.AuthenticationMode } else { '' }; NoAuthentication = if ($bot) { $bot.NoAuthentication } else { $null }; Published = if ($bot) { $bot.PublishedOn } else { '' }; Id = $x.ResourceId }
    })
    if (-not $R.Agents.Count -and @($S.Bots).Count) {
        $R.Agents = @($S.Bots | ForEach-Object { [pscustomobject]@{ Agent = $_.Name; Environment = $_.Environment; Owner = $_.Owner; OwnerStatus = ''; Created = $_.CreatedOn; Modified = $_.ModifiedOn; Quarantined = ''; Connectors = ''
            Authentication = $_.AuthenticationMode; NoAuthentication = $_.NoAuthentication; Published = $_.PublishedOn; Id = $_.BotId } })
    }
    $R.PowerPagesSites = @($S.Inventory | Where-Object { $_.Kind -eq 'sites' } | ForEach-Object {
        [pscustomobject]@{ Site = $_.DisplayName; Environment = (& $EN $_.EnvironmentId); Url = $_.SiteUrl; AnonymousAccess = $_.AnonymousAccess; Status = $_.SiteStatus; Created = $_.CreatedAt; Modified = $_.LastModifiedAt; Id = $_.ResourceId } })


    # Connectors: one inventory (catalog + custom + built-in) with usage and DLP classification per policy
    $usageMap = @{}; foreach ($u in @($R.ConnectorUsage)) { $usageMap[$u.ConnectorId] = $u }
    $pols = @($S.DlpPolicies | Where-Object { $_ })
    $clsFor = { param($pol, $cid, $label) $hit = $pol.Connectors | Where-Object { $_.Id -eq $cid -or ($label -and $_.Name -eq $label) } | Select-Object -First 1; if ($hit) { $hit.Classification } else { "$($pol.Default) (default)" } }
    $customIds = @{}; foreach ($c in @($S.CustomConnectors | Where-Object { $_ })) { $customIds[([string]$c.ConnectorId).ToLower()] = $c }
    $catalogBy = @{}; foreach ($c in @($S.ConnectorCatalog | Where-Object { $_ -and $_.ConnectorId })) { $catalogBy[$c.ConnectorId] = $c }
    $R.Connectors = @(foreach ($u in @($R.ConnectorUsage)) {
        $cid = $u.ConnectorId; $cat = $catalogBy[$cid]
        $type = if ($cid -like 'builtin:*') { 'Built-in action' } elseif ($customIds[$cid] -or ($cat -and $cat.IsCustom)) { 'Custom' } elseif ($cat) { 'Prebuilt' } else { 'Custom / not in catalog' }
        $row = [ordered]@{ Connector = $u.Connector; Type = $type; Tier = $(if ($cid -like 'builtin:*') { 'Premium' } elseif ($cat) { $cat.Tier } else { 'Premium' })
            Publisher = $(if ($cid -like 'builtin:*') { 'Microsoft' } elseif ($cat) { $cat.Publisher } elseif ($customIds[$cid]) { $customIds[$cid].CreatedBy } else { '' })
            Environments = $u.Environments; EnvironmentCount = $u.EnvironmentCount; Apps = $u.Apps; Flows = $u.Flows; Agents = $u.Agents; Total = $u.Total }
        foreach ($pol in $pols) { $row["DLP: $($pol.DisplayName)"] = & $clsFor $pol $cid $u.Connector }
        $row.ConnectorId = $cid
        [pscustomobject]$row
    })

    $dlpAlias = @{ 'shared_http' = 'builtin:http'; 'shared_httpwebhook' = 'builtin:httpwebhook'; 'shared_request' = 'builtin:request'; 'shared_httprequestreceived' = 'builtin:request' }
    $R.DlpConnectorClassification = @(foreach ($pol in $pols) { foreach ($c in @($pol.Connectors)) {
        $key = $c.Id
        if ($dlpAlias[$key]) { $key = $dlpAlias[$key] } else { foreach ($bk in $builtin.Keys) { if ($c.Name -eq $builtin[$bk]) { $key = $bk } } }
        $u = $usageMap[$key]
        [pscustomobject]@{ Policy = $pol.DisplayName; Connector = $c.Name; ConnectorId = $c.Id; Classification = $c.Classification
            InUse = [bool]($u -and $u.Total); Apps = if ($u) { $u.Apps } else { 0 }; Flows = if ($u) { $u.Flows } else { 0 }; Agents = if ($u) { $u.Agents } else { 0 } }
    } })
    $R.DlpCustomConnectorRules = @(foreach ($pol in $pols) { foreach ($rule in @($pol.CustomConnectorRules)) { if ($rule) { [pscustomobject]@{ Policy = $pol.DisplayName; Order = $rule.Order; Pattern = $rule.Pattern; Classification = $rule.Classification } } } })

    # Environment security & compliance (CMK, enterprise policies, backup, audit, security group, admins)
    $auditBy = @{}; foreach ($a in @($S.EnvAudit | Where-Object { $_ })) { $auditBy[$a.EnvironmentId] = $a }
    $R.EnvironmentSecurity = @(foreach ($e in @($S.Environments)) {
        $a = $auditBy[$e.EnvironmentId]
        $eu = @($S.EnvUsers | Where-Object { $_ -and $_.EnvironmentId -eq $e.EnvironmentId })
        $pl = & $polForEnv $e.EnvironmentId
        $f = @()
        if (-not $e.IsManaged) { $f += 'Not managed' }
        if ($e.HasDataverse -and -not $e.SecurityGroupId -and -not $e.IsDefault) { $f += 'No security group' }
        if (-not $pl.Count) { $f += 'No DLP' }
        # keyManagedBy can be 'Customer' or 'CustomerViaMicrosoft'; a linked customerManagedKeys policy also means CMK
        $isCmk = ([string]$e.KeyManagedBy -match '^Customer') -or ([string]$e.EnterprisePolicies -match '(?i)customerManagedKeys|encryption')
        if ($e.Type -eq 'Production' -and -not $isCmk) { $f += 'Microsoft-managed key (no CMK)' }
        if ($isCmk -and $e.RuntimeState -and $e.RuntimeState -ne 'Enabled') { $f += "CMK environment is $($e.RuntimeState) (check the key and Key Vault access)" }
        if ($a -and -not $a.AuditEnabled) { $f += 'Auditing off' }
        if ($e.Type -eq 'Production' -and $e.BackupRetention -and $e.BackupRetention -ne '28 days') { $f += "Backup retention $($e.BackupRetention)" }
        [pscustomobject]@{
            Environment = $e.DisplayName; Type = $e.Type; Managed = $e.IsManaged
            SecurityGroupName = $e.SecurityGroupName; SecurityGroupId = $e.SecurityGroupId
            KeyManagedBy = $e.KeyManagedBy; CMK = $isCmk; EnterprisePolicies = $e.EnterprisePolicies
            BackupRetention = $e.BackupRetention; BackupsAvailableFrom = $e.BackupsAvailableFrom
            AuditEnabled = if ($a) { $a.AuditEnabled } else { $null }; AuditRetention = if ($a) { $a.AuditRetention } else { '' }
            LogAccess = if ($a) { $a.LogAccess } else { $null }; LogReadAccess = if ($a) { $a.LogReadAccess } else { $null }
            AuditedTables = if ($a) { $a.AuditedTables } else { $null }
            DlpPolicies = ($pl | ForEach-Object { $_.DisplayName }) -join '; '
            Users = @($eu | Where-Object { $_.Type -eq 'User' -and $_.Enabled -and -not $_.IsSystem -and $_.RoleCount -gt 0 }).Count
            SystemAdministrators = @($eu | Where-Object { $_.Type -eq 'User' -and $_.SystemAdministrator -and $_.Enabled -and -not $_.IsSystem }).Count
            ApplicationUsers = @($eu | Where-Object { $_.Type -eq 'Application user' -and -not $_.IsSystem }).Count
            RuntimeState = $e.RuntimeState; UpdateCadence = $e.UpdateCadence; Findings = ($f -join '; '); EnvironmentId = $e.EnvironmentId
        }
    })
    $R.EnvironmentUsers = @($S.EnvUsers | Where-Object { $_ -and $_.Type -eq 'User' -and -not $_.IsSystem -and $_.RoleCount -gt 0 } | Select-Object Environment, Name, UPN, Enabled, Licensed, AccessMode, BusinessUnit, Roles, SystemAdministrator, ObjectId)
    $R.ApplicationUsers = @($S.EnvUsers | Where-Object { $_ -and $_.Type -eq 'Application user' -and -not $_.IsSystem } | Select-Object Environment, Name, ApplicationId, AppOwner, Enabled, BusinessUnit, Roles, SystemAdministrator, CreatedBy, CreatedOn)
    $R.EnvironmentTeams = @($S.EnvTeams | Where-Object { $_ } | Select-Object Environment, Team, TeamType, MembershipType, EntraGroupId, Roles)

    # other tables passed through
    $R.CustomConnectors = @($S.CustomConnectors)
    $R.Connections = @($S.Connections | ForEach-Object { $_ | Select-Object Environment, Connector, DisplayName, AccountName, Status, CreatedByUPN, CreatedTime, ExpirationTime, AllowSharing, ConnectionId })
    $R.TenantSettings = @($S.TenantSettings)
    $R.Advisor = @($S.Advisor | Where-Object { $_ })
    $R.AdvisorResources = @($S.AdvisorResources | Where-Object { $_ })
    $R.DesktopFlows = @($S.DesktopFlows); $R.Solutions = @($S.Solutions); $R.EnvironmentVariables = @($S.EnvVars); $R.ConnectionReferences = @($S.ConnRefs)
    $R.Inventory = @($S.Inventory | ForEach-Object { $_ | Select-Object Kind, DisplayName, @{ n = 'Environment'; e = { (& $EN $_.EnvironmentId) } }, OwnerId, CreatedAt, LastModifiedAt, IsQuarantined, Trigger, Connectors, ResourceId })
    $R.Errors = @($S.Errors)

    # Storage capacity (tenant) with cross capacity-type borrowing
    # Log can borrow unused Database capacity; File can borrow from Log, then Database.
    # Borrowing is applied up to what is needed to stay at 85%, the same way Microsoft decides on warnings.
    $R.StorageCapacity = @()
    $tc = @($S.TenantCapacity | Where-Object { $_ })[0]
    if ($tc -and $tc.tenantCapacities) {
        $toGB = { param($v, $unit) if ($unit -eq 'MB') { [math]::Round([double]$v / 1024, 2) } else { [double]$v } }
        $typeName = @{
            Database = 'Dataverse - Database'; File = 'Dataverse - File'; Log = 'Dataverse - Log'
            FinOpsDatabase = 'Operations - Database'; FinOpsFile = 'Operations - File'
            ApiCallCount = 'Power Platform requests'; CapacityPass = 'Capacity pass'
            M365Database = 'Microsoft 365 - Database'; M365EnvironmentCount = 'Microsoft 365 - Environments'
        }
        $cap = @{}
        foreach ($c in @($tc.tenantCapacities)) { $cap[[string]$c.capacityType] = $c }
        $tot = { param($t) if ($cap[$t]) { & $toGB $cap[$t].totalCapacity $cap[$t].capacityUnits } else { 0 } }
        $use = { param($t) if ($cap[$t]) { & $toGB (Get-PPGovProp $cap[$t] 'consumption.actual') $cap[$t].capacityUnits } else { 0 } }

        $dbEnt = (& $tot 'Database') + (& $tot 'FinOpsDatabase'); $dbUsed = (& $use 'Database') + (& $use 'FinOpsDatabase')
        $fileEnt = (& $tot 'File') + (& $tot 'FinOpsFile');       $fileUsed = (& $use 'File') + (& $use 'FinOpsFile')
        $logEnt = & $tot 'Log';                                    $logUsed = & $use 'Log'
        $dbSpare = [math]::Max([double]0, $dbEnt - $dbUsed)
        $logBorrow = [math]::Min([double]$dbSpare, [math]::Max([double]0, $logUsed / 0.85 - $logEnt)); $dbSpare -= $logBorrow
        $logEff = $logEnt + $logBorrow
        $logSpare = [math]::Max([double]0, $logEff - $logUsed)
        $fileNeed = [math]::Max([double]0, $fileUsed / 0.85 - $fileEnt)
        $fromLog = [math]::Min([double]$logSpare, $fileNeed); $fromDb = [math]::Min([double]$dbSpare, $fileNeed - $fromLog)
        $effective = @{ Database = $dbEnt; Log = $logEff; File = $fileEnt + $fromLog + $fromDb }
        $borrowed = @{ Database = 0; Log = $logBorrow; File = $fromLog + $fromDb }

        $R.StorageCapacity = @(foreach ($c in @($tc.tenantCapacities)) {
            $t = [string]$c.capacityType
            $unit = if ($c.capacityUnits -eq 'MB') { 'GB' } else { 'Units' }
            $ent = & $toGB $c.totalCapacity $c.capacityUnits
            $used = & $toGB (Get-PPGovProp $c 'consumption.actual') $c.capacityUnits
            if (-not $ent -and -not $used) { continue }
            $pct = if ($ent) { [math]::Round($used / $ent * 100, 1) } else { $null }
            $effPct = $null; $note = ''; $state = 'OK'
            if ($effective.ContainsKey($t)) {
                $poolEnt = $effective[$t]
                $poolUsed = switch ($t) { 'Database' { $dbUsed } 'File' { $fileUsed } default { $logUsed } }
                if ($poolEnt) { $effPct = [math]::Round($poolUsed / $poolEnt * 100, 1) }
                if ($poolUsed -gt $poolEnt) { $state = 'Over capacity'; $note = 'Over capacity after borrowing: free up storage or buy capacity' }
                elseif ($effPct -gt 95) { $state = 'Less than 5% left' }
                elseif ($effPct -gt 85) { $state = 'Less than 15% left' }
                if ($borrowed[$t] -gt 0 -and $state -eq 'OK') { $note = '{0:n2} GB covered by unused {1} capacity, so the tenant is not over capacity.' -f $borrowed[$t], $(if ($t -eq 'Log') { 'Database' } else { 'Log/Database' }) }
                if ($pct -ge 85 -and $state -ne 'Over capacity') { $note = ("$note Above 85% of its own allowance, so admins and makers can still see the capacity banner. Clean up or set an audit retention period.").Trim() }
            }
            $sources = @(foreach ($en in @($c.capacityEntitlements)) {
                foreach ($l in @($en.licenses)) { if ($l.displayName) { '{0} ({1})' -f $l.displayName, [int](Get-PPGovProp $l 'paid.enabled') } }
            }) | Sort-Object -Unique
            [pscustomobject]@{
                StorageType = $(if ($typeName[$t]) { $typeName[$t] } else { $t })
                Entitled = $ent; Used = $used; Free = [math]::Round($ent - $used, 2); Unit = $unit
                PercentUsed = $pct; EffectivePercentUsed = $effPct; Status = $state; Notes = $note
                Sources = ($sources -join '; ')
                UpdatedOn = Get-PPGovProp $c 'consumption.actualUpdatedOn'
            }
        })
    }

    # Storage per environment (biggest first), with the audit settings that drive log growth
    $R.EnvironmentStorage = @($S.Environments | Where-Object { $_.HasDataverse } | ForEach-Object {
        $e = $_; $a = $auditBy[$e.EnvironmentId]
        $db = [double]$e.DatabaseMB; $fi = [double]$e.FileMB; $lg = [double]$e.LogMB
        $tips = @()
        if ($lg -ge 100 -and $a -and ($a.AuditRetention -in '', 'Forever')) { $tips += 'Set an audit retention period' }
        if ($lg -ge 100 -and $a -and $a.LogAccess) { $tips += 'Access logging is on (largest log driver)' }
        [pscustomobject]@{
            Environment = $e.DisplayName; Type = $e.Type
            DatabaseGB = [math]::Round($db / 1024, 2); FileGB = [math]::Round($fi / 1024, 2); LogGB = [math]::Round($lg / 1024, 2)
            TotalGB = [math]::Round(($db + $fi + $lg) / 1024, 2)
            AuditEnabled = if ($a) { $a.AuditEnabled } else { $null }; AuditRetention = if ($a) { $a.AuditRetention } else { '' }
            LogAccess = if ($a) { $a.LogAccess } else { $null }
            Suggestion = ($tips -join '; '); EnvironmentId = $e.EnvironmentId
        }
    } | Sort-Object TotalGB -Descending)

    $R.Licenses = @($S.Licenses | Where-Object { $_ } | Sort-Object License)

    # summary
    $R.Summary = @(
        [pscustomobject]@{ Metric = 'Environments'; Value = @($S.Environments).Count }
        [pscustomobject]@{ Metric = 'Environments without Managed Environment'; Value = @($R.Environments | Where-Object { -not $_.Managed }).Count }
        [pscustomobject]@{ Metric = 'Environments without a data policy'; Value = @($R.Environments | Where-Object { -not $_.DlpPolicies }).Count }
        [pscustomobject]@{ Metric = 'Canvas / model-driven apps'; Value = @($S.Apps).Count }
        [pscustomobject]@{ Metric = 'Cloud flows'; Value = @($S.Flows).Count }
        [pscustomobject]@{ Metric = 'Copilot Studio agents'; Value = @($R.Agents).Count }
        [pscustomobject]@{ Metric = 'Power Pages sites'; Value = @($R.PowerPagesSites).Count }
        [pscustomobject]@{ Metric = 'Makers'; Value = @($R.Makers).Count }
        [pscustomobject]@{ Metric = "New makers (last $NewMakerDays days)"; Value = @($R.Makers | Where-Object IsNewMaker).Count }
        [pscustomobject]@{ Metric = 'Flows using HTTP (built-in or Entra HTTP)'; Value = @($S.HttpEndpoints | Select-Object -ExpandProperty FlowId -Unique).Count }
        [pscustomobject]@{ Metric = 'Distinct outbound HTTP hosts'; Value = @($R.HttpHosts | Where-Object { $_.Host -match '^https?://' }).Count }
        [pscustomobject]@{ Metric = 'HTTP triggers callable by anyone'; Value = @($S.HttpEndpoints | Where-Object { $_.Direction -eq 'Inbound' -and $_.Auth -match '^Anyone' }).Count }
        [pscustomobject]@{ Metric = 'Orphaned resources'; Value = @($R.Orphans).Count }
        [pscustomobject]@{ Metric = "Inactive / off / suspended ($InactiveDays d)"; Value = @($R.Inactive).Count }
        [pscustomobject]@{ Metric = 'Highly shared apps'; Value = @($R.HighlyShared).Count }
        [pscustomobject]@{ Metric = 'Custom connectors'; Value = @($S.CustomConnectors).Count }
        [pscustomobject]@{ Metric = 'Agents without authentication'; Value = @($R.Agents | Where-Object NoAuthentication).Count }
        [pscustomobject]@{ Metric = 'Power Pages sites with anonymous access'; Value = @($R.PowerPagesSites | Where-Object AnonymousAccess).Count }
        [pscustomobject]@{ Metric = 'Flows blocked or mixed under current DLP'; Value = @($R.DlpImpact | Select-Object -ExpandProperty FlowId -Unique).Count }
        [pscustomobject]@{ Metric = 'Advisor recommendations'; Value = @($S.Advisor).Count }
        [pscustomobject]@{ Metric = 'Data policies'; Value = @($S.DlpPolicies | Where-Object { $_ }).Count }
        [pscustomobject]@{ Metric = 'Connectors in use'; Value = @($R.Connectors).Count }
        [pscustomobject]@{ Metric = 'Environments with customer-managed key'; Value = @($R.EnvironmentSecurity | Where-Object CMK).Count }
        [pscustomobject]@{ Metric = 'Environments with auditing off'; Value = @($R.EnvironmentSecurity | Where-Object { $_.AuditEnabled -eq $false }).Count }
        [pscustomobject]@{ Metric = 'System administrators (all environments)'; Value = @($R.EnvironmentUsers | Where-Object { $_.SystemAdministrator -and $_.Enabled }).Count }
        [pscustomobject]@{ Metric = 'Application users'; Value = @($R.ApplicationUsers).Count }
        [pscustomobject]@{ Metric = 'Storage types above 85% (after borrowing)'; Value = @($R.StorageCapacity | Where-Object { $_.Status -ne 'OK' }).Count }
        [pscustomobject]@{ Metric = 'Dataverse log storage used (own allowance %)'; Value = (@($R.StorageCapacity | Where-Object StorageType -eq 'Dataverse - Log')[0]).PercentUsed }
        [pscustomobject]@{ Metric = 'Collection errors'; Value = @($S.Errors).Count }
    )
    return $R
}
#endregion

#region Export
function Export-PPGovReport {
    # Writes the CSV files, snapshot.json and Dashboard.html.
    param(
        [Parameter(Mandatory)]$Snapshot,
        [Parameter(Mandatory)]$Reports,
        [Parameter(Mandatory)][string]$Folder,
        [string]$Title = 'Power Platform Governance',
        [string]$TemplatePath
    )
    if (-not (Test-Path $Folder)) { New-Item -ItemType Directory -Path $Folder -Force | Out-Null }
    $csvDir = Join-Path $Folder 'csv'; if (-not (Test-Path $csvDir)) { New-Item -ItemType Directory -Path $csvDir -Force | Out-Null }
    foreach ($k in $Reports.Keys) {
        $rows = @($Reports[$k])
        if ($rows.Count) { $rows | Export-Csv -Path (Join-Path $csvDir "$k.csv") -NoTypeInformation -Encoding UTF8 }
    }
    $snapFile = Join-Path $Folder 'snapshot.json'
    $Snapshot | ConvertTo-Json -Depth 8 | Set-Content -Path $snapFile -Encoding UTF8
    if (-not $TemplatePath) { $TemplatePath = Join-Path $PSScriptRoot 'Dashboard.template.html' }
    $payload = [ordered]@{ meta = $Snapshot.Meta; reports = $Reports }
    $json = $payload | ConvertTo-Json -Depth 6 -Compress
    $json = $json.Replace('</', '<\/')   # keep </script> out of the embedded JSON
    $html = Get-Content -Path $TemplatePath -Raw -Encoding UTF8
    $html = $html.Replace('{{REPORT_TITLE}}', [Net.WebUtility]::HtmlEncode($Title))
    $html = $html.Replace('/*__PPGOV_DATA__*/null', $json)
    $dash = Join-Path $Folder 'Dashboard.html'
    [IO.File]::WriteAllText($dash, $html, (New-Object Text.UTF8Encoding($false)))
    Write-PPGovLog "Dashboard: $dash"
    return $dash
}
#endregion

Export-ModuleMember -Function Connect-PPGov, Disconnect-PPGov, Get-PPGovToken, Invoke-PPGovApi, Invoke-PPGovCollection, Get-PPGovReports, Export-PPGovReport,
    Get-PPGovEnvironments, Get-PPGovTenantSettings, Get-PPGovDlpPolicies, Get-PPGovAdvisor, Get-PPGovInventory, Get-PPGovConnectorCatalog,
    Get-PPGovApps, Get-PPGovAppShares, Get-PPGovFlows, Get-PPGovFlowDetail, Get-PPGovFlowDefinitionsParallel, Get-PPGovConnections, Get-PPGovCustomConnectors,
    Get-PPGovDataverseInventory, Resolve-PPGovUsers, Write-PPGovLog, Get-PPGovProp, Find-PPGovHttpNodes, Get-PPGovUriInfo
