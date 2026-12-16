param([ValidateSet('Run','Status','Setup','Install')][string]$Mode = 'Status')

$ErrorActionPreference = 'Stop'
$taskName = 'XJTU-Campus-Reconnect'
$dataDir = Join-Path $env:LOCALAPPDATA 'XJTU-Campus-Reconnect'
$credentialPath = Join-Path $dataDir 'credential.xml'
$logPath = Join-Path $dataDir 'reconnect.log'
$probe = 'http://www.msftconnecttest.com/connecttest.txt'
$portalHosts = 'p.xjtu.edu.cn','10.184.6.61','10.184.6.32'
$portalTrigger = 'http://2.2.2.2/'
$allowedSsids = 'XJTU_STU','XJTU_STU1'
$suffixes = '@xjtu','@cmcc','@CUCC','@CTCC'

function Write-Status([string]$Message) {
    if ($Mode -eq 'Run') {
        if ((Test-Path -LiteralPath $logPath) -and (Get-Item -LiteralPath $logPath).Length -gt 128KB) {
            Move-Item -LiteralPath $logPath -Destination "$logPath.old" -Force
        }
        Add-Content -LiteralPath $logPath -Value "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $Message" -Encoding UTF8
    }
    Write-Output $Message
}

function Get-CampusSsid {
    $wlan = (& netsh.exe wlan show interfaces 2>$null | Out-String)
    foreach ($match in [regex]::Matches($wlan, '(?im)^\s*SSID\s*:\s*([^\r\n]+)')) {
        $ssid = $match.Groups[1].Value.Trim()
        if ($ssid -in $allowedSsids) { return $ssid }
    }
}

function Invoke-DirectRequest([string]$Url, [string]$Body, [Net.CookieContainer]$Cookies) {
    $request = [Net.WebRequest]::Create($Url)
    $request.Proxy = $null
    $request.AllowAutoRedirect = $false
    $request.Timeout = 5000
    $request.ReadWriteTimeout = 5000
    $request.UserAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'
    $request.CookieContainer = $Cookies
    try {
        if ($PSBoundParameters.ContainsKey('Body')) {
            $request.Method = 'POST'
            $request.ContentType = 'application/json'
            $bytes = [Text.Encoding]::ASCII.GetBytes($Body)
            $request.ContentLength = $bytes.Length
            if ($bytes.Length) {
                $stream = $request.GetRequestStream()
                try { $stream.Write($bytes, 0, $bytes.Length) }
                finally { $stream.Dispose() }
            }
        }
        $response = [Net.HttpWebResponse]$request.GetResponse()
    } catch [Net.WebException] {
        $response = $_.Exception.Response
        if (!$response) { return @{ Status = 0; Failure = [string]$_.Exception.Status } }
    }
    try {
        $reader = [IO.StreamReader]::new($response.GetResponseStream())
        try {
            return @{
                Status = [int]$response.StatusCode
                Location = $response.Headers['Location']
                Body = $reader.ReadToEnd().Trim()
            }
        } finally { $reader.Dispose() }
    } catch [IO.IOException] {
        return @{ Status = 0; Failure = 'ResponseReadFailed' }
    } finally { $response.Dispose() }
}

function Test-Internet($Response) {
    if (!$Response) { $Response = Invoke-DirectRequest -Url $probe }
    return ($Response.Status -eq 200 -and $Response.Body -ceq 'Microsoft Connect Test')
}

function Get-TrustedPortalUri([string]$Value, [uri]$BaseUri) {
    if (!$Value) { return }
    $uri = $null
    if ($BaseUri) { $parsed = [uri]::TryCreate($BaseUri, $Value, [ref]$uri) }
    else { $parsed = [uri]::TryCreate($Value, [UriKind]::Absolute, [ref]$uri) }
    if ($parsed -and $uri.Scheme -eq 'http' -and $uri.Port -eq 80 -and
        !$uri.UserInfo -and $uri.Host -in $portalHosts) { return $uri }
}

function Find-CampusPortal($ProbeResponse, [switch]$Online) {
    $candidates = @(
        if (!$Online) {
            $redirect = Get-TrustedPortalUri $ProbeResponse.Location
            if (!$redirect) {
                $triggerResponse = Invoke-DirectRequest -Url $portalTrigger
                $redirect = Get-TrustedPortalUri $triggerResponse.Location
            }
            if ($redirect) { $redirect }
        }
        foreach ($portalHost in $portalHosts) { [uri]"http://$portalHost/" }
    )
    $failures = foreach ($candidate in ($candidates | Select-Object -Unique)) {
        $cookies = [Net.CookieContainer]::new()
        $landing = Invoke-DirectRequest -Url $candidate.AbsoluteUri -Cookies $cookies
        if ($landing.Status -in 301,302,303,307,308) {
            $next = Get-TrustedPortalUri $landing.Location $candidate
            if ($next) {
                $candidate = $next
                $landing = Invoke-DirectRequest -Url $candidate.AbsoluteUri -Cookies $cookies
            }
        }
        if ($landing.Status -ne 200 -or $landing.Body -notmatch '(?i)/umi\.[0-9a-f]+\.js') {
            $failure = if ($landing.Status) { "HTTP $($landing.Status)" } else { $landing.Failure }
            '{0} ({1})' -f $candidate.Host, $failure
            continue
        }
        $cookie = $cookies.GetCookies($candidate)['redirectUrl']
        $context = if ($cookie) { Get-TrustedPortalUri $cookie.Value }
        # Preserve the gateway query if the landing page issued a generic cookie.
        if ($candidate.Query -and (!$context -or !$context.Query)) { $context = $candidate }
        if (!$context) { $context = $candidate }
        return @{ Origin = $candidate.GetLeftPart([UriPartial]::Authority); RedirectUrl = $context.AbsoluteUri; Cookies = $cookies }
    }
    throw "Portal discovery failed: $($failures -join ', ')."
}

function Convert-WenetPayload([string]$Text, [switch]$Decrypt) {
    $aes = [Security.Cryptography.Aes]::Create()
    try {
        # The Wenet browser client uses this wire format. It does not replace TLS.
        $aes.Key = [Text.Encoding]::ASCII.GetBytes('1234567890000000')
        $aes.IV = $aes.Key
        if ($Decrypt) {
            if ($Text -notmatch '^(?:[a-fA-F0-9]{32})+$') { throw 'Unexpected Wenet reply format.' }
            [byte[]]$bytes = for ($index = 0; $index -lt $Text.Length; $index += 2) {
                [Convert]::ToByte($Text.Substring($index, 2), 16)
            }
            $transform = $aes.CreateDecryptor()
            try { return [Text.Encoding]::UTF8.GetString($transform.TransformFinalBlock($bytes, 0, $bytes.Length)) }
            finally { $transform.Dispose() }
        }
        $transform = $aes.CreateEncryptor()
        try {
            $bytes = [Text.Encoding]::UTF8.GetBytes($Text)
            return [BitConverter]::ToString($transform.TransformFinalBlock($bytes, 0, $bytes.Length)).Replace('-', '').ToLowerInvariant()
        } finally { $transform.Dispose() }
    } finally { $aes.Dispose() }
}

function Get-WenetForm($Session) {
    $reply = Invoke-DirectRequest -Url "$($Session.Origin)/portal-conversion/api/v3/portal/get/jsonConfig?filename=configration.json" -Body '' -Cookies $Session.Cookies
    if ($reply.Status -ne 200) { throw "Portal config request failed (HTTP $($reply.Status))." }
    $config = (Convert-WenetPayload $reply.Body -Decrypt) | ConvertFrom-Json
    if ($config -is [string]) { $config = $config | ConvertFrom-Json }
    $school = $config.configrations | Where-Object schoolNameEn -eq $config.defaultSchoolName | Select-Object -First 1
    $form = $school.authPage.authForm
    $account = $form | Where-Object name -eq 'webAuthUser'
    $password = $form | Where-Object name -eq 'webAuthPassword'
    $domain = $form | Where-Object name -eq 'domain'
    if (!$account.isCarry -or !$password.isCarry -or $account.prefixType -ne 'none' -or
        $account.suffixType -ne 'form' -or $account.suffixValue -ne 'domain' -or
        $domain.default -ne '@xjtu' -or $school.authPage.agreeLimit -or $school.authPage.checkPasswordSafety) {
        throw 'The campus portal form changed. Use the school login page.'
    }
    return $domain
}

function Install-ReconnectTask {
    $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $action = New-ScheduledTaskAction -Execute $powershell -Argument ('-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}" -Mode Run' -f $PSCommandPath)
    $today = (Get-Date).Date.AddHours(4)
    $triggers = for ($minutes = 0; $minutes -le 60; $minutes += 5) {
        New-ScheduledTaskTrigger -Daily -At $today.AddMinutes($minutes)
    }
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 2)
    $principal = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $triggers -Settings $settings -Principal $principal -Force | Out-Null
    Write-Output 'Scheduled checks every five minutes from 04:00 through 05:00.'
}

function Invoke-Reconnect([string]$Ssid) {
    $probeResponse = Invoke-DirectRequest -Url $probe
    if (Test-Internet $probeResponse) {
        Write-Status "$ssid Internet access is already available."
        return
    }
    if (!(Test-Path -LiteralPath $credentialPath)) {
        Write-Status 'Setup required. No login attempted.'
        return
    }

    try {
        $stage = 'retry check'
        $attemptPath = Join-Path $dataDir 'last-attempt.txt'
        $rejectionPath = Join-Path $dataDir 'last-rejection.txt'
        $now = Get-Date
        if ((Test-Path -LiteralPath $rejectionPath) -and (Get-Item -LiteralPath $rejectionPath).LastWriteTime.Date -eq $now.Date) {
            Write-Status 'The portal declined login today. A fresh setup clears this pause.'
            return
        }
        if ((Test-Path -LiteralPath $attemptPath) -and ($now - (Get-Item -LiteralPath $attemptPath).LastWriteTime).TotalMinutes -lt 4) {
            Write-Status 'Waiting before another login attempt.'
            return
        }
        $stage = 'portal discovery'
        $session = Find-CampusPortal $probeResponse
        if (!(Get-CampusSsid)) {
            Write-Status 'Campus Wi-Fi disconnected during portal discovery.'
            return
        }
        if (Test-Internet) {
            Write-Status 'Internet recovered during portal discovery.'
            return
        }
        Write-Status "Portal selected: $($session.Origin); gateway query present: $([bool]([uri]$session.RedirectUrl).Query)."
        $stage = 'credential or request preparation'
        $credential = Import-Clixml -LiteralPath $credentialPath
        $payload = [ordered]@{
            deviceType = 'windows'
            redirectUrl = $session.RedirectUrl
            webAuthUser = $credential.UserName
            webAuthPassword = $credential.GetNetworkCredential().Password
        } | ConvertTo-Json -Compress
        $encrypted = Convert-WenetPayload $payload
        $now.ToString('o') | Set-Content -LiteralPath $attemptPath -Encoding ASCII
        $stage = 'login response'
        $reply = Invoke-DirectRequest -Url "$($session.Origin)/portal-conversion/api/v3/portal/connect" -Body $encrypted -Cookies $session.Cookies
        if ($reply.Status -eq 0) {
            Write-Status "Portal login request failed ($($reply.Failure))."
            return 1
        }
        if ($reply.Body -match '^(?:[a-fA-F0-9]{32})+$') {
            $result = (Convert-WenetPayload $reply.Body -Decrypt) | ConvertFrom-Json
        } elseif ($reply.Body -match '^\{') {
            $result = $reply.Body | ConvertFrom-Json
        }
        if ($reply.Status -ne 200 -or $result.statusCode -ne 200) {
            $detail = @(
                if ($result.statusCode -match '^\d{3,5}$') { "status=$($result.statusCode)" }
                if ($result.code -match '^\d{1,5}$') { "code=$($result.code)" }
                if ($result.error -cmatch '^[A-Z][A-Z0-9_]{2,48}$') { "error=$($result.error)" }
            )
            if ($result.code -in 201,231,1002,1022,1023 -or $result.statusCode -in 201,231) {
                $now.ToString('o') | Set-Content -LiteralPath $rejectionPath -Encoding ASCII
                Write-Status 'The portal reported an account or password problem. No more login attempts today.'
            }
            Write-Status "Portal login not confirmed (HTTP $($reply.Status) $($detail -join ' '))."
            return 2
        }
        Start-Sleep -Seconds 3
        if (!(Test-Internet)) {
            Write-Status 'Portal accepted login, but Internet access could not be verified.'
            return 1
        }
        Write-Status "$ssid Internet access restored."
    } catch {
        if ($stage -eq 'portal discovery' -and $_.Exception.Message.StartsWith('Portal discovery failed:')) {
            Write-Status $_.Exception.Message
        } else {
            Write-Status "Reconnect failed during ${stage} ($($_.Exception.GetType().Name))."
        }
        return 1
    }
}

if ($MyInvocation.InvocationName -eq '.') { return }

if ($Mode -eq 'Install' -or $Mode -eq 'Setup') {
    New-Item -ItemType Directory -Path $dataDir -Force | Out-Null
    if ($Mode -eq 'Setup') {
        if (!(Get-CampusSsid)) { throw 'Connect to XJTU_STU or XJTU_STU1 first.' }
        $domain = Get-WenetForm (Find-CampusPortal -Online)
        Write-Host 'Use your campus internet account. The password is stored with Windows DPAPI under your Windows account.'
        $account = (Read-Host 'Campus internet account').Trim()
        if (!$account -or $account -match '\s') { throw 'Enter a valid campus internet account.' }
        $suffix = (Read-Host 'Provider suffix [Enter for @xjtu, or @cmcc / @CUCC / @CTCC]').Trim()
        if (!$suffix) { $suffix = $domain.default }
        $suffix = $suffixes | Where-Object { $_ -eq $suffix } | Select-Object -First 1
        if (!$suffix -or $suffix -cnotin @($domain.options.value)) { throw 'Unknown provider suffix.' }
        if (!$account.EndsWith($suffix, [StringComparison]::OrdinalIgnoreCase)) { $account += $suffix }
        $password = Read-Host 'Campus internet password' -AsSecureString
        if (!$password.Length) { throw 'The password is empty.' }
        [pscredential]::new($account, $password) | Export-Clixml -LiteralPath $credentialPath
        foreach ($file in 'last-attempt.txt','last-rejection.txt') {
            Remove-Item -LiteralPath (Join-Path $dataDir $file) -ErrorAction SilentlyContinue
        }
    }
    Install-ReconnectTask
    return
}

$ssid = Get-CampusSsid
if (!$ssid) {
    Write-Status 'No connection to XJTU_STU or XJTU_STU1. Windows will handle Wi-Fi reconnection.'
    return
}

if ($Mode -eq 'Status') {
    Write-Output "Campus Wi-Fi: $ssid"
    $probeResponse = Invoke-DirectRequest -Url $probe
    $online = Test-Internet $probeResponse
    $session = Find-CampusPortal $probeResponse -Online:$online
    $domain = Get-WenetForm $session
    Write-Output "Wenet portal: $($session.Origin), default provider $($domain.default)"
    Write-Output "Internet probe: $online"
    Write-Output "Local credentials configured: $(Test-Path -LiteralPath $credentialPath)"
    return
}

$result = @(Invoke-Reconnect $ssid)
$result | Where-Object { $_ -isnot [int] } | Write-Output
if ($result[-1] -is [int]) { exit $result[-1] }
