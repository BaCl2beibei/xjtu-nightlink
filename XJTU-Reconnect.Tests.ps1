# Runs locally without making network requests or using the saved account.
. (Join-Path $PSScriptRoot 'XJTU-Reconnect.ps1')

function Assert-Equal($Actual, $Expected, [string]$Case) {
    if ($Actual -cne $Expected) { throw "$Case failed. Expected $Expected; got $Actual." }
    Write-Output "PASS: $Case"
}

function Get-CampusSsid { 'XJTU_STU1' }
function Start-Sleep { param([int]$Seconds) }
function Import-Clixml {
    param([string]$LiteralPath)
    [pscredential]::new('fixture@xjtu', (ConvertTo-SecureString 'fixture-password' -AsPlainText -Force))
}

function Invoke-DirectRequest([string]$Url, [string]$Body, [Net.CookieContainer]$Cookies) {
    $requests.Add($Url)
    if ($Url -eq $probe) {
        if ($scenario -eq 'online' -or $state.Authenticated) {
            return @{ Status = 200; Body = 'Microsoft Connect Test' }
        }
        return @{ Status = 302; Location = $state.ProbeRedirect }
    }
    if ($Url -eq $portalTrigger) { return @{ Status = 0; Failure = 'Timeout' } }
    if ($Url -like '*/portal-conversion/api/v3/portal/connect') {
        $state.Payload = (Convert-WenetPayload $Body -Decrypt) | ConvertFrom-Json
        if ($scenario -eq 'bad-password') {
            return @{ Status = 400; Body = '{"code":201}' }
        }
        if ($scenario -eq 'missing-context') {
            return @{ Status = 400; Body = '{"error":"READ_USER_IP_ERROR"}' }
        }
        $state.Authenticated = $true
        return @{ Status = 200; Body = (Convert-WenetPayload '{"statusCode":200}') }
    }
    if ($scenario -eq 'unreachable' -or $Url -eq 'http://p.xjtu.edu.cn/') {
        return @{ Status = 0; Failure = 'ConnectFailure' }
    }
    return @{ Status = 200; Body = '<script src="/umi.123abc.js"></script>' }
}

$testDirectory = Join-Path $PSScriptRoot ('.nightlink-test-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $testDirectory | Out-Null
try {
    $dataDir = $testDirectory
    $credentialPath = Join-Path $dataDir 'fixture.xml'
    $attemptPath = Join-Path $dataDir 'last-attempt.txt'
    $rejectionPath = Join-Path $dataDir 'last-rejection.txt'
    New-Item -ItemType File -Path $credentialPath | Out-Null
    $state = @{ Authenticated = $false }
    $requests = [Collections.Generic.List[string]]::new()

    $scenario = 'online'
    $messages = @(Invoke-Reconnect 'XJTU_STU1')
    Assert-Equal $requests.Count 1 'Online connection skips login'

    $scenario = 'unreachable'
    $state.ProbeRedirect = 'http://p.xjtu.edu.cn.evil.invalid/log-in?example=1'
    $requests.Clear()
    $messages = @(Invoke-Reconnect 'XJTU_STU1')
    Assert-Equal ($requests.Contains($state.ProbeRedirect)) $false 'Untrusted redirect is ignored'
    Assert-Equal ($messages[0] -like '*10.184.6.32 (ConnectFailure)*') $true 'Unreachable portals are identified in the log'
    Assert-Equal (Test-Path -LiteralPath $attemptPath) $false 'No credentials sent when every portal is unreachable'

    $scenario = 'fallback'
    $requests.Clear()
    $messages = @(Invoke-Reconnect 'XJTU_STU1')
    Assert-Equal $state.Payload.redirectUrl 'http://10.184.6.61/' 'Direct IP fallback when portal hostname is unreachable'
    Assert-Equal ($messages[-1] -like '*Internet access restored.') $true 'Login success requires an online probe'

    $state.Authenticated = $false
    $state.ProbeRedirect = 'http://10.184.6.32/login?wlanuserip=192.0.2.25&ac=fixture'
    $scenario = 'missing-context'
    Remove-Item -LiteralPath $attemptPath
    $messages = @(Invoke-Reconnect 'XJTU_STU1')
    Assert-Equal $state.Payload.redirectUrl $state.ProbeRedirect 'Gateway redirect parameters reach the login API'
    Assert-Equal ($messages[1] -like '*READ_USER_IP_ERROR*') $true 'Portal error is recorded'
    Assert-Equal (Test-Path -LiteralPath $rejectionPath) $false 'Gateway errors do not block retries for the day'

    $scenario = 'bad-password'
    Remove-Item -LiteralPath $attemptPath
    $messages = @(Invoke-Reconnect 'XJTU_STU1')
    Assert-Equal (Test-Path -LiteralPath $rejectionPath) $true 'Explicit account rejection pauses retries'
    $requests.Clear()
    $messages = @(Invoke-Reconnect 'XJTU_STU1')
    Assert-Equal $requests.Count 1 'Paused login only checks Internet availability'
} finally {
    foreach ($file in $credentialPath,$attemptPath,$rejectionPath) {
        Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath $testDirectory -ErrorAction SilentlyContinue
}
