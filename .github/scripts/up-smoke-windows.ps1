# up-smoke-windows.ps1 EXE: `ych up` on this machine by every route, then
# `ych join` as a client that has never seen it, with the real scheduled task
# and firewall. Changes the machine: for CI runners only. The runner is an
# administrator already, so the question that Windows asks is not covered.
param([Parameter(Mandatory)][string]$Exe)
$ErrorActionPreference = 'Continue'  # native programs write to stderr; every check below is explicit
if ($env:CI -ne 'true') { throw 'CI runners only' }

function Check([bool]$Ok, [string]$What) {
    if (-not $Ok) { throw "up smoke: $What" }
    Write-Host "ok  $What"
}

# Runs `ych --json up ...` and returns its answer.
function Up([string[]]$Options) {
    Write-Host "--- ych up $Options"
    $answer = & $ych --json up @Options 2> "$work\up.err"
    $code = $LASTEXITCODE
    Get-Content "$work\up.err" | Write-Host
    Check ($code -eq 0) "up exits with 0 (got $code)"
    return ($answer | Out-String | ConvertFrom-Json)
}

# A new client joins with the code and runs a command.
function Use-Code($Answer, [string]$Name) {
    $config = "$work\$Name\client.toml"  # its own directory, so its own key
    & $ych --config $config join --as $Name $Answer.code 2>&1 | Out-String | Write-Host
    Check ($LASTEXITCODE -eq 0) "$Name joins"
    Test-Client $Name
}

function Test-Client([string]$Name) {
    $out = & $ych --config "$work\$Name\client.toml" x $Name -- hostname.exe 2>&1 | Out-String
    Check ($LASTEXITCODE -eq 0 -and $out -match $env:COMPUTERNAME) "$Name runs a command"
}

function Get-DaemonPid { return (& $ych daemonctl status | ConvertFrom-Json).pid }

$repo = (Resolve-Path "$PSScriptRoot\..\..").Path
$ych = (Resolve-Path $Exe).Path
$work = Join-Path $env:RUNNER_TEMP "ych up smoke $PID"  # with spaces
New-Item -ItemType Directory $work | Out-Null
Set-Location $work
$dir = "$HOME\.config\ych"
$relay = $null
try {
    Check (-not (Test-Path "$dir\daemon.toml")) 'the machine is new'
    $first = Up '--addr', '127.0.0.1', '--host-name', 'runner'
    Use-Code $first 'first'
    & $ych --config "$work\again\client.toml" join --as again $first.code 2>&1 | Out-Null
    Check ($LASTEXITCODE -ne 0) 'a code works once'
    $rule = Get-NetFirewallRule -Name 'ych-7022-private'
    Check ("$($rule.Enabled)" -eq 'True') 'the firewall rule is there'
    $remote = ($rule | Get-NetFirewallAddressFilter).RemoteAddress
    Check ($remote -notcontains 'Any' -and @($remote).Count -eq 6) "it lets in private addresses only ($remote)"
    Check (-not ((& $ych clients | Out-String) -match 'self-check')) 'the client of the self-check is gone'
    Check (@(Get-ChildItem $dir -Force -Filter '.up-*').Count -eq 0) 'no temporary files stay'

    # Again: nothing to install, so nothing is restarted.
    $before = Get-DaemonPid
    Use-Code (Up '--addr', '127.0.0.1') 'second'
    Check ($before -and (Get-DaemonPid) -eq $before) 'an installed daemon is left alone'

    # A public address, here only loopback; the first route stays.
    Use-Code (Up '--url', 'http://127.0.0.1:7023') 'public'
    Test-Client 'first'

    # A relay on this machine; the other routes stay.
    & $ych relay init --url ws://127.0.0.1:7024/v1/relay --config "$work\relay.toml" | Tee-Object -Variable setup | Write-Host
    $invite = [regex]::Match(($setup -join "`n"), '--relay (\S+)').Groups[1].Value
    Check ($invite -ne '') 'the relay has an invite'
    $relay = Start-Process $ych -PassThru -NoNewWindow -ArgumentList 'relay', "`"$work\relay.toml`"" -RedirectStandardError "$work\relay.log"
    Use-Code (Up '--relay', $invite) 'relayed'
    Test-Client 'public'

    # Without options: the runner's own address. And a listener whose address
    # this computer no longer has does not keep the daemon from starting.
    $stale = "`n[[listen]]`naddr = `"192.168.254.253:7022`"`nauth = `"key`"`n"
    [IO.File]::AppendAllText("$dir\daemon.toml", $stale)
    Use-Code (Up @()) 'lan'
    Check (-not ((Get-Content -Raw "$dir\daemon.toml") -match '192\.168\.254\.253')) 'the lost address is gone'

    # When nothing answers behind the relay, up says so and makes no code.
    $relay | Stop-Process -Force
    $relay.WaitForExit()
    $out = & $ych --json up --relay $invite 2>&1 | Out-String
    Check ($LASTEXITCODE -ne 0 -and $out -match 'cannot use it through' -and $out -notmatch '"code"') 'a dead relay is reported'
    $out = & $ych up --no-code 2>&1 | Out-String
    Check ($LASTEXITCODE -eq 0 -and $out -match 'is now ych') 'an update makes no code'
    Test-Client 'first'
    Check (-not (Test-Path "$dir\.up-unfinished")) 'the repair is finished'

    powershell -NoProfile -ExecutionPolicy Bypass -File "$repo\deploy\windows\uninstall.ps1" | Write-Host
    Check ($LASTEXITCODE -eq 0) 'uninstall.ps1'
    Check (-not (Get-NetFirewallRule -Name 'ych-7022-*' -ErrorAction SilentlyContinue)) 'the firewall rules are gone'
    # The data stays, and `ych up` takes it up again.
    $null = Up '--addr', '127.0.0.1'
    Test-Client 'first'
    powershell -NoProfile -ExecutionPolicy Bypass -File "$repo\deploy\windows\uninstall.ps1" | Out-Null
    Write-Host 'up smoke: ok'
} catch {
    Get-Content "$dir\state\ychd.log" -Tail 40 -ErrorAction SilentlyContinue | Write-Host
    throw
} finally {
    if ($relay -and -not $relay.HasExited) { $relay | Stop-Process -Force }
}
exit 0
