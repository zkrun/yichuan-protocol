# smoke-windows.ps1 EXE: run a release binary end to end in Windows PowerShell.
# Installs it with the commands from README.md (from a local server in place of
# GitHub), then starts daemon and client in key mode on 127.0.0.1: a finished
# job, a job that outlives its call, a script file. For CI runners only.
param([Parameter(Mandatory)][string]$Exe)
$ErrorActionPreference = 'Continue'  # native programs write to stderr; every check below is explicit
if ($env:CI -ne 'true') { throw 'CI runners only' }

function Check([bool]$Ok, [string]$What) {
    if (-not $Ok) { throw "smoke: $What" }
    Write-Host "ok  $What"
}

$repo = (Resolve-Path "$PSScriptRoot\..\..").Path
$exePath = (Resolve-Path $Exe).Path
$asset = 'ych-windows-x86_64.exe'
$work = Join-Path $env:RUNNER_TEMP "ych-smoke-$PID"
New-Item -ItemType Directory "$work\release", "$work\host", "$work\client" | Out-Null
Set-Location $work
$started = @()
try {
    # The README's commands: refuse a wrong checksum, install with the right one.
    $readme = Get-Content -Raw -Encoding UTF8 "$repo\README.md"
    $block = [regex]::Match($readme, '(?s)```powershell\r?\n(.*?)```').Groups[1].Value
    $latest = 'https://github.com/zkrun/yichuan-protocol/releases/latest/download'
    Check ($block.Contains($latest) -and $block.Contains($asset)) 'README has the Windows commands'
    $install = [scriptblock]::Create($block.Replace($latest, 'http://127.0.0.1:17080'))
    Copy-Item $exePath "release\$asset"
    $started += Start-Process python -PassThru -NoNewWindow -RedirectStandardError "$work\http.log" `
        -ArgumentList '-m', 'http.server', '17080', '--bind', '127.0.0.1', '--directory', "$work\release"
    Start-Sleep 3
    $target = "$env:LOCALAPPDATA\Programs\ych\ych.exe"
    "$('0' * 64)  $asset" | Set-Content -Encoding ascii release\SHA256SUMS
    . $install
    Check (-not (Test-Path $target)) 'a wrong checksum installs nothing'
    $hash = (Get-FileHash "release\$asset").Hash.ToLower()
    "$('1' * 64)  ych-linux-x86_64", "$hash  $asset" | Set-Content -Encoding ascii release\SHA256SUMS
    . $install
    Check ((Get-FileHash $target).Hash -eq $hash) 'the README commands install the file'
    Check ((Get-Command ych).Source -eq $target) 'ych is in PATH'

    $hostFp = ych keygen --out host --name host
    $clientFp = ych keygen --out client --name client
    "$clientFp name=smoke role=admin" | Set-Content -Encoding ascii host\authorized_clients
    @(
        'name = "local"', 'state_dir = "state"', 'cert = "host.cert.pem"', 'key = "host.key.pem"'
        'authorized_clients = "authorized_clients"', '[[listen]]', 'addr = "127.0.0.1:17022"'
    ) | Set-Content -Encoding ascii host\daemon.toml
    @(
        'cert = "client.cert.pem"', 'key = "client.key.pem"', '[hosts.local]'
        'url = "https://127.0.0.1:17022"', "fp = `"$hostFp`""
    ) | Set-Content -Encoding ascii client\config.toml
    # The runner keeps each step in a Job Object without BREAKAWAY_OK, where a
    # release daemon refuses to start jobs (spec 12.3). WMI starts it outside.
    $daemon = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
        CommandLine      = "cmd.exe /c `"`"$target`" daemon host\daemon.toml 2> daemon.log`""
        CurrentDirectory = $work
    }
    Check ($daemon.ReturnValue -eq 0) 'the daemon starts'
    $env:YCH_CONFIG = "$work\client\config.toml"
    foreach ($n in 1..20) {
        cmd /c 'ych whoami local >nul 2>&1'
        if ($LASTEXITCODE -eq 0) { break }
        Start-Sleep -Milliseconds 500
    }
    Check ($LASTEXITCODE -eq 0) 'the daemon answers'

    $out = ych x local -- hostname.exe
    Check ($LASTEXITCODE -eq 0 -and "$out" -match $env:COMPUTERNAME) 'ych x'

    $out = ych x local --no-wait -- ping.exe -n 4 127.0.0.1
    Check ($LASTEXITCODE -eq 75 -and "$out" -match ' local (j\d+) ') 'ych x --no-wait'
    ych wait local $Matches[1] | Out-Null
    Check ($LASTEXITCODE -eq 0) 'ych wait'

    'Write-Output "from a file"', 'exit 7' | Set-Content -Encoding ascii script.txt
    $out = cmd /c "ych sh local < script.txt"
    Check ($LASTEXITCODE -eq 7 -and "$out" -match 'from a file') 'ych sh with a script file'
    cmd /c "ych sh local --stdin script.txt < nul"
    Check ($LASTEXITCODE -eq 255) 'an empty script is refused'
    Write-Host 'smoke ok'
} catch {
    Get-Content "$work\http.log", "$work\daemon.log" -ErrorAction SilentlyContinue | Write-Host
    throw
} finally {
    $started | Where-Object { -not $_.HasExited } | Stop-Process -Force
    if ($daemon.ProcessId) { taskkill /T /F /PID $daemon.ProcessId | Out-Null }
}
exit 0
