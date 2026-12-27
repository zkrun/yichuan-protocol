<#
.SYNOPSIS
Stop and delete the installed Yichuan daemon (ych) on Windows: either the
scheduled task \ych (Task mode) or the Windows service ych (Service mode),
keeping the config, keys, service.json and state directory untouched.

.DESCRIPTION
Run from an elevated (Administrator) PowerShell. In Task mode the order is:
disable the task (so the minute trigger cannot restart ychd), stop ychd with
`ych daemonctl stop` (when that fails, stop the task itself), then delete the
task. In Service mode the service is stopped and deleted with sc.exe. Only the
installed definition is removed; the config directory, daemon.toml,
host.key.pem / host.cert.pem, service.json, tokens and the state directory
(jobs, sessions, secrets) stay where they are and their paths are printed.
Running jobs are not ended.
#>
[CmdletBinding()]
param()

try {
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    [Console]::OutputEncoding = $utf8
    $OutputEncoding = $utf8
} catch { }

$script:ServiceName = 'ych'
$script:TaskName = 'ych'
$installPath = Join-Path $env:LOCALAPPDATA 'ych\bin\ych.exe'

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Administrator)) {
    [Console]::Error.WriteLine('This script must be run from an elevated (Administrator) PowerShell.')
    exit 2
}

$configDir = Join-Path $HOME '.config\ych'
$configPath = Join-Path $configDir 'daemon.toml'

function Join-PathLexical {
    param([string]$Base, [string]$Value)
    if ([System.IO.Path]::IsPathRooted($Value)) {
        $combined = $Value
    } else {
        $combined = $Base.TrimEnd('\') + '\' + $Value
    }
    $drive = ''
    $rest = $combined
    if ($combined -match '^([A-Za-z]:)\\?(.*)$') {
        $drive = $Matches[1]
        $rest = $Matches[2]
    }
    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($part in ($rest -split '[\\/]')) {
        if ($part -eq '' -or $part -eq '.') { continue }
        if ($part -eq '..') {
            if ($parts.Count -gt 0) { $parts.RemoveAt($parts.Count - 1) }
            continue
        }
        $parts.Add($part)
    }
    if ($parts.Count -eq 0) { return ($drive + '\') }
    return ($drive + '\' + ($parts -join '\'))
}

function Resolve-ConfigStateDir {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return (Join-Path $configDir 'state') }
    $text = [System.IO.File]::ReadAllText($Path)
    $match = [regex]::Match($text, '(?m)^\s*state_dir\s*=\s*"((?:[^"\\]|\\.)*)"')
    if (-not $match.Success) {
        $match = [regex]::Match($text, "(?m)^\s*state_dir\s*=\s*'([^']*)'")
    }
    if (-not $match.Success) { return (Join-Path $configDir 'state') }
    $value = $match.Groups[1].Value -replace '\\(["\\])', '$1'
    $base = [System.IO.Path]::GetDirectoryName($Path)
    if (-not $base) { $base = (Get-Location).Path }
    return (Join-PathLexical -Base $base -Value $value)
}

function New-TaskService {
    $svc = New-Object -ComObject Schedule.Service
    $svc.Connect()
    return $svc
}

# The registered \ych task (folder, task and its Exec arguments), or $null when
# it is not registered. Only "not found" counts as missing; any other failure
# is thrown, because the task may still exist.
function Get-TaskInfo {
    $svc = New-TaskService
    $folder = $svc.GetFolder('\')
    try {
        $task = $folder.GetTask($script:TaskName)
    } catch {
        # -2147024894 = 0x80070002 (file not found): the task is not registered.
        for ($e = $_.Exception; $null -ne $e; $e = $e.InnerException) {
            if ($e.HResult -eq -2147024894) { return $null }
        }
        throw
    }
    $doc = New-Object System.Xml.XmlDocument
    $doc.LoadXml($task.Xml)
    $ns = New-Object System.Xml.XmlNamespaceManager($doc.NameTable)
    $ns.AddNamespace('t', 'http://schemas.microsoft.com/windows/2004/02/mit/task')
    $argNode = $doc.SelectSingleNode('/t:Task/t:Actions/t:Exec/t:Arguments', $ns)
    $arguments = ''
    if ($null -ne $argNode) { $arguments = $argNode.InnerText }
    return @{ Folder = $folder; Task = $task; Arguments = $arguments }
}

function Get-ConfigPathFromArguments {
    param([string]$Arguments)
    $match = [regex]::Match($Arguments, '--daemon-config\s+"([^"]+)"')
    if ($match.Success) { return $match.Groups[1].Value }
    $match = [regex]::Match($Arguments, '--daemon-config\s+(\S+)')
    if ($match.Success) { return $match.Groups[1].Value }
    return $null
}

try {
    $taskInfo = Get-TaskInfo
} catch {
    [Console]::Error.WriteLine("Cannot check whether scheduled task '$($script:TaskName)' exists: $($_.Exception.Message)")
    [Console]::Error.WriteLine('Nothing was removed. The task may still exist and restart ychd every minute; fix the error and run this script again.')
    exit 1
}
$effectiveConfig = $configPath
$removedAnything = $false

if ($null -ne $taskInfo) {
    # Task mode: disable, stop ychd (fall back to stopping the task), delete.
    $schtasks = Join-Path $env:SystemRoot 'System32\schtasks.exe'
    & $schtasks /Change /TN '\ych' /DISABLE | Out-Null
    $taskConfig = Get-ConfigPathFromArguments -Arguments $taskInfo.Arguments
    if ($taskConfig) { $effectiveConfig = $taskConfig }
    $stopped = $false
    if (Test-Path -LiteralPath $installPath) {
        & $installPath daemonctl stop --daemon-config $effectiveConfig 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { $stopped = $true }
    }
    if (-not $stopped) {
        try { $null = $taskInfo.Task.Stop($null) } catch { }
    }
    $deleted = $false
    $lastError = $null
    for ($i = 0; $i -lt 25; $i++) {
        try {
            $taskInfo.Folder.DeleteTask($script:TaskName, 0)
            $deleted = $true
            break
        } catch {
            $lastError = $_.Exception.Message
            Start-Sleep -Milliseconds 200
        }
    }
    if (-not $deleted) {
        [Console]::Error.WriteLine("Cannot delete scheduled task '$($script:TaskName)': $lastError")
        exit 1
    }
    Write-Host "Scheduled task '$($script:TaskName)' disabled, stopped and deleted."
    $removedAnything = $true
}

& sc.exe query $script:ServiceName *> $null
if ($LASTEXITCODE -eq 0) {
    $current = Get-Service -Name $script:ServiceName -ErrorAction SilentlyContinue
    if ($null -ne $current -and $current.Status -ne 'Stopped') {
        & sc.exe stop $script:ServiceName | Out-Null
        $deadline = (Get-Date).AddSeconds(30)
        while ($true) {
            $svc = Get-Service -Name $script:ServiceName -ErrorAction SilentlyContinue
            if ($null -eq $svc -or $svc.Status -eq 'Stopped') { break }
            if ((Get-Date) -gt $deadline) {
                [Console]::Error.WriteLine("Service '$($script:ServiceName)' did not stop within 30 s.")
                exit 1
            }
            Start-Sleep -Milliseconds 200
        }
    }
    & sc.exe delete $script:ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) {
        [Console]::Error.WriteLine("sc.exe delete $($script:ServiceName) failed with exit code $LASTEXITCODE.")
        exit 1
    }
    Write-Host "Service '$($script:ServiceName)' stopped and deleted."
    $removedAnything = $true
} elseif (-not $removedAnything) {
    Write-Host "Service '$($script:ServiceName)' is not installed; nothing to delete."
}

# The firewall rules of `ych up`; harmless if they stay.
try {
    Get-NetFirewallRule -Name 'ych-7022-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction Stop
} catch {
    [Console]::Error.WriteLine("Cannot remove the firewall rules ych-7022-*: $($_.Exception.Message)")
}

$stateDir = Resolve-ConfigStateDir -Path $effectiveConfig
$configDirShown = Split-Path -Parent $effectiveConfig
if (-not $configDirShown) { $configDirShown = $configDir }
Write-Host 'Kept (not removed):'
Write-Host "  config directory: $configDirShown"
Write-Host "  daemon.toml:      $effectiveConfig"
Write-Host "  host key/cert:    $(Join-Path $configDirShown 'host.key.pem'), $(Join-Path $configDirShown 'host.cert.pem')"
Write-Host "  state directory:  $stateDir"
Write-Host "  install record:   $(Join-Path $stateDir 'service.json')"
Write-Host 'To remove everything, delete the config directory and the state directory by hand.'
exit 0
