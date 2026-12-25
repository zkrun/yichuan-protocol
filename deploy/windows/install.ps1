<#
.SYNOPSIS
Install or repair the Yichuan daemon (ych) on Windows, by default as the
scheduled task \ych (S4U, highest run level) without any password prompt
(spec 12.3 "Accounts", "Task mode", ADR-0018). -Mode Service keeps the W-06
Windows service under a user account.

.DESCRIPTION
-Mode Task (default): installs for the account running this script only,
never asks for a password, copies or upgrades ych.exe into
%LOCALAPPDATA%\ych\bin\ych.exe, keeps an existing daemon.toml, keys, tokens
and state unchanged (creating them only when missing), records service.json
with mode "task", grants SeBatchLogonRight and registers \ych through the Task
Scheduler. Repeating it re-registers the task and restarts ychd; running jobs
are not affected. If a service ych exists, it is stopped and deleted first
(mode switch).

-Mode Service: asks for the Windows account password (not a PIN), keeps the
existing W-06 behavior (fresh install, or credential recovery through
ChangeServiceConfigW only) and records mode "service" in service.json. If a
task \ych exists, the password is obtained before the task is deleted.

Run from an elevated (Administrator) PowerShell.

.PARAMETER Mode
Task (default, no password) or Service (SCM service with the account password).

.PARAMETER PrintBinaryPath
Print only the command line this script registers for -Mode and exit (no admin
check, no files written, no service or task touched, no credentials read).
#>
[CmdletBinding()]
param(
    [string]$Binary = (Join-Path (Get-Location).Path 'ych.exe'),
    [string]$Account = "$env:USERDOMAIN\$env:USERNAME",
    [string]$DaemonConfig = (Join-Path $HOME '.config\ych\daemon.toml'),
    [ValidateSet('Task', 'Service')]
    [string]$Mode = 'Task',
    [switch]$PrintBinaryPath
)

# UTF-8 output so paths with non-ASCII characters round-trip (Windows
# PowerShell 5.1 otherwise uses the OEM code page).
try {
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    [Console]::OutputEncoding = $utf8
    $OutputEncoding = $utf8
} catch { }

$script:ServiceName = 'ych'
$script:TaskName = 'ych'
$script:InstallDir = Join-Path $env:LOCALAPPDATA 'ych\bin'
$script:InstallPath = Join-Path $script:InstallDir 'ych.exe'

function Get-DaemonCommandLine {
    param([string]$ConfigPath, [string]$ModeName)
    $flag = if ($ModeName -ieq 'Service') { '--service' } else { '--task' }
    return ('"{0}" daemon {1} --daemon-config "{2}"' -f $script:InstallPath, $flag, $ConfigPath)
}

# Keep the caller's spelling of an already absolute path (Rust's temp_dir may
# be an 8.3 short name); only resolve a relative path against the current dir.
function Resolve-ConfigPath {
    param([string]$Path)
    if ([System.IO.Path]::IsPathRooted($Path)) {
        $trimmed = $Path.TrimEnd('\')
        if ($trimmed.Length -eq 2 -and $trimmed.EndsWith(':')) { return ($trimmed + '\') }
        return $trimmed
    }
    return [System.IO.Path]::GetFullPath($Path)
}

$ModeName = if ($Mode -ieq 'Service') { 'Service' } else { 'Task' }

if ($PrintBinaryPath) {
    $printConfig = Resolve-ConfigPath -Path $DaemonConfig
    Write-Output (Get-DaemonCommandLine -ConfigPath $printConfig -ModeName $ModeName)
    exit 0
}

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Administrator)) {
    [Console]::Error.WriteLine('This script must be run from an elevated (Administrator) PowerShell.')
    exit 2
}

$nativeSource = @'
using System;
using System.Runtime.InteropServices;
public static class YchW06Native {
  [StructLayout(LayoutKind.Sequential)] public struct SECURITY_ATTRIBUTES { public uint nLength; public IntPtr lpSecurityDescriptor; public int bInheritHandle; }
  [StructLayout(LayoutKind.Sequential)] public struct LSA_UNICODE_STRING { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }
  [StructLayout(LayoutKind.Sequential)] public struct LSA_OBJECT_ATTRIBUTES { public uint Length; public IntPtr RootDirectory; public IntPtr ObjectName; public uint Attributes; public IntPtr SecurityDescriptor; public IntPtr SecurityQualityOfService; }
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl, uint revision, out IntPtr sd, IntPtr size);
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool CreateDirectoryW(string path, ref SECURITY_ATTRIBUTES sa);
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr CreateFileW(string path, uint access, uint share, ref SECURITY_ATTRIBUTES sa, uint disposition, uint flags, IntPtr template);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool WriteFile(IntPtr handle, byte[] buffer, uint count, out uint written, IntPtr overlapped);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
  [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr memory);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern uint LsaOpenPolicy(IntPtr systemName, ref LSA_OBJECT_ATTRIBUTES attrs, uint access, out IntPtr policy);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode)] static extern uint LsaAddAccountRights(IntPtr policy, IntPtr sid, ref LSA_UNICODE_STRING rights, uint count);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode)] static extern uint LsaEnumerateAccountRights(IntPtr policy, IntPtr sid, out IntPtr rights, out uint count);
  [DllImport("advapi32.dll")] static extern uint LsaFreeMemory(IntPtr memory);
  [DllImport("advapi32.dll")] static extern uint LsaClose(IntPtr policy);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode)] static extern bool ConvertStringSidToSidW(string sid, out IntPtr psid);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr OpenSCManagerW(string machine, string database, uint access);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr OpenServiceW(IntPtr manager, string name, uint access);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "ChangeServiceConfigW", SetLastError = true)] static extern bool NativeChangeServiceConfigW(IntPtr service, uint serviceType, uint startType, uint errorControl, IntPtr binaryPath, IntPtr loadOrderGroup, IntPtr tagId, IntPtr dependencies, IntPtr startName, IntPtr password, IntPtr displayName);
  [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr handle);

  public static int CreatePrivateDirectory(string path, string sddl) {
    IntPtr sd;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out sd, IntPtr.Zero)) return Marshal.GetLastWin32Error();
    var sa = new SECURITY_ATTRIBUTES();
    sa.nLength = (uint)Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES));
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = 0;
    bool ok = CreateDirectoryW(path, ref sa);
    int err = ok ? 0 : Marshal.GetLastWin32Error();
    LocalFree(sd);
    return err;
  }

  public static int WritePrivateFile(string path, byte[] content, string sddl) {
    IntPtr sd;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out sd, IntPtr.Zero)) return Marshal.GetLastWin32Error();
    var sa = new SECURITY_ATTRIBUTES();
    sa.nLength = (uint)Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES));
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = 0;
    IntPtr handle = CreateFileW(path, 0x40000000, 0, ref sa, 2, 0x80, IntPtr.Zero);
    if (handle == new IntPtr(-1)) {
      int openErr = Marshal.GetLastWin32Error();
      LocalFree(sd);
      return openErr;
    }
    uint written;
    bool ok = WriteFile(handle, content, (uint)content.Length, out written, IntPtr.Zero);
    int err = ok ? 0 : Marshal.GetLastWin32Error();
    CloseHandle(handle);
    LocalFree(sd);
    return err;
  }

  public static string EnsureLogonRight(string sid, string right) {
    IntPtr psid;
    if (!ConvertStringSidToSidW(sid, out psid)) return "ConvertStringSidToSid failed " + Marshal.GetLastWin32Error();
    var attrs = new LSA_OBJECT_ATTRIBUTES();
    IntPtr policy;
    uint status = LsaOpenPolicy(IntPtr.Zero, ref attrs, 0x000F0FFF, out policy);
    if (status != 0) { LocalFree(psid); return "LsaOpenPolicy failed 0x" + status.ToString("X"); }
    string error = null;
    IntPtr rights;
    uint count;
    uint enumStatus = LsaEnumerateAccountRights(policy, psid, out rights, out count);
    bool has = false;
    if (enumStatus == 0) {
      int size = Marshal.SizeOf(typeof(LSA_UNICODE_STRING));
      for (uint i = 0; i < count; i++) {
        var item = (LSA_UNICODE_STRING)Marshal.PtrToStructure(new IntPtr(rights.ToInt64() + (long)i * size), typeof(LSA_UNICODE_STRING));
        string name = Marshal.PtrToStringUni(item.Buffer, item.Length / 2);
        if (name == right) has = true;
      }
      LsaFreeMemory(rights);
    }
    if (!has) {
      string rightName = right;
      var rightString = new LSA_UNICODE_STRING();
      rightString.Buffer = Marshal.StringToHGlobalUni(rightName);
      rightString.Length = (ushort)(rightName.Length * 2);
      rightString.MaximumLength = (ushort)(rightString.Length + 2);
      status = LsaAddAccountRights(policy, psid, ref rightString, 1);
      Marshal.FreeHGlobal(rightString.Buffer);
      if (status != 0) error = "LsaAddAccountRights failed 0x" + status.ToString("X");
    }
    LsaClose(policy);
    LocalFree(psid);
    return error ?? "";
  }

  public static string ChangeServiceConfigW(string service, string account, IntPtr passwordPtr) {
    IntPtr manager = OpenSCManagerW(null, null, 0x0001);
    if (manager == IntPtr.Zero) return "OpenSCManagerW failed " + Marshal.GetLastWin32Error();
    IntPtr svc = OpenServiceW(manager, service, 0x0002);
    if (svc == IntPtr.Zero) {
      int openErr = Marshal.GetLastWin32Error();
      CloseServiceHandle(manager);
      return "OpenServiceW failed " + openErr;
    }
    IntPtr accountPtr = Marshal.StringToHGlobalUni(account);
    bool ok = NativeChangeServiceConfigW(svc, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, accountPtr, passwordPtr, IntPtr.Zero);
    int err = ok ? 0 : Marshal.GetLastWin32Error();
    Marshal.FreeHGlobal(accountPtr);
    CloseServiceHandle(svc);
    CloseServiceHandle(manager);
    return err == 0 ? "" : ("ChangeServiceConfigW failed " + err);
  }
}
'@

if (-not ('YchW06Native' -as [type])) {
    Add-Type -TypeDefinition $nativeSource -Language CSharp
}

function Get-AccountSid {
    param([string]$Name)
    $nt = New-Object System.Security.Principal.NTAccount($Name)
    return $nt.Translate([System.Security.Principal.SecurityIdentifier]).Value
}

function Get-PrivateSddl {
    param([string]$AccountSid)
    return ('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;' + $AccountSid + ')')
}

# Lexical normalization matching windows/account.rs normalize_path: remove
# '.' and '..' and duplicate separators without expanding 8.3 names.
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
    param([string]$ConfigPath)
    $text = [System.IO.File]::ReadAllText($ConfigPath)
    $match = [regex]::Match($text, '(?m)^\s*state_dir\s*=\s*"((?:[^"\\]|\\.)*)"')
    if (-not $match.Success) {
        $match = [regex]::Match($text, "(?m)^\s*state_dir\s*=\s*'([^']*)'")
    }
    if (-not $match.Success) {
        throw "daemon.toml has no state_dir: $ConfigPath"
    }
    $value = $match.Groups[1].Value -replace '\\(["\\])', '$1'
    $base = [System.IO.Path]::GetDirectoryName($ConfigPath)
    if (-not $base) { $base = (Get-Location).Path }
    return (Join-PathLexical -Base $base -Value $value)
}

# Per-ACE validation of an existing root (mirrors windows/acl.rs): owner must
# be SYSTEM, Administrators or the service account; the DACL must be protected
# and every allow ACE must name one of those three. Never modifies the ACL.
function Test-PrivateRoot {
    param([string]$Path, [string]$AccountSid)
    $acl = Get-Acl -LiteralPath $Path
    $trusted = @('S-1-5-18', 'S-1-5-32-544', $AccountSid)
    $ownerSid = ''
    try {
        $ownerSid = (New-Object System.Security.Principal.NTAccount($acl.Owner)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    } catch { $ownerSid = '' }
    if ($trusted -notcontains $ownerSid) {
        return "owner $($acl.Owner) is not SYSTEM, Administrators or the service account"
    }
    if (-not $acl.AreAccessRulesProtected) {
        return 'the DACL is not protected (SE_DACL_PROTECTED is not set)'
    }
    $rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    $extra = @()
    foreach ($rule in $rules) {
        if ($rule.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow) {
            $sid = $rule.IdentityReference.Value
            if ($trusted -notcontains $sid) { $extra += $sid }
        }
    }
    if ($extra.Count -gt 0) {
        return ('extra allow ACEs: ' + ($extra -join ', '))
    }
    return ''
}

function Confirm-ServiceAccountSid {
    param([string]$AccountName, [string]$AccountSid, [string]$ConfigPath)
    $stateDir = Resolve-ConfigStateDir -ConfigPath $ConfigPath
    $recordPath = Join-Path $stateDir 'service.json'
    if (-not (Test-Path -LiteralPath $recordPath)) {
        throw "service.json not found at $recordPath; refusing to change credentials"
    }
    $record = Get-Content -LiteralPath $recordPath -Raw | ConvertFrom-Json
    if (-not $record.sid -or ($record.sid -ne $AccountSid)) {
        throw "service.json sid ($($record.sid)) does not match account $AccountName SID $AccountSid"
    }
    $recordedState = [string]$record.state_dir
    if (-not [System.IO.Path]::IsPathRooted($recordedState)) {
        throw "service.json state_dir is not absolute: $recordedState"
    }
    $recordedFull = [System.IO.Path]::GetFullPath($recordedState)
    if ($recordedFull.Length -gt 3) { $recordedFull = $recordedFull.TrimEnd('\') }
    if ($recordedFull -ne $stateDir) {
        throw "service.json state_dir ($recordedFull) does not match configured state_dir $stateDir"
    }
    return $stateDir
}

function Write-ServiceRecord {
    param([string]$StateDir, [string]$AccountSid, [string]$ModeName)
    $sddl = Get-PrivateSddl -AccountSid $AccountSid
    $escapedState = $StateDir.Replace('\', '\\').Replace('"', '\"')
    $modeLower = if ($ModeName -ieq 'Task') { 'task' } else { 'service' }
    $record = '{"sid":"' + $AccountSid + '","state_dir":"' + $escapedState + '","mode":"' + $modeLower + '"}'
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($record)
    $err = [YchW06Native]::WritePrivateFile((Join-Path $StateDir 'service.json'), $bytes, $sddl)
    if ($err -ne 0) { throw "cannot write service.json (win32 error $err)" }
}

function New-TaskService {
    $svc = New-Object -ComObject Schedule.Service
    $svc.Connect()
    return $svc
}

# Whether the task \ych is registered. Only "not found" counts as missing; any
# other failure is thrown, because the task may still exist.
function Test-TaskExists {
    $svc = New-TaskService
    $folder = $svc.GetFolder('\')
    try {
        $null = $folder.GetTask($script:TaskName)
        return $true
    } catch {
        # -2147024894 = 0x80070002 (file not found): the task is not registered.
        for ($e = $_.Exception; $null -ne $e; $e = $e.InnerException) {
            if ($e.HResult -eq -2147024894) { return $false }
        }
        throw
    }
}

function Get-TaskXml {
    param([string]$AccountSid, [string]$ExePath, [string]$Arguments)
    $sidXml = [System.Security.SecurityElement]::Escape($AccountSid)
    $exeXml = [System.Security.SecurityElement]::Escape($ExePath)
    $argsXml = [System.Security.SecurityElement]::Escape($Arguments)
    return @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <BootTrigger />
    <TimeTrigger><Repetition><Interval>PT1M</Interval></Repetition><StartBoundary>2020-01-01T00:00:00</StartBoundary></TimeTrigger>
  </Triggers>
  <Principals><Principal id="Author"><UserId>$sidXml</UserId><LogonType>S4U</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>$exeXml</Command><Arguments>$argsXml</Arguments></Exec></Actions>
</Task>
"@
}

function Disable-Task {
    $schtasks = Join-Path $env:SystemRoot 'System32\schtasks.exe'
    & $schtasks /Change /TN '\ych' /DISABLE | Out-Null
}

function Stop-Task {
    try {
        $svc = New-TaskService
        $folder = $svc.GetFolder('\')
        $task = $folder.GetTask($script:TaskName)
        $null = $task.Stop($null)
    } catch { }
}

function Remove-TaskDefinition {
    $svc = New-TaskService
    $folder = $svc.GetFolder('\')
    $last = $null
    for ($i = 0; $i -lt 25; $i++) {
        try {
            $folder.DeleteTask($script:TaskName, 0)
            return
        } catch {
            $last = $_
            Start-Sleep -Milliseconds 200
        }
    }
    throw "cannot delete scheduled task '$($script:TaskName)': $($last.Exception.Message)"
}

# Task mode switch (Service -> Task): stop and delete only the service itself;
# config, keys, state and service.json are handled by the new mode. This is
# the only place in this script that deletes a service.
function Remove-ExistingService {
    $null = & sc.exe query $script:ServiceName 2>&1
    if ($LASTEXITCODE -ne 0) { return }
    $current = Get-Service -Name $script:ServiceName -ErrorAction SilentlyContinue
    if ($null -ne $current -and $current.Status -ne 'Stopped') {
        & sc.exe stop $script:ServiceName | Out-Null
        $deadline = (Get-Date).AddSeconds(30)
        while ($true) {
            $current = Get-Service -Name $script:ServiceName -ErrorAction SilentlyContinue
            if ($null -eq $current -or $current.Status -eq 'Stopped') { break }
            if ((Get-Date) -gt $deadline) {
                throw "service $($script:ServiceName) did not stop within 30 s"
            }
            Start-Sleep -Milliseconds 200
        }
    }
    & sc.exe delete $script:ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe delete $($script:ServiceName) failed with exit code $LASTEXITCODE"
    }
    $deadline = (Get-Date).AddSeconds(15)
    while ($true) {
        $null = & sc.exe query $script:ServiceName 2>&1
        if ($LASTEXITCODE -ne 0) { break }
        if ((Get-Date) -gt $deadline) {
            throw "service $($script:ServiceName) was not removed"
        }
        Start-Sleep -Milliseconds 200
    }
}

# Service -> Task or Service conversion: disable the task first so the minute
# trigger cannot restart ychd, stop ychd through its stop event when possible,
# otherwise stop the task itself, then delete the task definition.
function Remove-ExistingTask {
    param([string]$ConfigPath)
    Disable-Task
    $stopped = $false
    if ((Test-Path -LiteralPath $script:InstallPath) -and (Test-Path -LiteralPath $ConfigPath)) {
        & $script:InstallPath daemonctl stop --daemon-config $ConfigPath 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { $stopped = $true }
    }
    if (-not $stopped) { Stop-Task }
    Remove-TaskDefinition
}

# Binary: skip when the content is identical; otherwise rename the old file
# first (a running shim may hold it, so it cannot be overwritten) and put the
# new one in place; the old file is deleted when nothing holds it.
function Install-BinaryIfChanged {
    if (-not (Test-Path -LiteralPath $Binary)) {
        throw "binary not found: $Binary"
    }
    New-Item -ItemType Directory -Force -Path $script:InstallDir | Out-Null
    $sourceFull = [System.IO.Path]::GetFullPath($Binary)
    $destFull = [System.IO.Path]::GetFullPath($script:InstallPath)
    if ($sourceFull -ieq $destFull) { return }
    if (Test-Path -LiteralPath $script:InstallPath) {
        $same = $false
        try {
            $sourceHash = (Get-FileHash -LiteralPath $Binary -Algorithm SHA256).Hash
            $destHash = (Get-FileHash -LiteralPath $script:InstallPath -Algorithm SHA256).Hash
            $same = ($sourceHash -eq $destHash)
        } catch { $same = $false }
        if ($same) { return }
        $stamp = (Get-Date).ToString('yyyyMMddHHmmssfff')
        $oldPath = Join-Path $script:InstallDir ('ych.exe.old-' + $stamp)
        Move-Item -LiteralPath $script:InstallPath -Destination $oldPath -Force
        Copy-Item -LiteralPath $Binary -Destination $script:InstallPath -Force
        Remove-Item -LiteralPath $oldPath -Force -ErrorAction SilentlyContinue
    } else {
        Copy-Item -LiteralPath $Binary -Destination $script:InstallPath -Force
    }
}

function Write-NewDaemonConfig {
    param([string]$ConfigPath, [string]$AccountName)
    $configDir = Split-Path -Parent $ConfigPath
    if (-not (Test-Path -LiteralPath $configDir)) {
        New-Item -ItemType Directory -Force -Path $configDir | Out-Null
    }
    $hostName = $env:COMPUTERNAME.ToLowerInvariant()
    $runAs = $AccountName.Replace('\', '\\').Replace('"', '\"')
    $toml = @"
name = "$hostName"
run_as = "$runAs"
state_dir = "state"
cert = "host.cert.pem"
key = "host.key.pem"
authorized_clients = "authorized_clients"
tokens = "tokens"

[[listen]]
addr = "127.0.0.1:7023"
auth = "bearer"
tls = false
"@
    [System.IO.File]::WriteAllText($ConfigPath, $toml, (New-Object System.Text.UTF8Encoding($false)))
    foreach ($name in @('authorized_clients', 'tokens')) {
        $path = Join-Path $configDir $name
        if (-not (Test-Path -LiteralPath $path)) {
            [System.IO.File]::WriteAllBytes($path, [byte[]]@())
        }
    }
    if (-not (Test-Path -LiteralPath (Join-Path $configDir 'host.key.pem'))) {
        & $script:InstallPath keygen --name host --out $configDir | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "ych keygen --name host failed with exit code $LASTEXITCODE" }
    }
}

function Initialize-PrivateStateRoot {
    param([string]$StateDir, [string]$AccountSid)
    $sddl = Get-PrivateSddl -AccountSid $AccountSid
    if (Test-Path -LiteralPath $StateDir) {
        # Existing root: validate per ACE, never change its ACL.
        $problem = Test-PrivateRoot -Path $StateDir -AccountSid $AccountSid
        if ($problem) {
            throw "existing state directory $StateDir is not private: $problem; fix permissions as documented"
        }
    } else {
        $err = [YchW06Native]::CreatePrivateDirectory($StateDir, $sddl)
        if ($err -ne 0 -and $err -ne 183) {
            throw "cannot create private state directory $StateDir (win32 error $err)"
        }
        $problem = Test-PrivateRoot -Path $StateDir -AccountSid $AccountSid
        if ($problem) {
            throw "state directory $StateDir is not private: $problem"
        }
    }
    return $sddl
}

function Install-TaskMode {
    param([string]$AccountName, [string]$AccountSid, [string]$ConfigPath, [bool]$ServiceExists, [bool]$TaskExisted)
    if ($ServiceExists) {
        Remove-ExistingService
    }
    Install-BinaryIfChanged
    if (-not (Test-Path -LiteralPath $ConfigPath)) {
        Write-NewDaemonConfig -ConfigPath $ConfigPath -AccountName $AccountName
    }
    $stateDir = Resolve-ConfigStateDir -ConfigPath $ConfigPath
    $sddl = Initialize-PrivateStateRoot -StateDir $stateDir -AccountSid $AccountSid
    New-Item -ItemType Directory -Force -Path (Join-Path $stateDir 'jobs') | Out-Null
    $escapedState = $stateDir.Replace('\', '\\').Replace('"', '\"')
    $record = '{"sid":"' + $AccountSid + '","state_dir":"' + $escapedState + '","mode":"task"}'
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($record)
    $err = [YchW06Native]::WritePrivateFile((Join-Path $stateDir 'service.json'), $bytes, $sddl)
    if ($err -ne 0) { throw "cannot write service.json (win32 error $err)" }

    $msg = [YchW06Native]::EnsureLogonRight($AccountSid, 'SeBatchLogonRight')
    if ($msg) { throw "cannot grant SeBatchLogonRight: $msg" }

    $taskArguments = ('daemon --task --daemon-config "{0}"' -f $ConfigPath)
    $taskXml = Get-TaskXml -AccountSid $AccountSid -ExePath $script:InstallPath -Arguments $taskArguments
    $taskSddl = 'D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;' + $AccountSid + ')'
    $svc = New-TaskService
    $folder = $svc.GetFolder('\')
    # RegisterTask: flags 6 = TASK_CREATE_OR_UPDATE, logon type 2 = S4U,
    # user and password are $null (the S4U principal is in the XML).
    $null = $folder.RegisterTask($script:TaskName, $taskXml, 6, $null, $null, 2, $taskSddl)

    if ($TaskExisted) {
        # Repeated run = repair or upgrade: re-registered, now restart ychd.
        & $script:InstallPath daemonctl restart --daemon-config $ConfigPath 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Show-LogTail -StateDir $stateDir
            throw "daemonctl restart failed with exit code $LASTEXITCODE"
        }
    } else {
        $schtasks = Join-Path $env:SystemRoot 'System32\schtasks.exe'
        & $schtasks /Run /TN '\ych' | Out-Null
    }
    Wait-TaskReady -StateDir $stateDir -ConfigPath $ConfigPath
}

# Fresh service install (or task -> service conversion). Existing config, keys
# and tokens are never overwritten; they are created only when missing.
function Install-NewService {
    param([PSCredential]$Credential, [string]$AccountName, [string]$AccountSid, [string]$ConfigPath)
    if (-not (Test-Path -LiteralPath $Binary)) {
        throw "binary not found: $Binary"
    }
    New-Item -ItemType Directory -Force -Path $script:InstallDir | Out-Null
    $needCopy = $true
    if (Test-Path -LiteralPath $script:InstallPath) {
        try {
            $sourceHash = (Get-FileHash -LiteralPath $Binary -Algorithm SHA256).Hash
            $destHash = (Get-FileHash -LiteralPath $script:InstallPath -Algorithm SHA256).Hash
            if ($sourceHash -eq $destHash) { $needCopy = $false }
        } catch { $needCopy = $true }
        if ($needCopy) {
            $stamp = (Get-Date).ToString('yyyyMMddHHmmssfff')
            $oldPath = Join-Path $script:InstallDir ('ych.exe.old-' + $stamp)
            Move-Item -LiteralPath $script:InstallPath -Destination $oldPath -Force
            Copy-Item -LiteralPath $Binary -Destination $script:InstallPath -Force
            Remove-Item -LiteralPath $oldPath -Force -ErrorAction SilentlyContinue
        }
    } else {
        Copy-Item -LiteralPath $Binary -Destination $script:InstallPath -Force
    }

    if (-not (Test-Path -LiteralPath $ConfigPath)) {
        Write-NewDaemonConfig -ConfigPath $ConfigPath -AccountName $AccountName
    }

    $stateDir = Resolve-ConfigStateDir -ConfigPath $ConfigPath
    $sddl = Initialize-PrivateStateRoot -StateDir $stateDir -AccountSid $AccountSid
    New-Item -ItemType Directory -Force -Path (Join-Path $stateDir 'jobs') | Out-Null
    $escapedState = $stateDir.Replace('\', '\\').Replace('"', '\"')
    $record = '{"sid":"' + $AccountSid + '","state_dir":"' + $escapedState + '","mode":"service"}'
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($record)
    $err = [YchW06Native]::WritePrivateFile((Join-Path $stateDir 'service.json'), $bytes, $sddl)
    if ($err -ne 0) { throw "cannot write service.json (win32 error $err)" }

    $msg = [YchW06Native]::EnsureLogonRight($AccountSid, 'SeServiceLogonRight')
    if ($msg) { throw "cannot grant SeServiceLogonRight: $msg" }

    $binaryPathName = Get-DaemonCommandLine -ConfigPath $ConfigPath -ModeName 'Service'
    New-Service -Name $script:ServiceName -DisplayName 'Yichuan daemon (ych)' -StartupType Automatic -Credential $Credential -BinaryPathName $binaryPathName | Out-Null
    & sc.exe failure $script:ServiceName 'reset=' 86400 'actions=' 'restart/5000/restart/5000/restart/5000' | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe failure failed with exit code $LASTEXITCODE"
    }
}

# Existing service (credential recovery): stop the service, update only
# lpServiceStartName / lpPassword through ChangeServiceConfigW (lpBinaryPathName
# is NULL, ImagePath unchanged), verify service.json SID and state path agree.
# Does not delete or recreate the service and does not copy the binary.
function Update-ExistingService {
    param([PSCredential]$Credential, [string]$AccountName, [string]$AccountSid, [string]$ConfigPath)
    $stateDir = Confirm-ServiceAccountSid -AccountName $AccountName -AccountSid $AccountSid -ConfigPath $ConfigPath
    $current = Get-Service -Name $script:ServiceName -ErrorAction SilentlyContinue
    if ($null -ne $current -and $current.Status -ne 'Stopped') {
        Stop-Service -Name $script:ServiceName -Force -ErrorAction SilentlyContinue
        $deadline = (Get-Date).AddSeconds(30)
        while ((Get-Service -Name $script:ServiceName).Status -ne 'Stopped') {
            if ((Get-Date) -gt $deadline) {
                throw "service $($script:ServiceName) did not stop within 30 s"
            }
            Start-Sleep -Milliseconds 200
        }
    }
    $passwordPtr = [Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($Credential.Password)
    try {
        $msg = [YchW06Native]::ChangeServiceConfigW($script:ServiceName, $AccountName, $passwordPtr)
        if ($msg) { throw $msg }
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($passwordPtr)
    }
    $msg = [YchW06Native]::EnsureLogonRight($AccountSid, 'SeServiceLogonRight')
    if ($msg) { throw "cannot grant SeServiceLogonRight: $msg" }
    return $stateDir
}

function Show-LogTail {
    param([string]$StateDir)
    $log = Join-Path $StateDir 'ychd.log'
    if (Test-Path -LiteralPath $log) {
        [Console]::Error.WriteLine('--- last 20 lines of ychd.log ---')
        Get-Content -LiteralPath $log -Tail 20 | ForEach-Object { [Console]::Error.WriteLine($_) }
    }
}

function Wait-ServiceRunning {
    param([string]$StateDir)
    $deadline = (Get-Date).AddSeconds(30)
    while ($true) {
        $svc = Get-Service -Name $script:ServiceName -ErrorAction SilentlyContinue
        if ($null -ne $svc -and $svc.Status -eq 'Running') { return }
        if ($null -ne $svc -and $svc.Status -eq 'Stopped') {
            Show-LogTail -StateDir $StateDir
            throw "service $($script:ServiceName) stopped while starting"
        }
        if ((Get-Date) -gt $deadline) {
            Show-LogTail -StateDir $StateDir
            throw "service $($script:ServiceName) did not reach Running within 30 s"
        }
        Start-Sleep -Milliseconds 200
    }
}

function Wait-TaskReady {
    param([string]$StateDir, [string]$ConfigPath)
    $deadline = (Get-Date).AddSeconds(30)
    while ($true) {
        $null = & $script:InstallPath daemonctl status --daemon-config $ConfigPath 2>$null
        if ($LASTEXITCODE -eq 0) { return }
        if ((Get-Date) -gt $deadline) {
            Show-LogTail -StateDir $StateDir
            throw "daemon did not become ready within 30 s"
        }
        Start-Sleep -Milliseconds 200
    }
}

function Install-ServiceMode {
    param([string]$AccountName, [string]$AccountSid, [string]$ConfigPath, [bool]$TaskExisted, [bool]$ServiceExists)
    Write-Host "Account: $AccountName ($AccountSid)"
    Write-Host "Enter the Windows account password for $AccountName (not your PIN)."
    $credential = Get-Credential -UserName $AccountName -Message "Windows account password for $AccountName (not your PIN)"
    if ($null -eq $credential) {
        [Console]::Error.WriteLine('Credential prompt cancelled.')
        return 1
    }
    $stateDir = $null
    try {
        # The password is obtained before the other mode's task is deleted.
        if ($TaskExisted) {
            Remove-ExistingTask -ConfigPath $ConfigPath
        }
        if ($ServiceExists) {
            $stateDir = Update-ExistingService -Credential $credential -AccountName $AccountName -AccountSid $AccountSid -ConfigPath $ConfigPath
            Write-ServiceRecord -StateDir $stateDir -AccountSid $AccountSid -ModeName 'Service'
            Write-Host "Updated credentials for existing service '$($script:ServiceName)' (service not recreated, binary not copied)."
        } else {
            Install-NewService -Credential $credential -AccountName $AccountName -AccountSid $AccountSid -ConfigPath $ConfigPath
            $stateDir = Resolve-ConfigStateDir -ConfigPath $ConfigPath
        }
        Start-Service -Name $script:ServiceName
        Wait-ServiceRunning -StateDir $stateDir
        Write-Host "Service '$($script:ServiceName)' is Running as $AccountName."
        Write-Host 'Next steps:'
        Write-Host ("  ych token new <NAME> --daemon-config `"{0}`" --out .\win.token" -f $ConfigPath)
        Write-Host '  Run cloudflared as a service and point its ingress to http://127.0.0.1:7023 (see deploy\windows.md).'
        return 0
    } catch {
        [Console]::Error.WriteLine("Install failed: $($_.Exception.Message)")
        if ($stateDir) { Show-LogTail -StateDir $stateDir }
        return 1
    }
}

# services.msc shows a local account as .\name; account lookup needs COMPUTER\name.
if ($Account.StartsWith('.\')) { $Account = $env:COMPUTERNAME + $Account.Substring(1) }
$daemonConfigPath = Resolve-ConfigPath -Path $DaemonConfig
$serviceExists = $false
$null = & sc.exe query $script:ServiceName 2>&1
if ($LASTEXITCODE -eq 0) { $serviceExists = $true }
try {
    $taskExists = Test-TaskExists
} catch {
    [Console]::Error.WriteLine("Cannot check whether scheduled task '$($script:TaskName)' exists: $($_.Exception.Message)")
    [Console]::Error.WriteLine('Nothing was changed. Fix the error and run this script again.')
    exit 1
}

try {
    $accountSid = Get-AccountSid -Name $Account
} catch {
    [Console]::Error.WriteLine("Cannot resolve account '$Account': $($_.Exception.Message)")
    exit 1
}

if ($ModeName -eq 'Task') {
    $currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if ($accountSid -ne $currentSid) {
        [Console]::Error.WriteLine("Task mode can only install for the account running this script; -Account $Account is another account. Sign in as $Account or use -Mode Service.")
        exit 1
    }
    try {
        Install-TaskMode -AccountName $Account -AccountSid $accountSid -ConfigPath $daemonConfigPath -ServiceExists $serviceExists -TaskExisted $taskExists
        Write-Host "Scheduled task '$($script:TaskName)' is running ychd as $Account."
        Write-Host 'Next steps:'
        Write-Host ("  ych token new <NAME> --daemon-config `"{0}`" --out .\win.token" -f $daemonConfigPath)
        Write-Host '  Run cloudflared as a service and point its ingress to http://127.0.0.1:7023 (see deploy\windows.md).'
    } catch {
        [Console]::Error.WriteLine("Install failed: $($_.Exception.Message)")
        exit 1
    }
    exit 0
}

if (-not $serviceExists -and -not $taskExists -and (Test-Path -LiteralPath $daemonConfigPath)) {
    [Console]::Error.WriteLine("Daemon config already exists: $daemonConfigPath")
    [Console]::Error.WriteLine('This installer never overwrites an existing config for a new service.')
    [Console]::Error.WriteLine('Uninstall first: run deploy\windows\uninstall.ps1 (stops and deletes the service),')
    [Console]::Error.WriteLine("then remove the config directory '$(Split-Path -Parent $daemonConfigPath)' and run this script again.")
    exit 1
}

if ($serviceExists) {
    try {
        $null = Resolve-ConfigStateDir -ConfigPath $daemonConfigPath
        $null = Confirm-ServiceAccountSid -AccountName $Account -AccountSid $accountSid -ConfigPath $daemonConfigPath
    } catch {
        [Console]::Error.WriteLine("Refusing to update credentials: $($_.Exception.Message)")
        exit 1
    }
}

$exitCode = Install-ServiceMode -AccountName $Account -AccountSid $accountSid -ConfigPath $daemonConfigPath -TaskExisted $taskExists -ServiceExists $serviceExists
exit $exitCode
