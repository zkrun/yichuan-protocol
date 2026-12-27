# Install or update `ych` for this account from the latest release, in
# PowerShell (Windows PowerShell 5.1 or later, x86_64):
#
#   irm https://raw.githubusercontent.com/zkrun/yichuan-protocol/main/deploy/install.ps1 | iex
#
# With arguments for the new ych, here to make this computer a host:
#
#   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/zkrun/yichuan-protocol/main/deploy/install.ps1))) up
#
# It downloads one file, compares it with SHA256SUMS of the same release and
# puts it in %LOCALAPPDATA%\Programs\ych. Administrator rights are not needed
# for that; `ych up` asks for them itself.
#
# $env:YCH_VERSION = 'v0.5.0' takes that release. This is not the installer of
# the scheduled task (deploy/windows/install.ps1), which is part of ych.exe.

# A function, so that nothing here changes the settings of the caller's
# session, and a download cut short runs nothing.
function Install-Ych {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'  # the bar makes 5.1 very slow
    if ($env:OS -ne 'Windows_NT') { throw 'ych install: this script is for Windows; for Linux use deploy/install.sh' }
    if (-not [Environment]::Is64BitOperatingSystem) { throw 'ych install: needs 64-bit Windows' }
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $file = 'ych-windows-x86_64.exe'
    $releases = 'https://github.com/zkrun/yichuan-protocol/releases'
    if ($env:YCH_DOWNLOAD_BASE) { $base = $env:YCH_DOWNLOAD_BASE }
    elseif ($env:YCH_VERSION) { $base = "$releases/download/$($env:YCH_VERSION)" }
    else { $base = "$releases/latest/download" }

    $dir = Join-Path $env:LOCALAPPDATA 'Programs\ych'
    $exe = Join-Path $dir 'ych.exe'
    $tmp = Join-Path $dir ".install-$PID"
    New-Item -ItemType Directory -Force $tmp | Out-Null
    try {
        Invoke-WebRequest "$base/SHA256SUMS" -OutFile "$tmp\SHA256SUMS" -UseBasicParsing
        Invoke-WebRequest "$base/$file" -OutFile "$tmp\ych.exe" -UseBasicParsing
        $line = Get-Content "$tmp\SHA256SUMS" | Where-Object { $_ -match "\s\*?$([regex]::Escape($file))$" } | Select-Object -First 1
        $want = "$line".Split(' ')[0]
        $got = (Get-FileHash "$tmp\ych.exe" -Algorithm SHA256).Hash
        if (-not $want -or $want -ne $got) { throw "ych install: checksum mismatch for $file; nothing was installed" }
        # A running program cannot be overwritten, but it can be renamed.
        Remove-Item "$exe.old-*" -Force -ErrorAction SilentlyContinue
        if (Test-Path $exe) { Move-Item $exe "$exe.old-$([IO.Path]::GetRandomFileName())" }
        Move-Item -Force "$tmp\ych.exe" $exe
        Remove-Item "$exe.old-*" -Force -ErrorAction SilentlyContinue
    } finally {
        Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }

    # From here on a program that writes to stderr is no error.
    $ErrorActionPreference = 'Continue'
    if (($env:Path -split ';') -notcontains $dir) { $env:Path += ";$dir" }
    Write-Host "ych install: $(& $exe --version) is in $exe"
    Write-Host 'ych install: `ych` works in this window. Elsewhere use the full path, or add that directory to PATH in the Windows settings.'
    if ($args.Count -gt 0) {
        # PowerShell has made an array of a code such as `a,b,c`.
        $pass = @($args | ForEach-Object { if ($_ -is [array]) { $_ -join ',' } else { "$_" } })
        & $exe @pass
    }
}

if ($args) { Install-Ych @args } else { Install-Ych }
