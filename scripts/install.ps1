<#
.SYNOPSIS
Installs or removes ZenLog (zlog) for the current user on Windows 10 / Windows Server 2016 or newer (x86_64 and ARM64).

.DESCRIPTION
Works on Windows 10 and Windows Server 2016 or newer (x86_64 and ARM64, Windows PowerShell 5.1 and PowerShell 7) without administrator rights.

The binary comes from the first of these that applies:
  1. zlog.exe next to this script (an extracted release archive), unless -Version is given.
  2. The GitHub release, checked against its SHA256SUMS.

  irm https://raw.githubusercontent.com/PedroACFerreira/ZenLog/main/scripts/install.ps1 | iex

.PARAMETER Prefix
Where to install. Default: %USERPROFILE%\.local\bin, or ZLOG_INSTALL_DIR if set.

.PARAMETER Version
A release to download, such as 0.1.0, or latest.

.PARAMETER NoPath
Do not add the install folder to the user PATH.

.PARAMETER Uninstall
Remove zlog.exe and any agent skill files it installed.

.PARAMETER DryRun
Print what would be done without changing anything.
#>
[CmdletBinding()]
param(
    [string]$Prefix = '',
    [string]$Version = '',
    [switch]$NoPath,
    [switch]$Uninstall,
    [switch]$DryRun
)

& {
    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'

    $RepoSlug = 'PedroACFerreira/ZenLog'
    $Target = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64' -or $env:PROCESSOR_ARCHITEW6432 -eq 'ARM64') {
        'aarch64-pc-windows-msvc'
    } else {
        'x86_64-pc-windows-msvc'
    }

    try {
        [Net.ServicePointManager]::SecurityProtocol =
            [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]3072
    } catch {}

    function Write-Step([string]$Text) {
        if ($DryRun) { Write-Host "[dry-run] $Text" } else { Write-Host "  -> $Text" }
    }

    function Resolve-Prefix([string]$Raw) {
        if ($Raw -match '[;"<>|*?\x00-\x1f]' -or $Raw -notmatch '^([A-Za-z]:[\\/]|[\\/]{2}[^\\/])') {
            throw "invalid -Prefix '$Raw' (expected an absolute folder such as C:\Tools\bin)"
        }
        $full = [IO.Path]::GetFullPath($Raw).TrimEnd('\')
        if ($full -eq [IO.Path]::GetPathRoot($full).TrimEnd('\')) { throw "refusing -Prefix '$Raw' (it is the root of a drive)" }
        $sysRoot = if ($env:SystemRoot) { [IO.Path]::GetFullPath($env:SystemRoot).TrimEnd('\') } else { '' }
        if ($sysRoot -and ($full -ieq $sysRoot -or $full.StartsWith("$sysRoot\", [StringComparison]::OrdinalIgnoreCase))) {
            throw "refusing -Prefix '$Raw' (inside Windows system folder)"
        }
        if ($full -match '^[A-Za-z]:\\Windows(\\|$)') { throw "refusing -Prefix '$Raw' (inside Windows folder)" }
        if (Test-Path -LiteralPath $full -PathType Leaf) { throw "-Prefix '$full' is a file" }
        $full
    }

    # Streams 64 KiB windows (with 64-byte overlap) to check MZ + ZenLog marker without allocating 100 MiB.
    function Test-Zlog([string]$Path) {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
        $info = Get-Item -LiteralPath $Path -Force
        if ($info.Length -lt 64 -or $info.Length -gt 67108864) { return $false }
        $needle = 'cache/zlog/v1 append checkpoints'
        $enc = [Text.Encoding]::GetEncoding(28591)
        $share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
        $fs = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, $share)
        try {
            $buf = New-Object byte[] 65536
            $carry = ''
            $first = $true
            while (($n = $fs.Read($buf, 0, $buf.Length)) -gt 0) {
                if ($first) {
                    if ($n -lt 2 -or $buf[0] -ne 0x4D -or $buf[1] -ne 0x5A) { return $false }
                    $first = $false
                }
                $chunk = $carry + $enc.GetString($buf, 0, $n)
                if ($chunk.IndexOf($needle, [StringComparison]::Ordinal) -ge 0) { return $true }
                $carry = if ($chunk.Length -gt 64) { $chunk.Substring($chunk.Length - 64) } else { $chunk }
            }
            return $false
        } finally {
            $fs.Dispose()
        }
    }

    function Get-PathKey([string]$Folder) {
        [Environment]::ExpandEnvironmentVariables($Folder.Trim().Trim('"')).Replace('/', '\').TrimEnd('\').ToLowerInvariant()
    }

    # Edits the raw registry value so unexpanded entries such as %JAVA_HOME%\bin survive.
    function Edit-UserPath([bool]$Add) {
        $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', (-not $DryRun))
        if (-not $key) { return }
        try {
            $entries = @(([string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')).Split(';') | Where-Object { $_ })
            $mine = Get-PathKey $Prefix
            $others = @($entries | Where-Object { (Get-PathKey $_) -ne $mine })
            $present = $others.Count -ne $entries.Count
            if ($present -eq $Add) { return }
            if ($Add) { Write-Step "add $Prefix to your user PATH"; $new = @($Prefix) + $others }
            else { Write-Step "remove $Prefix from your user PATH"; $new = $others }
            if ($DryRun) { return }
            $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
            if ($key.GetValueNames() -contains 'Path') { $kind = $key.GetValueKind('Path') }
            $key.SetValue('Path', ($new -join ';'), $kind)
        } finally {
            $key.Dispose()
        }
        [Environment]::SetEnvironmentVariable('ZLOG_INSTALL_NOTIFY', $null, 'User')
    }

    function Get-File([string]$Url, [string]$OutFile) {
        $sysCurl = if ($env:SystemRoot) { Join-Path $env:SystemRoot 'System32\curl.exe' } else { '' }
        if ($sysCurl -and (Test-Path -LiteralPath $sysCurl -PathType Leaf)) {
            $curlExit = 1
            $oldEap = $ErrorActionPreference
            try {
                $ErrorActionPreference = 'Continue'
                try {
                    & $sysCurl -fsSL --proto =https --tlsv1.2 --connect-timeout 15 --max-time 180 -o $OutFile $Url 2>$null
                    $curlExit = $LASTEXITCODE
                } catch {
                    $curlExit = 1
                }
            } finally {
                $ErrorActionPreference = $oldEap
            }
            if ($curlExit -eq 0 -and (Test-Path -LiteralPath $OutFile -PathType Leaf)) { return }
        }
        try {
            if (Get-Command Invoke-WebRequest -ErrorAction SilentlyContinue) {
                Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing -TimeoutSec 180
            } else {
                $wc = New-Object Net.WebClient
                try { $wc.DownloadFile($Url, $OutFile) } finally { $wc.Dispose() }
            }
        } catch {
            throw "could not download ${Url}: $($_.Exception.Message)"
        }
    }

    function Get-Sha256Hex([string]$FilePath) {
        $sha = [Security.Cryptography.SHA256]::Create()
        $fs = New-Object IO.FileStream($FilePath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        try {
            [BitConverter]::ToString($sha.ComputeHash($fs)).Replace('-', '').ToLowerInvariant()
        } finally {
            $fs.Dispose()
            $sha.Dispose()
        }
    }

    function Get-Release([string]$Scratch) {
        $url = "https://github.com/$RepoSlug/releases/latest/download"
        if ($Version -and $Version -ne 'latest') { $url = "https://github.com/$RepoSlug/releases/download/v$Version" }
        Write-Step "download zlog for $Target from $url"
        if ($DryRun) { return '' }

        $null = [IO.Directory]::CreateDirectory($Scratch)
        $sums = Join-Path $Scratch 'SHA256SUMS'
        Get-File "$url/SHA256SUMS" $sums
        $pattern = '^([0-9A-Fa-f]{64}) [ *](zenlog-[0-9A-Za-z.+-]+-' + [regex]::Escape($Target) + '\.zip)$'
        $found = @([IO.File]::ReadAllLines($sums) | Where-Object { $_ -match $pattern })
        if ($found.Count -ne 1) { throw "the release has no single archive for $Target" }
        $null = $found[0] -match $pattern
        $want, $name = $Matches[1].ToLowerInvariant(), $Matches[2]

        $zip = Join-Path $Scratch $name
        Get-File "$url/$name" $zip
        $got = Get-Sha256Hex $zip
        if ($got -ne $want) { throw "SHA-256 mismatch for ${name}: expected $want, got $got" }
        Write-Host "  -> SHA-256 of $name verified"

        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $archive = [IO.Compression.ZipFile]::OpenRead($zip)
        try {
            foreach ($entry in $archive.Entries) {
                if ($entry.FullName -match '^[\\/ ]|:|(^|[\\/])\s*\.\.\s*([\\/]|$)') {
                    throw "refusing to extract ${name}, which has the unsafe path '$($entry.FullName)'"
                }
            }
        } finally {
            $archive.Dispose()
        }
        $out = Join-Path $Scratch 'out'
        [IO.Compression.ZipFile]::ExtractToDirectory($zip, $out)
        Join-Path (Join-Path $out ([IO.Path]::GetFileNameWithoutExtension($name))) 'zlog.exe'
    }

    # A running zlog.exe cannot be overwritten on Windows, but it can be renamed out of the way.
    function Install-Binary([string]$Source, [string]$Dest) {
        $id = [guid]::NewGuid().ToString('N')
        $new = Join-Path $Prefix ".zlog-new-$id"
        $old = Join-Path $Prefix ".zlog.exe.old.$PID"
        [IO.File]::Copy($Source, $new)
        try {
            if (Get-Command Unblock-File -ErrorAction SilentlyContinue) {
                Unblock-File -LiteralPath $new -ErrorAction SilentlyContinue
            }
            $had = Test-Path -LiteralPath $Dest -PathType Leaf
            if ($had) {
                Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
                [IO.File]::Move($Dest, $old)
            }
            try { [IO.File]::Move($new, $Dest) }
            catch { if ($had) { [IO.File]::Move($old, $Dest) }; throw }
        } finally {
            Remove-Item -LiteralPath $new, $old -Force -ErrorAction SilentlyContinue
        }
    }

    if ([Environment]::OSVersion.Platform -ne 'Win32NT') { throw 'this installer is for Windows; use install.sh elsewhere' }
    if (-not [Environment]::Is64BitOperatingSystem) { throw 'zlog needs 64-bit Windows' }
    if (-not $env:USERPROFILE -or -not [IO.Path]::IsPathRooted($env:USERPROFILE)) { throw 'USERPROFILE is not set to a folder' }
    $Version = $Version -replace '^v(?=\d)', ''
    if ($Version -and $Version -ne 'latest' -and $Version -notmatch '^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$') {
        throw "invalid -Version '$Version' (expected latest, or a version such as 0.1.0)"
    }
    if (-not $Prefix) { $Prefix = $env:ZLOG_INSTALL_DIR }
    if (-not $Prefix) { $Prefix = Join-Path $env:USERPROFILE '.local\bin' }
    $Prefix = Resolve-Prefix $Prefix
    $dest = Join-Path $Prefix 'zlog.exe'
    if (Test-Path -LiteralPath $dest -PathType Container) { throw "'$dest' is a folder" }
    $exists = Test-Path -LiteralPath $dest -PathType Leaf
    if ($exists -and -not (Test-Zlog $dest)) { throw "'$dest' is not a ZenLog program; leaving it alone" }

    if ($Uninstall) {
        if (-not $exists) { Write-Host "Nothing to remove: $dest does not exist."; return }
        Write-Step "remove agent skill files that zlog installed"
        Write-Step "remove $dest"
        if (-not $DryRun) {
            $oldNoAuto = $env:ZLOG_NO_AUTO_UPDATE
            try {
                $env:ZLOG_NO_AUTO_UPDATE = '1'
                & $dest --unwire-agents | Out-Host
            } finally {
                $env:ZLOG_NO_AUTO_UPDATE = $oldNoAuto
            }
            $retired = Join-Path $Prefix ".zlog.exe.old.$PID"
            Remove-Item -LiteralPath $retired -Force -ErrorAction SilentlyContinue
            try {
                [IO.File]::Move($dest, $retired)
                Remove-Item -LiteralPath $retired -Force -ErrorAction SilentlyContinue
            } catch {
                Remove-Item -LiteralPath $dest -Force
            }
        }
        $left = @(Get-ChildItem -LiteralPath $Prefix -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -ne 'zlog.exe' -and $_.Name -notlike '.zlog.exe.old.*' })
        if ($left.Count -eq 0) { Edit-UserPath $false }
        Write-Host 'Done. The checkpoint cache in %LOCALAPPDATA%\zlog is safe to delete.'
        return
    }

    $scratchBase = if ($env:LOCALAPPDATA -and [IO.Path]::IsPathRooted($env:LOCALAPPDATA)) {
        Join-Path $env:LOCALAPPDATA 'zlog'
    } else {
        Join-Path $env:USERPROFILE '.cache\zlog'
    }
    $scratch = Join-Path $scratchBase ('install-tmp-' + $PID + '-' + [guid]::NewGuid().ToString('N'))
    try {
        Write-Host "Installing ZenLog to $Prefix"
        $bundled = ''
        if ($PSScriptRoot) { $bundled = Join-Path $PSScriptRoot 'zlog.exe' }
        if (-not $Version -and $bundled -and (Test-Zlog $bundled)) { $exe = $bundled }
        else { $exe = Get-Release $scratch }

        Write-Step "install $dest"
        if (-not $DryRun) {
            if (-not (Test-Zlog $exe)) { throw "'$exe' is missing or is not a ZenLog program" }
            $oldNoAuto = $env:ZLOG_NO_AUTO_UPDATE
            try {
                $env:ZLOG_NO_AUTO_UPDATE = '1'
                $banner = @(& $exe --version)
            } finally {
                $env:ZLOG_NO_AUTO_UPDATE = $oldNoAuto
            }
            if ($LASTEXITCODE -ne 0 -or -not $banner) { throw "'$exe' does not run on this computer" }
            $null = [IO.Directory]::CreateDirectory($Prefix)
            Install-Binary $exe $dest
        }
        if (-not $NoPath) { Edit-UserPath $true }
    } finally {
        if (Test-Path -LiteralPath $scratch) { Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue }
    }
    if ($DryRun) { return }
    Write-Host "Installed $($banner[0]). Open a new terminal, then try: zlog path\to\service.log"
}
