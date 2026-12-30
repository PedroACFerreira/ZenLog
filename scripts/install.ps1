<#
.SYNOPSIS
Installs or removes ZenLog (zlog) for the current user on Windows x86_64.

.DESCRIPTION
Works in Windows PowerShell 5.1 and PowerShell 7, and never needs administrator rights.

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
    $Target = 'x86_64-pc-windows-msvc'

    function Write-Step([string]$Text) {
        if ($DryRun) { Write-Host "[dry-run] $Text" } else { Write-Host "  -> $Text" }
    }

    function Resolve-Prefix([string]$Raw) {
        if ($Raw -match '[;"<>|*?\x00-\x1f]' -or $Raw -notmatch '^([A-Za-z]:[\\/]|[\\/]{2}[^\\/])') {
            throw "invalid -Prefix '$Raw' (expected an absolute folder such as C:\Tools\bin)"
        }
        $full = [IO.Path]::GetFullPath($Raw).TrimEnd('\')
        if ($full -eq [IO.Path]::GetPathRoot($full).TrimEnd('\')) { throw "refusing -Prefix '$Raw' (it is the root of a drive)" }
        if (Test-Path -LiteralPath $full -PathType Leaf) { throw "-Prefix '$full' is a file" }
        $full
    }

    # True only for a real zlog build, so another program that shares the name is never touched.
    function Test-Zlog([string]$Path) {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
        $info = Get-Item -LiteralPath $Path -Force
        if ($info.Length -lt 64 -or $info.Length -gt 33554432) { return $false }
        $text = [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes($Path))
        $text.StartsWith('MZ', [StringComparison]::Ordinal) -and
            $text.IndexOf('cache/zlog/v1 append checkpoints', [StringComparison]::Ordinal) -ge 0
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
        # Setting any variable through this API tells open windows that the environment changed.
        [Environment]::SetEnvironmentVariable('ZLOG_INSTALL_NOTIFY', $null, 'User')
    }

    function Get-File([string]$Url, [string]$OutFile) {
        try { Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing -TimeoutSec 60 }
        catch { throw "could not download ${Url}: $($_.Exception.Message)" }
    }

    function Get-Release([string]$Scratch) {
        $url = "https://github.com/$RepoSlug/releases/latest/download"
        if ($Version -and $Version -ne 'latest') { $url = "https://github.com/$RepoSlug/releases/download/v$Version" }
        Write-Step "download zlog for $Target from $url"
        if ($DryRun) { return '' }

        [Net.ServicePointManager]::SecurityProtocol =
            [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $null = [IO.Directory]::CreateDirectory($Scratch)
        $sums = Join-Path $Scratch 'SHA256SUMS'
        Get-File "$url/SHA256SUMS" $sums
        $pattern = '^([0-9A-Fa-f]{64}) [ *](zenlog-[0-9A-Za-z.+-]+-' + [regex]::Escape($Target) + '\.zip)$'
        $found = @([IO.File]::ReadAllLines($sums) | Where-Object { $_ -match $pattern })
        if ($found.Count -ne 1) { throw "the release has no single archive for $Target" }
        $null = $found[0] -match $pattern
        $want, $name = $Matches[1], $Matches[2]

        $zip = Join-Path $Scratch $name
        Get-File "$url/$name" $zip
        $got = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
        if ($got -ne $want) { throw "SHA-256 mismatch for ${name}: expected $want, got $got" }
        Write-Host "  -> SHA-256 of $name verified"

        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $archive = [IO.Compression.ZipFile]::OpenRead($zip)
        try {
            foreach ($entry in $archive.Entries) {
                if ($entry.FullName -match '^[\\/]|:|(^|[\\/])\.\.([\\/]|$)') {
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
        $old = Join-Path $Prefix ".zlog-old-$id"
        [IO.File]::Copy($Source, $new)
        try {
            Unblock-File -LiteralPath $new -ErrorAction SilentlyContinue
            $had = Test-Path -LiteralPath $Dest -PathType Leaf
            if ($had) { [IO.File]::Move($Dest, $old) }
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
            & $dest --unwire-agents | Out-Host
            Remove-Item -LiteralPath $dest -Force
        }
        $left = @(Get-ChildItem -LiteralPath $Prefix -Force | Where-Object { $_.Name -ne 'zlog.exe' })
        if ($left.Count -eq 0) { Edit-UserPath $false }
        Write-Host 'Done. The checkpoint cache in %LOCALAPPDATA%\zlog is safe to delete.'
        return
    }

    $scratch = Join-Path ([IO.Path]::GetTempPath()) ('zlog-install-' + [guid]::NewGuid().ToString('N'))
    try {
        Write-Host "Installing ZenLog to $Prefix"
        $bundled = ''
        if ($PSScriptRoot) { $bundled = Join-Path $PSScriptRoot 'zlog.exe' }
        if (-not $Version -and $bundled -and (Test-Zlog $bundled)) { $exe = $bundled }
        else { $exe = Get-Release $scratch }

        Write-Step "install $dest"
        if (-not $DryRun) {
            if (-not (Test-Zlog $exe)) { throw "'$exe' is missing or is not a ZenLog program" }
            $banner = @(& $exe --version)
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
