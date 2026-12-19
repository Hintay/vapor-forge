# Download a Vapor Forge release and install it into the Windows Steam client.
#
#   irm https://raw.githubusercontent.com/Hintay/vapor-forge/main/scripts/get.ps1 | iex
#
# With arguments:
#
#   iex "& { $(irm https://raw.githubusercontent.com/Hintay/vapor-forge/main/scripts/get.ps1) } uninstall"
#
# Commands: install (default), uninstall, help. Options: -Version TAG to use a
# release other than the latest, -SteamPath DIR when Steam is not where its
# registry entry says.

param(
    [ValidateSet('install', 'uninstall', 'help')]
    [string]$Command = 'install',
    [string]$Version = '',
    [string]$SteamPath = ''
)

$ErrorActionPreference = 'Stop'
$Repo = 'Hintay/vapor-forge'
$Library = 'version.dll'
# Every Vapor Forge build carries this name; another tool's version.dll does
# not, and is never replaced or removed.
$Marker = 'vapor-forge'

function Fail([string]$Message) {
    throw "error: $Message"
}

function Find-Steam {
    if ($SteamPath) { return $SteamPath }
    foreach ($key in 'HKCU:\Software\Valve\Steam', 'HKLM:\SOFTWARE\WOW6432Node\Valve\Steam') {
        $entry = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
        foreach ($name in 'SteamPath', 'InstallPath') {
            $path = $entry.$name
            if ($path -and (Test-Path -LiteralPath (Join-Path $path 'steam.exe'))) {
                return [IO.Path]::GetFullPath($path)
            }
        }
    }
    Fail 'Steam was not found; pass -SteamPath with the folder that holds steam.exe'
}

function Assert-SteamStopped([string]$Steam) {
    $running = Get-Process -Name steam -ErrorAction SilentlyContinue | Where-Object {
        $_.Path -and ([IO.Path]::GetDirectoryName($_.Path) -eq $Steam)
    }
    if ($running) { Fail 'Steam is running; exit Steam and run this again' }
}

function Test-OurLibrary([string]$Path) {
    $text = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($Path))
    return $text.Contains($Marker)
}

function Get-LatestVersion {
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ 'User-Agent' = 'vapor-forge' }
    if (-not $release.tag_name) { Fail "no published release found for $Repo" }
    return $release.tag_name
}

# Steam mods that load from DLLs in the Steam folder: a tool is present when
# one of its marker files is, and then its loader files are taken out. Their
# config folders stay; nothing reads them without the loader.
$OtherMods = @(
    @{ Name = 'OpenSteamTool'; Markers = @('OpenSteamTool.dll'); Files = @('OpenSteamTool.dll', 'dwmapi.dll', 'xinput1_4.dll') },
    # stbase.dll is the current host; 1.8 releases loaded through hid.dll.
    @{ Name = 'SteamTools'; Markers = @('stbase.dll', 'hid.dll'); Files = @('stbase.dll', 'hid.dll', 'dwmapi.dll', 'xinput1_4.dll') }
)

function Clear-OtherMods([string]$Steam) {
    $names = @()
    $files = @()
    foreach ($mod in $OtherMods) {
        $present = $mod.Markers | Where-Object { Test-Path -LiteralPath (Join-Path $Steam $_) -PathType Leaf }
        if (-not $present) { continue }
        $names += $mod.Name
        $files += $mod.Files | Where-Object { Test-Path -LiteralPath (Join-Path $Steam $_) -PathType Leaf }
    }
    if (-not $names) { return }
    $found = @($files | Select-Object -Unique | ForEach-Object { Get-Item -LiteralPath (Join-Path $Steam $_) })
    Write-Host "Found $($names -join ' and ') in the Steam folder:"
    $found | ForEach-Object { Write-Host "  $($_.Name)" }
    Write-Host 'Running two Steam mods at the same time can cause unpredictable problems.'
    $backup = Join-Path $Steam ('vapor-forge-backup\' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
    $answer = Read-Host "Move these files to $backup and continue? [y/N]"
    if ($answer -notmatch '^(y|yes)$') { Fail 'Vapor Forge was not installed' }
    New-Item -ItemType Directory -Path $backup -Force | Out-Null
    $found | ForEach-Object { Move-Item -LiteralPath $_.FullName -Destination $backup }
    Write-Host "Moved to $backup; move them back to restore the other mod."
}

function Install-VaporForge([string]$Steam) {
    $target = Join-Path $Steam $Library
    if ((Test-Path -LiteralPath $target) -and -not (Test-OurLibrary $target)) {
        Fail "$target belongs to another tool; remove it first, Vapor Forge does not run alongside other Steam mods"
    }
    Clear-OtherMods $Steam
    $tag =if ($Version) { $Version } else { Get-LatestVersion }
    $name = "vapor-forge-$tag-windows-x64"
    # The download is unpacked next to where it is installed: an elevated
    # run then never takes the library from a folder that programs without
    # those rights can write to.
    $work = Join-Path $Steam ("vapor-forge-install-" + [Guid]::NewGuid())
    New-Item -ItemType Directory -Path $work | Out-Null
    try {
        Write-Host "Downloading Vapor Forge $tag"
        $archive = Join-Path $work "$name.zip"
        $ProgressPreference = 'SilentlyContinue'
        Invoke-WebRequest -Uri "https://github.com/$Repo/releases/download/$tag/$name.zip" -OutFile $archive -UseBasicParsing
        Expand-Archive -LiteralPath $archive -DestinationPath $work
        $source = Join-Path (Join-Path $work $name) $Library
        if (-not (Test-Path -LiteralPath $source)) { Fail "$name.zip has no $Library" }
        Copy-Item -LiteralPath $source -Destination $target -Force
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
    Write-Host "Installed $target"
    Write-Host 'Start Steam as usual; Vapor Forge loads with it.'
}

function Uninstall-VaporForge([string]$Steam) {
    $target = Join-Path $Steam $Library
    if (-not (Test-Path -LiteralPath $target)) {
        Write-Host "Vapor Forge is not installed in $Steam"
    } elseif (-not (Test-OurLibrary $target)) {
        Fail "$target belongs to another tool; leaving it in place"
    } else {
        Remove-Item -LiteralPath $target -Force
        Write-Host "Removed $target"
    }
    # Files an in-client update leaves until the next Steam start.
    Get-ChildItem -LiteralPath $Steam -Filter "$Library.vf-*" -ErrorAction SilentlyContinue |
        Remove-Item -Force -ErrorAction SilentlyContinue
    Write-Host "Your configuration in $env:APPDATA\vapor-forge is kept."
}

if ($Command -eq 'help') {
    Write-Host @'
usage: get.ps1 [install|uninstall|help] [-Version TAG] [-SteamPath DIR]

commands:
  install     install or update Vapor Forge (default)
  uninstall   remove Vapor Forge; configuration is kept
  help        show this message

options:
  -Version TAG     use the release TAG, such as v0.1.2, instead of the latest
  -SteamPath DIR   the folder that holds steam.exe, when the registry is wrong
'@
    return
}

# Windows PowerShell 5.1 does not offer TLS 1.2 to GitHub by default.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$steam = Find-Steam
Assert-SteamStopped $steam
try {
    if ($Command -eq 'install') {
        Install-VaporForge $steam
    } else {
        Uninstall-VaporForge $steam
    }
} catch [UnauthorizedAccessException] {
    Fail "cannot write to $steam; run PowerShell as administrator"
}
