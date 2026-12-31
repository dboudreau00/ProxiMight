#Requires -Version 5.1
<#
.SYNOPSIS
    Configure and build ProxiMight with Visual Studio's own CMake and Ninja.
.PARAMETER Preset
    A preset from CMakePresets.json. Default: windows-debug.
.PARAMETER Clean
    Delete the build output first. Downloaded dependency sources are kept.
.PARAMETER CleanAll
    Delete the build output and the dependency sources.
.EXAMPLE
    tools/build.ps1 -Preset windows-release -Clean
#>
[CmdletBinding()]
param(
    [string]$Preset = 'windows-debug',
    [switch]$Clean,
    [switch]$CleanAll
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

Enter-PmxDevShell
if ($Clean -or $CleanAll) { Clear-PmxBuild $Preset -All:$CleanAll }

# The linker writes the path of its temp files into the PDB. Without this that is
# the user's temp folder, and with it the account name.
$oldTmp = $env:TMP, $env:TEMP
$tmp = Join-Path (Get-PmxBuildDir $Preset) 'tmp'
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$env:TMP = $env:TEMP = $tmp

Push-Location $PmxRepo
try {
    Write-Host "==> Configuring $Preset (the first run downloads the dependencies)" -ForegroundColor Cyan
    Invoke-PmxTool 'Configure' { cmake --preset $Preset }
    Write-Host "==> Building $Preset" -ForegroundColor Cyan
    Invoke-PmxTool 'Build' { cmake --build --preset $Preset }
}
finally {
    Pop-Location
    $env:TMP, $env:TEMP = $oldTmp
}
Write-Host "==> Built $(Join-Path (Get-PmxBuildDir $Preset) 'bin\proximight.exe')" -ForegroundColor Green
