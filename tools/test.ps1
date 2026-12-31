#Requires -Version 5.1
<#
.SYNOPSIS
    Run the test suite of a preset that tools/build.ps1 has built.
.PARAMETER Preset
    Default: windows-debug.
.PARAMETER Filter
    Only run tests whose name matches this regular expression.
#>
[CmdletBinding()]
param(
    [string]$Preset = 'windows-debug',
    [string]$Filter = '.'
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

if (-not (Test-Path (Get-PmxBuildDir $Preset))) {
    throw "$Preset is not built. Run: tools/build.ps1 -Preset $Preset"
}
Enter-PmxDevShell
Push-Location $PmxRepo
try {
    Invoke-PmxTool 'Tests' { ctest --preset $Preset -R $Filter }
}
finally {
    Pop-Location
}
