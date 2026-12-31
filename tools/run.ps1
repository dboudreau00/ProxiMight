#Requires -Version 5.1
<#
.SYNOPSIS
    Run a built proximight.exe. Extra arguments are passed on.
.EXAMPLE
    tools/run.ps1 -Preset windows-release --panel=rules
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$Preset = 'windows-debug',
    [Parameter(ValueFromRemainingArguments)][string[]]$ProgramArgs
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

$exe = Join-Path (Get-PmxBuildDir $Preset) 'bin\proximight.exe'
if (-not (Test-Path $exe)) {
    throw "$Preset is not built. Run: tools/build.ps1 -Preset $Preset"
}
& $exe @ProgramArgs
