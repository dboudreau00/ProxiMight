# Shared by build.ps1, test.ps1, run.ps1 and package.ps1. Dot-source it.

$PmxRepo = Split-Path -Parent $PSScriptRoot

function Get-PmxBuildDir([string]$Preset) {
    return (Join-Path $PmxRepo "build\$Preset")
}

# Puts cl, cmake, ctest, ninja and dumpbin on PATH from the newest Visual Studio
# that has the C++ tools. Does nothing inside a developer shell.
function Enter-PmxDevShell {
    if (-not $env:VSCMD_VER) {
        $installer = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer'
        $vswhere = Join-Path $installer 'vswhere.exe'
        if (-not (Test-Path $vswhere)) {
            throw "Visual Studio was not found. Install Visual Studio 2022 or later with 'Desktop development with C++'."
        }
        $vs = & $vswhere -latest -products * `
            -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
            -property installationPath
        if (-not $vs) {
            throw "Visual Studio has no C++ tools. Add 'Desktop development with C++' in the Visual Studio Installer."
        }
        $env:PATH = "$installer;$env:PATH" # the dev shell calls vswhere by name
        Import-Module (Join-Path $vs 'Common7\Tools\Microsoft.VisualStudio.DevShell.dll')
        Enter-VsDevShell -VsInstallPath $vs -SkipAutomaticLocation `
            -DevCmdArguments '-arch=x64 -host_arch=x64 -no_logo' | Out-Null
    }
    foreach ($tool in 'cl', 'cmake', 'ctest', 'ninja') {
        if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
            throw "'$tool' is not available. Add 'C++ CMake tools for Windows' in the Visual Studio Installer."
        }
    }
}

# Deletes a preset's build output. The dependency sources are pinned to commits, so
# they are kept unless -All is given or the checkout has another path than when
# they were fetched, which CMake does not accept.
function Clear-PmxBuild([string]$Preset, [switch]$All) {
    $dir = Get-PmxBuildDir $Preset
    if (-not (Test-Path $dir)) { return }
    foreach ($cache in Get-ChildItem "$dir\_deps\*-subbuild\CMakeCache.txt" -ErrorAction SilentlyContinue) {
        $source = (Select-String -LiteralPath $cache.FullName '^CMAKE_HOME_DIRECTORY:INTERNAL=(.+)$').Matches[0].Groups[1].Value
        if ($source -ne $cache.DirectoryName.Replace('\', '/')) { $All = $true }
    }
    if ($All) {
        Remove-Item -Recurse -Force $dir
        return
    }
    Get-ChildItem -Force $dir | Where-Object Name -ne '_deps' | Remove-Item -Recurse -Force
    $deps = Join-Path $dir '_deps'
    if (Test-Path $deps) {
        Get-ChildItem -Force $deps | Where-Object Name -notmatch '-(src|subbuild)$' |
            Remove-Item -Recurse -Force
    }
}

# Native tools report failure through their exit code, which PowerShell ignores.
function Invoke-PmxTool([string]$What, [scriptblock]$Command) {
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit code $LASTEXITCODE)." }
}
