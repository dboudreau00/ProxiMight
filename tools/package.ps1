#Requires -Version 5.1
<#
.SYNOPSIS
    Build, test and check the shipped program, then write the release files to
    dist/.

.DESCRIPTION
    dist/ProxiMight-<version>-windows-x64-with-driver.zip   the download, ready to use
    dist/ProxiMight-<version>-windows-x64.zip               the same without WinDivert
    dist/ProxiMight-<version>-windows-x64-symbols.zip       the PDB
    dist/WinDivert-2.2.2-source.zip                         the source its licence asks for
    dist/SHA256SUMS.txt                                     checksums of them

    WinDivert comes from its own project: the files through get-windivert.ps1, which
    checks their hashes, and the source at the commit named below. Needs the internet.

    Stops at the first problem: uncommitted changes, a TODO(live) marker left in
    the documents, a failed test, a DLL that is not part of Windows, a missing
    exploit mitigation, an embedded font without its licence, or a trace of this PC
    (account name, computer name, checkout path) in any file it writes.

    A PDB holds the full path of everything it was built from. So the build runs on
    a temporary drive letter that stands for the checkout, and every path in it
    starts there. The letter is released at the end.

.PARAMETER AllowDirty
    Make a test package despite uncommitted changes or open TODO(live) markers.
    With uncommitted changes the file names end in "-dirty".
#>
[CmdletBinding()]
param([switch]$AllowDirty)

$ErrorActionPreference = 'Stop'

# --- a neutral path ----------------------------------------------------------

if (-not $env:PMX_PACKAGE_DRIVE) {
    $checkout = (Resolve-Path (Split-Path -Parent $PSScriptRoot)).ProviderPath
    $used = (Get-PSDrive -PSProvider FileSystem).Name
    $letter = 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z' |
        Where-Object { $_ -notin $used -and -not (Test-Path "${_}:\") } | Select-Object -First 1
    if (-not $letter) { throw 'No free drive letter.' }
    subst.exe "${letter}:" $checkout
    if ($LASTEXITCODE -ne 0) { throw "Could not map ${letter}: to the checkout." }
    try {
        # A child, because this one keeps its files open under the old path.
        $env:PMX_PACKAGE_DRIVE = "${letter}:"
        $env:PMX_PACKAGE_CHECKOUT = $checkout
        $ps = (Get-Process -Id $PID).Path
        $rest = if ($AllowDirty) { '-AllowDirty' }
        & $ps -NoProfile -ExecutionPolicy Bypass -File "${letter}:\tools\package.ps1" $rest
        $code = $LASTEXITCODE
    }
    finally {
        $env:PMX_PACKAGE_DRIVE = $env:PMX_PACKAGE_CHECKOUT = $null
        subst.exe "${letter}:" /D
    }
    if ($code -ne 0) { throw "Packaging failed (exit code $code)." }
    return
}
. (Join-Path $PSScriptRoot 'common.ps1')
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem

$preset = 'windows-package'
$dist = Join-Path $PmxRepo 'dist'
$latin1 = [Text.Encoding]::GetEncoding(28591) # maps every byte to one character

function Write-Step([string]$Text) { Write-Host "==> $Text" -ForegroundColor Cyan }

# The same bytes whatever line endings the checkout has.
function Write-CrlfText([string]$Path, [string]$Text) {
    $crlf = $Text.Replace("`r`n", "`n").Replace("`n", "`r`n")
    [IO.File]::WriteAllText($Path, $crlf, (New-Object Text.UTF8Encoding($false)))
}

function Read-Text([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { throw "Missing file: $Path" }
    return [IO.File]::ReadAllText($Path)
}

# --- the tree ----------------------------------------------------------------

$changes = git -C $PmxRepo status --porcelain
if ($LASTEXITCODE -ne 0) { throw 'This is not a git checkout.' }
$suffix = ''
if ($changes) {
    if (-not $AllowDirty) {
        throw "There are uncommitted changes. Commit them, or use -AllowDirty for a test package.`n$($changes -join "`n")"
    }
    $suffix = '-dirty'
}
$open = @(git -C $PmxRepo grep -n 'TODO(live)' -- '*.md' '*.txt' ':!docs/RELEASING.md')
if ($open.Count -gt 0 -and -not $AllowDirty) {
    throw "The documents still have open questions:`n$($open -join "`n")"
}
if ((Read-Text (Join-Path $PmxRepo 'CMakeLists.txt')) -notmatch '(?m)^\s*VERSION (\d+\.\d+\.\d+)\s*$') {
    throw 'No version in CMakeLists.txt.'
}
$version = $Matches[1]
$name = "ProxiMight-$version-windows-x64$suffix"
# Files in the zip carry the commit's time, not the time of packaging.
$stamp = [DateTimeOffset]::FromUnixTimeSeconds([long](git -C $PmxRepo log -1 --format=%ct))

# --- build and test ----------------------------------------------------------

& (Join-Path $PSScriptRoot 'build.ps1') -Preset $preset -Clean
Write-Step 'Testing'
& (Join-Path $PSScriptRoot 'test.ps1') -Preset $preset

$build = Get-PmxBuildDir $preset
$exe = Join-Path $build 'bin\proximight.exe'
$pdb = Join-Path $build 'bin\proximight.pdb'
Enter-PmxDevShell

# --- check the program -------------------------------------------------------

Write-Step 'Checking proximight.exe'
$dlls = @(dumpbin /nologo /dependents $exe | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^\S+\.dll$' })
if ($dlls.Count -eq 0) { throw 'dumpbin listed no DLLs.' }
foreach ($dll in $dlls) {
    # The C++ runtime can sit in System32 too, but Windows does not bring it.
    if ($dll -match '^(vcruntime|msvcp|msvcr|concrt|ucrtbase|api-ms-win-crt)' -or
        -not (Test-Path (Join-Path $env:SystemRoot "System32\$dll"))) {
        throw "proximight.exe needs $dll, which is not part of Windows."
    }
}
Write-Host "    system DLLs only: $($dlls -join ', ')"

$headers = (dumpbin /nologo /headers $exe) -join "`n"
foreach ($flag in 'High Entropy Virtual Addresses', 'Dynamic base', 'NX compatible', 'Control Flow Guard', 'CET compatible') {
    if ($headers -notmatch [regex]::Escape($flag)) { throw "proximight.exe is missing: $flag" }
}
Write-Host '    mitigations: high-entropy ASLR, DEP, control flow guard, CET'

# Names of this PC and its user, as patterns. Very short ones only count as part of
# a path, or they would turn up everywhere.
$traces = @('\\+Users\\+', '[a-z]:/+Users/+')
$traces += [regex]::Escape($env:PMX_PACKAGE_CHECKOUT)
$traces += [regex]::Escape($env:PMX_PACKAGE_CHECKOUT.Replace('\', '/'))
$traces += [regex]::Escape($env:PMX_PACKAGE_CHECKOUT.Replace('\', '\\'))
foreach ($n in @($env:USERNAME, $env:COMPUTERNAME, (Split-Path -Leaf $env:USERPROFILE)) | Sort-Object -Unique) {
    if (-not $n) { continue }
    $e = [regex]::Escape($n)
    $traces += if ($n.Length -ge 4) { "(?<![a-z0-9])$e(?![a-z0-9])" } else { "[\\/]$e[\\/]" }
}
$traces = New-Object regex (($traces -join '|'), 'IgnoreCase, CultureInvariant')

function Assert-NoTrace([string]$What, [byte[]]$Bytes) {
    $even = $Bytes.Length - ($Bytes.Length % 2)
    $odd = [Math]::Max(0, $Bytes.Length - 1 - (($Bytes.Length + 1) % 2))
    $texts = @($latin1.GetString($Bytes),
        [Text.Encoding]::Unicode.GetString($Bytes, 0, $even),
        [Text.Encoding]::Unicode.GetString($Bytes, [Math]::Min(1, $Bytes.Length), $odd))
    foreach ($text in $texts) {
        $m = $traces.Match($text)
        if ($m.Success) {
            $from = [Math]::Max(0, $m.Index - 40)
            $near = $text.Substring($from, [Math]::Min(120, $text.Length - $from)) -replace '[^ -~]', '.'
            throw "$What contains a trace of this PC: $near"
        }
    }
}

# Files of WinDivert are the ones of its project, byte for byte, and say what they say.
function Assert-FolderClean([string]$Folder) {
    foreach ($file in Get-ChildItem -LiteralPath $Folder -File | Where-Object Name -notlike 'WinDivert-*') {
        Assert-NoTrace "The name of $($file.Name)" ([Text.Encoding]::UTF8.GetBytes($file.Name))
        Assert-NoTrace $file.Name ([IO.File]::ReadAllBytes($file.FullName))
        if ($file.Extension -ne '.zip') { continue }
        $zip = [IO.Compression.ZipFile]::OpenRead($file.FullName)
        try {
            foreach ($entry in $zip.Entries | Where-Object Name -notlike 'WinDivert*') {
                $copy = New-Object IO.MemoryStream
                $in = $entry.Open()
                try { $in.CopyTo($copy) } finally { $in.Dispose() }
                Assert-NoTrace "$($file.Name): $($entry.FullName)" $copy.ToArray()
            }
        }
        finally { $zip.Dispose() }
    }
}
Assert-NoTrace 'proximight.exe' ([IO.File]::ReadAllBytes($exe))

# --- third-party notices -----------------------------------------------------

Write-Step 'Collecting licence texts'
$cache = Read-Text (Join-Path $build 'CMakeCache.txt')
function Get-SourceDir([string]$Variable) {
    if ($cache -notmatch "(?m)^${Variable}:\w+=(.+?)\r?$") { throw "$Variable is not in CMakeCache.txt." }
    return $Matches[1]
}
$licenses = Join-Path $PSScriptRoot 'licenses'
$cimgui = Get-SourceDir 'CIMGUI_SOURCE_DIR'
$notices = @(
    @('Dear ImGui', "$cimgui/imgui/LICENSE.txt"),
    @('cimgui', "$cimgui/LICENSE"),
    @('GLFW', "$(Get-SourceDir 'glfw_SOURCE_DIR')/LICENSE.md"),
    @('cJSON', "$(Get-SourceDir 'cJSON_SOURCE_DIR')/LICENSE"),
    @('stb (part of Dear ImGui)', "$licenses/stb.txt"),
    @('Proggy fonts (part of Dear ImGui)', "$licenses/proggy-fonts.txt"),
    @('Khronos headers (part of GLFW and Dear ImGui)', "$licenses/khronos-headers.txt")
)
# A font of our own in the tree must bring <font folder>/<something>LICENSE<...>.
$fonts = @(git -C $PmxRepo ls-files -- '*.ttf' '*.otf' 'src/gui/*font*.h' 'src/gui/*font*.c' 'src/gui/*font*.inc')
foreach ($dir in ($fonts | ForEach-Object { Split-Path $_ } | Sort-Object -Unique)) {
    $texts = @(Get-ChildItem (Join-Path $PmxRepo $dir) -File | Where-Object Name -match 'LICEN[SC]E|OFL')
    if ($texts.Count -eq 0) { throw "Fonts in $dir have no licence text beside them." }
    foreach ($t in $texts) { $notices += , @("Font: $($t.BaseName)", $t.FullName) }
}
$rule = '=' * 78
$third = "ProxiMight contains the following third-party software.`n`n@WINDIVERT@`n"
foreach ($n in $notices) {
    $third += "`n$rule`n$($n[0])`n$rule`n`n$((Read-Text $n[1]).Trim())`n"
}
$withoutDriver = "WinDivert is not included. get-windivert.ps1 fetches it together with its own`nlicence."
$withDriver = @"
WinDivert 2.2.2, written by basil, is included: WinDivert.dll and
WinDivert64.sys, unchanged from its official release. It is a separate work
under the GNU LGPL version 3 or the GNU GPL version 2, at your choice. The texts are
in WinDivert-LICENSE.txt. Its source is WinDivert-2.2.2-source.zip on the page this
download came from, and https://github.com/basil00/WinDivert. ProxiMight loads only
these two files. To use a changed WinDivert, put its hashes into
src/backend/windows/pmx_windivert_load.c and build ProxiMight, whose source is at
https://github.com/dboudreau00/ProxiMight.
"@

# --- zip ---------------------------------------------------------------------

function New-Zip([string]$Path, [string]$Folder) {
    if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force }
    $zip = [IO.Compression.ZipFile]::Open($Path, 'Create')
    try {
        $names = [string[]]@(Get-ChildItem -LiteralPath $Folder -File | ForEach-Object Name)
        [Array]::Sort($names, [StringComparer]::Ordinal)
        foreach ($n in $names) {
            $entry = $zip.CreateEntry($n, [IO.Compression.CompressionLevel]::Optimal)
            $entry.LastWriteTime = $stamp
            $out = $entry.Open()
            try {
                $bytes = [IO.File]::ReadAllBytes((Join-Path $Folder $n))
                $out.Write($bytes, 0, $bytes.Length)
            }
            finally { $out.Dispose() }
        }
    }
    finally { $zip.Dispose() }
}

function Get-Sums([string]$Folder, [string[]]$Names) {
    $lines = foreach ($n in $Names) {
        $hash = (Get-FileHash -LiteralPath (Join-Path $Folder $n) -Algorithm SHA256).Hash.ToLower()
        "$hash  $n"
    }
    return ($lines -join "`n") + "`n"
}

Write-Step 'Writing dist'
if (Test-Path $dist) { Remove-Item -Recurse -Force $dist }
$stage = Join-Path $dist 'stage'
New-Item -ItemType Directory -Path $stage | Out-Null

# The text between [with] and [/with] is for the download that has the driver, the one
# between [without] and [/without] for the other.
function Select-Text([string]$Text, [string]$Keep, [string]$Drop) {
    $t = $Text.Replace("`r`n", "`n") -replace "(?s)\[$Drop\]\n.*?\[/$Drop\]\n", '' -replace "\[/?$Keep\]\n", ''
    if ($t -match '\[/?with(out)?\]') { throw 'The marks in release-package-README.txt do not match.' }
    return $t
}
function New-Download([string]$Path, [bool]$Driver) {
    $keep, $drop, $windivert = if ($Driver) { 'with', 'without', $withDriver } else { 'without', 'with', $withoutDriver }
    $readme = (Read-Text (Join-Path $PmxRepo 'release-package-README.txt')).Replace('@VERSION@', $version)
    Write-CrlfText (Join-Path $stage 'README.txt') (Select-Text $readme $keep $drop)
    Write-CrlfText (Join-Path $stage 'THIRD-PARTY.txt') $third.Replace('@WINDIVERT@', $windivert)
    if ($Driver) {
        $global:LASTEXITCODE = 0
        & (Join-Path $PSScriptRoot 'get-windivert.ps1') -Destination $stage
        if ($LASTEXITCODE -ne 0) { throw 'WinDivert could not be fetched.' }
    }
    Remove-Item (Join-Path $stage 'SHA256SUMS.txt') -ErrorAction SilentlyContinue
    $inside = [string[]]@(Get-ChildItem $stage -File | ForEach-Object Name)
    if (@($inside -like 'WinDivert*').Count -ne $(if ($Driver) { 3 } else { 0 })) { throw "Wrong files for ${Path}: $inside" }
    [Array]::Sort($inside, [StringComparer]::Ordinal)
    # LF, so that sha256sum -c accepts it.
    [IO.File]::WriteAllText((Join-Path $stage 'SHA256SUMS.txt'), (Get-Sums $stage $inside))
    New-Zip $Path $stage
}

Copy-Item $exe $stage
Write-CrlfText (Join-Path $stage 'LICENSE.txt') (Read-Text (Join-Path $PmxRepo 'LICENSE'))
Write-CrlfText (Join-Path $stage 'get-windivert.ps1') (Read-Text (Join-Path $PSScriptRoot 'get-windivert.ps1'))
New-Download (Join-Path $dist "$name.zip") $false
New-Download (Join-Path $dist "$name-with-driver.zip") $true
$assets = @("$name-with-driver.zip", "$name.zip")

# The licence of WinDivert wants its source offered in the same place as its files.
$sourceCommit = '1789526ecfb9ff5397c94f9f54c1a3dc2fb60440' # tag v2.2.2
$source = Join-Path $dist 'source'
git -c advice.detachedHead=false clone --quiet --depth 1 --branch v2.2.2 https://github.com/basil00/WinDivert.git $source
if ($LASTEXITCODE -ne 0) { throw 'The source of WinDivert could not be fetched.' }
if ((git -C $source rev-parse HEAD) -ne $sourceCommit) { throw 'The source of WinDivert is not the expected commit.' }
git -C $source archive --format=zip --prefix=WinDivert-2.2.2/ -o (Join-Path $dist 'WinDivert-2.2.2-source.zip') HEAD
if ($LASTEXITCODE -ne 0) { throw 'The source of WinDivert could not be packed.' }
Remove-Item -Recurse -Force $source

Remove-Item -Recurse -Force $stage
New-Item -ItemType Directory -Path $stage | Out-Null
Copy-Item $pdb $stage
New-Zip (Join-Path $dist "$name-symbols.zip") $stage
$assets += "$name-symbols.zip", 'WinDivert-2.2.2-source.zip'
Remove-Item -Recurse -Force $stage

$sums = Get-Sums $dist $assets
# LF, so that sha256sum -c accepts it.
[IO.File]::WriteAllText((Join-Path $dist 'SHA256SUMS.txt'), $sums)

Write-Step 'Looking for traces of this PC in everything written'
try { Assert-FolderClean $dist }
catch {
    Remove-Item -Recurse -Force $dist # nothing that must not be published stays
    throw
}
Write-Host '    none'
Write-Host $sums
Write-Host "==> $(Join-Path $env:PMX_PACKAGE_CHECKOUT 'dist')" -ForegroundColor Green
