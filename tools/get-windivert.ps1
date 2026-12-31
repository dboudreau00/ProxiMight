#Requires -Version 5.1
<#
.SYNOPSIS
    Fetch the official WinDivert 2.2.2 driver files and put them beside
    proximight.exe.

.DESCRIPTION
    ProxiMight needs WinDivert to see real connections. The download "with-driver"
    has it already; this script is for the other one, or when the files are gone. It
    downloads the release archive from the WinDivert project on GitHub, checks it and both
    driver files against fixed SHA-256 values, and copies exactly three files:

        WinDivert.dll   WinDivert64.sys   WinDivert-LICENSE.txt

    It does not install or start anything and does not need Administrator.

.PARAMETER ZipPath
    Use this already downloaded WinDivert-2.2.2-A.zip instead of downloading.

.PARAMETER Destination
    The folder that holds proximight.exe. Default: the folder of this script.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\get-windivert.ps1

.EXAMPLE
    .\get-windivert.ps1 -ZipPath C:\Downloads\WinDivert-2.2.2-A.zip
#>
[CmdletBinding()]
param(
    [string]$ZipPath,
    [string]$Destination
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue' # the progress bar makes 5.1 crawl

$url = 'https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip'
$zipHash = '63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15'
$root = 'WinDivert-2.2.2-A'
# The licence is covered by the archive's hash.
$files = @(
    @{ Entry = "$root/x64/WinDivert.dll"; Name = 'WinDivert.dll'
       Hash = 'c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2' }
    @{ Entry = "$root/x64/WinDivert64.sys"; Name = 'WinDivert64.sys'
       Hash = '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2' }
    @{ Entry = "$root/LICENSE"; Name = 'WinDivert-LICENSE.txt'; Hash = $null }
)

function Assert-Hash([string]$Path, [string]$Expected, [string]$What) {
    $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    if ($actual -ne $Expected) {
        throw "$What does not match the official release and was not used.`n  expected $Expected`n  found    $($actual.ToLower())"
    }
}

$temp = $null
try {
    if (-not $Destination) { $Destination = $PSScriptRoot }
    if (-not (Test-Path -LiteralPath $Destination -PathType Container)) {
        throw "The folder $Destination does not exist."
    }
    $Destination = (Resolve-Path -LiteralPath $Destination).ProviderPath
    if (-not (Test-Path -LiteralPath (Join-Path $Destination 'proximight.exe'))) {
        throw "There is no proximight.exe in $Destination. Name its folder with -Destination."
    }

    $temp = Join-Path ([IO.Path]::GetTempPath()) ('proximight-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $temp | Out-Null

    if ($ZipPath) {
        if (-not (Test-Path -LiteralPath $ZipPath -PathType Leaf)) {
            throw "The file $ZipPath does not exist."
        }
        $zip = (Resolve-Path -LiteralPath $ZipPath).ProviderPath
    }
    else {
        Write-Host "Downloading $url"
        # 5.1 can still default to TLS 1.0, which GitHub refuses.
        [Net.ServicePointManager]::SecurityProtocol =
            [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $zip = Join-Path $temp 'windivert.zip'
        try {
            Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing -TimeoutSec 60
        }
        catch {
            throw "The download failed: $($_.Exception.Message)`nDownload the file in a browser and pass it with -ZipPath."
        }
    }
    Assert-Hash $zip $zipHash 'The archive'

    # Check everything before touching the destination, so a failure never leaves
    # a mix of files there.
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        foreach ($f in $files) {
            $entry = $archive.GetEntry($f.Entry)
            if (-not $entry) { throw "The archive has no $($f.Entry)." }
            $out = Join-Path $temp $f.Name
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $out)
            if ($f.Hash) { Assert-Hash $out $f.Hash $f.Name }
        }
    }
    finally {
        $archive.Dispose()
    }

    foreach ($f in $files) {
        $target = Join-Path $Destination $f.Name
        $source = Join-Path $temp $f.Name
        # A running program holds these files open. If they are already the right
        # ones there is nothing to do.
        if ((Test-Path -LiteralPath $target) -and
            (Get-FileHash -LiteralPath $target).Hash -eq (Get-FileHash -LiteralPath $source).Hash) {
            Write-Host "Already there: $target"
            continue
        }
        try {
            Copy-Item -LiteralPath $source -Destination $target -Force
        }
        catch {
            throw "Could not write ${target}: $($_.Exception.Message)`nClose ProxiMight, and check that you may write to this folder."
        }
        Write-Host "Copied: $target"
    }
    Write-Host 'WinDivert 2.2.2 is in place. Start ProxiMight as Administrator to use it.' -ForegroundColor Green
}
catch {
    Write-Host "WinDivert was not set up. $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
finally {
    if ($temp -and (Test-Path -LiteralPath $temp)) {
        Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
    }
}
