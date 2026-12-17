# Restores and loads the pinned assemblies from src/RequiredAssemblies.psd1.
#
# Restore is a set-up step and the only place where skillguard uses the network. A package is
# downloaded from nuget.org once, compared with the pinned SHA-512, unpacked into src/lib/ and
# reused from there. The analysis itself opens no connection.

$script:SGAssembliesLoaded = $false
# Target frameworks to take a library from, best first. PowerShell 7.4 runs on .NET 8.
$script:SGFrameworks = @('net8.0', 'net6.0', 'netstandard2.1', 'netstandard2.0')

function Get-SGRequiredAssembly {
    [CmdletBinding()]
    param()
    $file = Join-Path $script:SGRoot 'RequiredAssemblies.psd1'
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$null)
    $data = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] }, $false).SafeGetValue()
    foreach ($name in ($data.Keys | Sort-Object)) {
        [pscustomobject]@{
            Name    = $name
            Version = [string]$data[$name].Version
            Sha512  = [string]$data[$name].Sha512
            Dll     = [string]$data[$name].Dll
        }
    }
}

function Get-SGAssemblyPath {
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Package)
    Join-Path $script:SGRoot (Join-Path 'lib' (Join-Path "$($Package.Name).$($Package.Version)" $Package.Dll))
}

function Restore-SGAssembly {
    <#
    .SYNOPSIS
    Downloads one pinned package from nuget.org, verifies its SHA-512 and unpacks its library.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Package)

    $id = $Package.Name.ToLowerInvariant()
    $url = "https://api.nuget.org/v3-flatcontainer/$id/$($Package.Version)/$id.$($Package.Version).nupkg"
    $target = Split-Path -Parent (Get-SGAssemblyPath -Package $Package)
    $temp = Join-Path ([System.IO.Path]::GetTempPath()) ("skillguard-" + [guid]::NewGuid().ToString('n'))
    $null = New-Item -ItemType Directory -Path $temp -Force
    try {
        $nupkg = Join-Path $temp 'package.zip'
        Invoke-WebRequest -Uri $url -OutFile $nupkg -UseBasicParsing
        $sha = [System.Security.Cryptography.SHA512]::Create()
        try {
            $stream = [System.IO.File]::OpenRead($nupkg)
            try { $actual = [Convert]::ToBase64String($sha.ComputeHash($stream)) } finally { $stream.Dispose() }
        }
        finally { $sha.Dispose() }
        if (-not $Package.Sha512) {
            throw "$($Package.Name) $($Package.Version) has no pinned SHA-512 in RequiredAssemblies.psd1. The downloaded file has: $actual"
        }
        if ($actual -cne $Package.Sha512) {
            throw "$($Package.Name) $($Package.Version): SHA-512 of the download ($actual) differs from the pinned value. Nothing was installed."
        }
        $unpacked = Join-Path $temp 'unpacked'
        [System.IO.Compression.ZipFile]::ExtractToDirectory($nupkg, $unpacked)
        $source = $null
        foreach ($framework in $script:SGFrameworks) {
            $candidate = Join-Path $unpacked (Join-Path 'lib' (Join-Path $framework $Package.Dll))
            if (Test-Path -LiteralPath $candidate) { $source = $candidate; break }
        }
        if (-not $source) { throw "$($Package.Name) $($Package.Version) has no library for $($script:SGFrameworks -join ', ')." }
        $null = New-Item -ItemType Directory -Path $target -Force
        Copy-Item -LiteralPath $source -Destination (Join-Path $target $Package.Dll) -Force
    }
    finally {
        Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Initialize-SGAssembly {
    <#
    .SYNOPSIS
    Loads the pinned assemblies, restoring them first when they are missing.
    .PARAMETER Offline
    Never download. A missing assembly is then an error.
    #>
    [CmdletBinding()]
    param([switch] $Offline)

    if ($script:SGAssembliesLoaded) { return }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    foreach ($package in Get-SGRequiredAssembly) {
        $path = Get-SGAssemblyPath -Package $package
        if (-not (Test-Path -LiteralPath $path)) {
            if ($Offline) { throw "$($package.Name) $($package.Version) is not restored ($path) and -Offline is set." }
            Restore-SGAssembly -Package $package
        }
        Add-Type -LiteralPath $path
    }
    # Markdig ships with PowerShell itself (ConvertFrom-Markdown uses it).
    Add-Type -AssemblyName Markdig.Signed
    $script:SGAssembliesLoaded = $true
}
