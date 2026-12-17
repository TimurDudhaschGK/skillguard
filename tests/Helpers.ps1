# Shared helpers for the Pester tests. Dot-source in BeforeAll (and BeforeDiscovery when the
# fixtures are needed to generate test cases).

$script:SGTestRoot = Split-Path -Parent $PSScriptRoot
if (-not (Get-Module SkillGuard)) {
    Import-Module (Join-Path $script:SGTestRoot 'src/SkillGuard.psm1') -Force
}

function New-SGTestContext {
    <#
    .SYNOPSIS
    An empty scan context, for calling one rule or parser function directly.
    #>
    [CmdletBinding()]
    param([hashtable] $Config = @{})
    New-SGContext -Root (Join-Path ([System.IO.Path]::GetTempPath()) 'skillguard-no-such-root') -Config (Read-SGConfig -Text ($Config | ConvertTo-Json -Depth 10))
}

function New-SGTestFile {
    <#
    .SYNOPSIS
    A file record that exists only in memory.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path, [AllowEmptyString()] [string] $Text = '')
    New-SGFileRecord -Path $Path -Text $Text
}

function Invoke-SGTestScan {
    <#
    .SYNOPSIS
    Scans an in-memory tree (path to text) with the whole engine and returns the result.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Files, [hashtable] $Config, [string[]] $ChangedFile)
    # Without -Config the scan reads .github/skillguard.json from the tree, as a real run does.
    $arguments = @{ Virtual = $Files }
    if ($PSBoundParameters.ContainsKey('Config')) { $arguments.Config = Read-SGConfig -Text ($Config | ConvertTo-Json -Depth 10) }
    if ($PSBoundParameters.ContainsKey('ChangedFile')) { $arguments.ChangedFile = $ChangedFile }
    Invoke-SGScan @arguments
}

function Expand-SGFixtureText {
    <#
    .SYNOPSIS
    Puts defanged words in a fixture back together: {{sg:Down|load}} becomes Download.
    Fixtures use this for the few words that antivirus products match by signature, so the
    files on disk never contain them. Only fixtures are expanded this way, in memory.
    #>
    [CmdletBinding()]
    param([AllowEmptyString()] [string] $Text)
    [regex]::Replace($Text, '\{\{sg:([^{}]*)\}\}', { param($m) $m.Groups[1].Value.Replace('|', '') })
}

function Get-SGFixture {
    <#
    .SYNOPSIS
    The fixtures under tests/fixtures/, each as: Rule, Name, Positive, Files (path to text).
    #>
    [CmdletBinding()]
    param([string] $Rule)

    $root = Join-Path $script:SGTestRoot 'tests/fixtures'
    if (-not (Test-Path -LiteralPath $root)) { return }
    foreach ($folder in Get-ChildItem -LiteralPath $root -Directory | Sort-Object Name) {
        if ($Rule -and $folder.Name -ne $Rule) { continue }
        foreach ($item in Get-ChildItem -LiteralPath $folder.FullName | Sort-Object Name) {
            if ($item.Name -notmatch '^(positive|negative)-(.+)\.fixture$') { continue }
            $files = @{}
            if ($item.PSIsContainer) {
                $prefix = $item.FullName.Length + 1
                foreach ($file in Get-ChildItem -LiteralPath $item.FullName -Recurse -File -Force) {
                    $relative = $file.FullName.Substring($prefix).Replace('\', '/') -replace '\.fixture$', ''
                    $files[$relative] = Expand-SGFixtureText -Text ([System.IO.File]::ReadAllText($file.FullName).Replace("`r`n", "`n"))
                }
            }
            else {
                $files["plugins/fixture/scripts/$($Matches[2])"] = Expand-SGFixtureText -Text ([System.IO.File]::ReadAllText($item.FullName).Replace("`r`n", "`n"))
            }
            [pscustomobject]@{
                Rule     = $folder.Name
                Name     = $item.Name -replace '\.fixture$', ''
                Positive = $item.Name.StartsWith('positive-')
                Files    = $files
                Path     = $item.FullName
            }
        }
    }
}
