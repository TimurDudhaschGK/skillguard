# The scan context, file records, and what kind of thing each file is.

$script:SGLanguageByExtension = @{
    '.ps1' = 'PowerShell'; '.psm1' = 'PowerShell'; '.psd1' = 'PowerShell'
    '.sh' = 'Shell'; '.bash' = 'Shell'; '.zsh' = 'Shell'; '.ksh' = 'Shell'; '.command' = 'Shell'
    '.py' = 'Python'; '.pyw' = 'Python'
    '.js' = 'JavaScript'; '.mjs' = 'JavaScript'; '.cjs' = 'JavaScript'
}
# Executable text in languages skillguard does not parse; each such file is reported (SG002).
$script:SGUnsupportedExtensions = @('.ts', '.tsx', '.mts', '.cts', '.jsx', '.bat', '.cmd', '.rb', '.pl', '.pm', '.php', '.lua', '.vbs', '.vbe',
    '.wsf', '.jse', '.hta', '.groovy', '.scpt', '.applescript', '.fish', '.awk', '.tcl', '.r', '.go', '.rs', '.java', '.kts', '.cs', '.csx', '.fsx', '.nu')
$script:SGLanguageByInterpreter = @{
    'sh' = 'Shell'; 'bash' = 'Shell'; 'zsh' = 'Shell'; 'dash' = 'Shell'; 'ksh' = 'Shell'; 'ash' = 'Shell'
    'pwsh' = 'PowerShell'; 'powershell' = 'PowerShell'
    'python' = 'Python'; 'python3' = 'Python'; 'python2' = 'Python'; 'py' = 'Python'
    'node' = 'JavaScript'; 'nodejs' = 'JavaScript'; 'bun' = 'JavaScript'; 'deno' = 'JavaScript'
}

function New-SGContext {
    <#
    .SYNOPSIS
    A new scan context. Every rule and parser gets it passed in.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Root, [hashtable] $Config = (Read-SGConfig -Text ''))
    @{
        Root          = $Root
        Config        = $Config
        Files         = [ordered]@{}
        Plugins       = [ordered]@{}
        Findings      = [System.Collections.Generic.List[object]]::new()
        FindingKeys   = [System.Collections.Generic.HashSet[string]]::new()
        Inventory     = [System.Collections.Generic.List[object]]::new()
        InventoryKeys = [System.Collections.Generic.HashSet[string]]::new()
        Analysed      = [System.Collections.Generic.HashSet[string]]::new()
        Notes         = [System.Collections.Generic.List[string]]::new()
        Python        = $null
        RequirePython = $false
    }
}

function New-SGFileRecord {
    <#
    .SYNOPSIS
    A file record. With -Text the record is in memory only and nothing is read from disk.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [AllowNull()] [AllowEmptyString()] [string] $Text,
        [string[]] $PluginRoot = @(),
        [string[]] $DocPath = @()
    )
    $file = [pscustomobject]@{
        Path       = $Path.Replace('\', '/')
        Plugin     = $null
        PluginRoot = ''
        Rel        = $Path.Replace('\', '/')
        Kind       = ''
        Language   = ''
        Text       = $null
        Loaded     = $false
        Skipped    = ''
        IsDoc      = $false
        Bin        = $false
        Auto       = $false
        ReachedBy  = $null
    }
    $file.ReachedBy = [System.Collections.Generic.List[string]]::new()
    if ($PSBoundParameters.ContainsKey('Text')) {
        $file.Text = if ($null -eq $Text) { '' } else { $Text.Replace("`r`n", "`n") }
        $file.Loaded = $true
    }
    Resolve-SGFile -File $file -PluginRoot $PluginRoot -DocPath $DocPath
    $file
}

function Resolve-SGFile {
    <#
    .SYNOPSIS
    Sets Plugin, PluginRoot, Rel, Kind, Language, Bin and IsDoc of a file record from its path.
    .PARAMETER PluginRoot
    Folders known to be plugins (they hold .claude-plugin/plugin.json). Without a match, the
    conventions plugins/<name>/ and library/<type>/<slug>/ apply.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $File, [string[]] $PluginRoot = @(), [string[]] $DocPath = @())

    $path = $File.Path
    $root = ''
    foreach ($candidate in ($PluginRoot | Sort-Object Length -Descending)) {
        if ($candidate -and $path.StartsWith("$candidate/", [System.StringComparison]::Ordinal)) { $root = $candidate; break }
    }
    $isPlugin = [bool]$root -or ($PluginRoot -contains '')
    if (-not $root) {
        if ($path -match '^(plugins/[^/]+)/') { $root = $Matches[1]; $isPlugin = $true }
        elseif ($path -match '^(library/[^/]+/[^/]+)/') { $root = $Matches[1] }
    }
    $File.PluginRoot = $root
    $File.Plugin = if ($root -match '^library/') { $root } elseif ($root) { ($root -split '/')[-1] } elseif ($isPlugin) { '.' } else { $null }
    $File.Rel = if ($root) { $path.Substring($root.Length + 1) } else { $path }

    $rel = $File.Rel.ToLowerInvariant()
    $name = ($rel -split '/')[-1]
    $extension = if ($name -match '(\.[^./]+)$') { $Matches[1] } else { '' }
    $kind = ''
    if ($path -match '(^|/)\.claude-plugin/marketplace\.json$') { $kind = 'marketplace' }
    elseif ($rel -eq '.claude-plugin/plugin.json') { $kind = 'manifest' }
    elseif ($path -match '^library/settings/' -and $extension -eq '.json') { $kind = 'settings-snippet' }
    elseif ($name -eq 'hooks.json') { $kind = 'hooks' }
    elseif ($name -in '.mcp.json', 'mcp.json') { $kind = 'mcp' }
    elseif ($name -in '.lsp.json', 'lsp.json') { $kind = 'lsp' }
    elseif ($name -eq 'monitors.json') { $kind = 'monitors' }
    elseif ($isPlugin -and $rel -eq 'settings.json') { $kind = 'plugin-settings' }
    elseif ($name -eq 'skill.md') { $kind = 'skill' }
    elseif ($isPlugin -and $rel -match '^agents/.+\.md$') { $kind = 'agent' }
    elseif ($isPlugin -and $rel -match '^commands/.+\.md$') { $kind = 'command' }
    elseif ($isPlugin -and $rel -match '^output-styles/.+\.md$') { $kind = 'output-style' }
    elseif ($rel -match '^skills/[^/]+/.+\.(md|mdc|txt)$') { $kind = 'skill-file' }
    elseif ($path -match '^library/(rules|instructions|agent-memory)/' -and $extension -in '.md', '.mdc', '.txt') { $kind = 'library-prompt' }
    elseif ($name -in 'package.json', 'package-lock.json', 'npm-shrinkwrap.json', 'bun.lock') { $kind = 'npm' }
    elseif ($name -match '^requirements[^/]*\.txt$') { $kind = 'pyreq' }

    $language = ''
    if ($script:SGLanguageByExtension.ContainsKey($extension)) { $language = $script:SGLanguageByExtension[$extension] }
    elseif ($script:SGUnsupportedExtensions -contains $extension) { $language = 'Unsupported' }
    if ($language -and -not $kind) { $kind = 'script' }

    $File.Kind = $kind
    $File.Language = $language
    $File.Bin = $isPlugin -and $rel -match '^bin/'
    $File.IsDoc = $kind -in '', 'skill-file', 'library-prompt' -and (Test-SGGlob -Path $path -Glob $DocPath)
}

function Get-SGShebangLanguage {
    <#
    .SYNOPSIS
    The language a #! line names: PowerShell, Shell, Python, JavaScript, 'Unsupported' for any
    other interpreter, '' when the text has no #! line.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Text)
    if ([string]::IsNullOrEmpty($Text) -or -not $Text.StartsWith('#!')) { return '' }
    $end = $Text.IndexOf("`n")
    $line = if ($end -lt 0) { $Text } else { $Text.Substring(0, $end) }
    $words = @($line.Substring(2).Trim() -split '\s+' | Where-Object { $_ })
    if (-not $words) { return 'Unsupported' }
    $program = Get-SGCommandBaseName $words[0]
    if ($program -eq 'env') {
        $rest = @($words | Select-Object -Skip 1 | Where-Object { $_ -notmatch '^-' -and $_ -notmatch '=' })
        $program = if ($rest) { Get-SGCommandBaseName $rest[0] } else { '' }
    }
    $program = $program -replace '[\d.]+$', ''
    if ($script:SGLanguageByInterpreter.ContainsKey($program)) { return $script:SGLanguageByInterpreter[$program] }
    'Unsupported'
}

function Resolve-SGPluginPath {
    <#
    .SYNOPSIS
    Resolves a path that a plugin's configuration names, relative to the plugin root.
    Returns the repository path, or $null when it leaves the plugin.
    #>
    [CmdletBinding()]
    param([AllowEmptyString()] [string] $PluginRoot, [Parameter(Mandatory)] [AllowEmptyString()] [string] $Reference)

    $parts = [System.Collections.Generic.List[string]]::new()
    foreach ($part in ($Reference.Replace('\', '/') -split '/')) {
        if ($part -eq '' -or $part -eq '.') { continue }
        if ($part -eq '..') {
            if ($parts.Count -eq 0) { return $null }
            $parts.RemoveAt($parts.Count - 1)
            continue
        }
        $parts.Add($part)
    }
    if ($Reference -match '^([A-Za-z]:|[/\\~])') { return $null }
    $inside = $parts -join '/'
    if (-not $inside) { return $PluginRoot }
    if ($PluginRoot) { "$PluginRoot/$inside" } else { $inside }
}
