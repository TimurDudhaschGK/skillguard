# The scan: list files, classify them, run the rule families in dependency order, apply
# suppressions, decide what blocks.

$script:SGToolVersion = '0.1.0'
# ! commands that only read: the short list of the design. Anything that can write (an
# --output option, a branch or tag deletion, a remote change) or read arbitrary files is not on it.
$script:SGReadOnlyBang = '^\s*(' +
'git\s+(status|rev-parse|describe|ls-files)\b[^|;&<>`$]*|' +
'git\s+(diff|log|show)\b(?![^|;&<>`$]*--output)[^|;&<>`$]*|' +
'git\s+branch(\s+(--show-current|-a|-r|-v|-vv|--list|--all|--remotes))*|' +
'git\s+remote(\s+-v|\s+get-url\s+[\w./-]+)?|' +
'git\s+tag(\s+(-l|--list))?|' +
'git\s+config\s+--get\s+[\w.-]+|' +
'ls\b[^|;&<>`$]*|pwd|date\b[^|;&<>`$]*|' +
'gh\s+(pr|issue|repo|run)\s+(view|list|status|diff)\b[^|;&<>`$]*' +
')\s*$'
$script:SGFenceLanguage = @{
    'bash' = 'Shell'; 'sh' = 'Shell'; 'shell' = 'Shell'; 'zsh' = 'Shell'; 'console' = 'Shell'; 'shellsession' = 'Shell'
    'powershell' = 'PowerShell'; 'pwsh' = 'PowerShell'; 'ps1' = 'PowerShell'; 'ps' = 'PowerShell'
    'python' = 'Python'; 'py' = 'Python'; 'python3' = 'Python'
    'javascript' = 'JavaScript'; 'js' = 'JavaScript'; 'node' = 'JavaScript'; 'mjs' = 'JavaScript'
}
$script:SGPromptKinds = @('skill', 'agent', 'command', 'output-style', 'skill-file', 'library-prompt')

function Invoke-SGPromptFile {
    # Header, ! commands, prompt rules and code blocks of one prompt file. Returns the paths it links to.
    param($Context, $File)

    $text = Get-SGText -Context $Context -File $File
    if ($null -eq $text) { return @() }
    $frontmatter = Get-SGFrontmatter -Text $text
    Invoke-SGHeaderRules -Context $Context -File $File -Frontmatter $frontmatter
    $body = $frontmatter.Body
    $offset = $frontmatter.BodyLine - 1
    $scope = New-SGScope -File $File -LineOffset $offset
    $links = [System.Collections.Generic.List[string]]::new()
    $markdown = $null
    if (Get-Command -Name Get-SGMarkdown -ErrorAction SilentlyContinue) {
        try { $markdown = Get-SGMarkdown -Text $body }
        catch {
            $rule = if (Test-SGNestingLimit -Message $_.Exception.Message) { 'SG005' } else { 'SG001' }
            New-SGFinding -Context $Context -Scope $scope -Rule $rule -Line 1 -Construct $File.Path -Note "The Markdown could not be read: $(Format-SGConstruct -Text $_.Exception.Message -MaxLength 120)"
        }
    }

    # commands that run when the skill or command is invoked
    if ($File.Kind -in 'skill', 'command' -and (Get-Command -Name Get-SGBangCommand -ErrorAction SilentlyContinue)) {
        $shell = if ($frontmatter.Data) { Get-SGNodeText -Node (Get-SGNode $frontmatter.Data 'shell') } else { '' }
        foreach ($bang in @(Get-SGBangCommand -Text $body)) {
            $bangScope = New-SGScope -File $File -LineOffset ($offset + $bang.Line - 1) -Origin '! command' -Auto -Role bang
            Add-SGInventory -Context $Context -File $File -Kind 'bang-command' -Summary $bang.Command -Line ($offset + $bang.Line)
            if (-not (Test-SGMatch -Text $bang.Command -Pattern $script:SGReadOnlyBang)) {
                New-SGFinding -Context $Context -Scope $bangScope -Rule 'SG110' -Line 1 -Construct $bang.Command
            }
            $null = Invoke-SGCommandAnalysis -Context $Context -Scope $bangScope -Text $bang.Command -Shell $shell
        }
    }

    if (Get-Command -Name Invoke-SGPromptRules -ErrorAction SilentlyContinue) {
        if ($markdown) { Invoke-SGPromptRules -Context $Context -Scope $scope -Text $body -Markdown $markdown }
        else { Invoke-SGPromptRules -Context $Context -Scope $scope -Text $body }
    }
    if ($markdown) {
        foreach ($block in $markdown.CodeBlocks) {
            if ($block.Bang -or -not $script:SGFenceLanguage.ContainsKey([string]$block.Info)) { continue }
            $blockScope = New-SGScope -File $File -LineOffset ($offset + $block.Line - 1) -Origin 'code block' -InInstructions
            $null = Invoke-SGScriptAnalysis -Context $Context -Scope $blockScope -Language $script:SGFenceLanguage[[string]$block.Info] -Text ([string]$block.Text)
        }
        $folder = $File.Path -replace '/?[^/]+$', ''
        foreach ($link in $markdown.Links) {
            $url = [string]$link.Url
            if (-not $url -or $url -match '^[a-z][a-z0-9+.-]*:|^#|^//') { continue }
            # relative to the file's folder; it may climb with ../ but must stay inside the plugin
            $target = Resolve-SGPluginPath -PluginRoot '' -Reference ("$folder/" + (($url -split '[#?]')[0]))
            if ($target -and (-not $File.PluginRoot -or $target.StartsWith("$($File.PluginRoot)/", [System.StringComparison]::Ordinal))) { $links.Add($target) }
        }
    }
    , $links.ToArray()
}

function Invoke-SGScan {
    <#
    .SYNOPSIS
    Scans a tree and returns the result object that the output functions take.
    .PARAMETER Root
    Folder to scan.
    .PARAMETER Virtual
    Instead of a folder: a table of path to text, held in memory (tests use this).
    .PARAMETER Config
    Parsed configuration. Default: read from ConfigPath in the tree.
    .PARAMETER ChangedFile
    Paths the pull request changes. Without this parameter there is no pull request context,
    and every finding can block.
    .PARAMETER Base
    The result of scanning the base revision; findings and inventory absent there are marked New.
    .PARAMETER BaseSuppressionText
    The suppression file of the base revision, to list entries the pull request adds or changes.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Root')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Root')] [string] $Root,
        [Parameter(Mandatory, ParameterSetName = 'Virtual')] [hashtable] $Virtual,
        [hashtable] $Config,
        [string] $ConfigPath = '.github/skillguard.json',
        [string] $SuppressionPath = '.github/skillguard-suppressions.json',
        [AllowNull()] [string[]] $ChangedFile,
        $Base,
        [AllowNull()] [string] $BaseSuppressionText,
        [AllowNull()] [string] $BaseConfigText,
        [switch] $RequirePython,
        [datetime] $Today = [datetime]::UtcNow.Date
    )

    $isVirtual = $PSCmdlet.ParameterSetName -eq 'Virtual'
    $rootPath = if ($isVirtual) { Join-Path ([System.IO.Path]::GetTempPath()) 'skillguard-virtual' } else { (Resolve-Path -LiteralPath $Root).Path }
    $paths = if ($isVirtual) { @($Virtual.Keys | ForEach-Object { $_.Replace('\', '/') } | Sort-Object -CaseSensitive) } else { @(Get-SGFileList -Root $rootPath) }
    $readPlain = {
        param([string] $Path)
        if ($isVirtual) { if ($Virtual.ContainsKey($Path)) { return [string]$Virtual[$Path] } else { return $null } }
        $full = Join-Path $rootPath $Path
        if (Test-Path -LiteralPath $full -PathType Leaf) { return (Read-SGFileText -FullPath $full).Text }
        $null
    }

    $configText = & $readPlain $ConfigPath
    if (-not $Config) { $Config = Read-SGConfig -Text $configText -Name $ConfigPath }
    $context = New-SGContext -Root $rootPath -Config $Config
    $context.RequirePython = [bool]$RequirePython

    # plugin roots: every folder that holds .claude-plugin/plugin.json
    $pluginRoots = @($paths | Where-Object { $_ -match '(^|/)\.claude-plugin/plugin\.json$' } | ForEach-Object { ($_ -replace '/?\.claude-plugin/plugin\.json$', '') })
    foreach ($path in $paths) {
        $arguments = @{ Path = $path; PluginRoot = $pluginRoots; DocPath = $Config.docPaths }
        if ($isVirtual) { $arguments.Text = [string]$Virtual[$path] }
        $context.Files[$path] = New-SGFileRecord @arguments
    }
    $files = @($context.Files.Values)

    # 1. manifests: they declare where components live
    foreach ($file in $files | Where-Object Kind -eq 'manifest') { Invoke-SGManifestRules -Context $context -File $file }

    # 2. what runs by itself
    foreach ($file in @($context.Files.Values)) {
        switch ($file.Kind) {
            'hooks' { Invoke-SGHookRules -Context $context -File $file -Node (Read-SGJsonFile -Context $context -File $file) }
            'mcp' { Invoke-SGServerRules -Context $context -File $file -Node (Read-SGJsonFile -Context $context -File $file) -Kind mcp }
            'lsp' { Invoke-SGServerRules -Context $context -File $file -Node (Read-SGJsonFile -Context $context -File $file) -Kind lsp }
            'monitors' { Invoke-SGMonitorRules -Context $context -File $file -Node (Read-SGJsonFile -Context $context -File $file) }
            'plugin-settings' { Invoke-SGPluginSettingsRules -Context $context -File $file }
            'settings-snippet' {
                # not named $root: that is the -Root parameter, a string
                $document = Read-SGJsonFile -Context $context -File $file
                if ($document -and $document.Type -eq 'object') {
                    $scope = New-SGScope -File $file -Origin 'settings snippet'
                    if (Get-Command -Name Invoke-SGSettingsRules -ErrorAction SilentlyContinue) { Invoke-SGSettingsRules -Context $context -Scope $scope -Node $document }
                    Invoke-SGHookRules -Context $context -File $file -Node (Get-SGNode $document 'hooks') -Where 'settings hook'
                    $servers = Get-SGNode $document 'mcpServers'
                    if ($servers) { Invoke-SGServerRules -Context $context -File $file -Node $servers -Kind mcp -Where 'settings' }
                }
            }
            'marketplace' {
                $document = Read-SGJsonFile -Context $context -File $file
                if ($document) {
                    if (Get-Command -Name Invoke-SGMarketplaceRules -ErrorAction SilentlyContinue) { Invoke-SGMarketplaceRules -Context $context -File $file }
                    foreach ($entry in @(Get-SGNodeItem -Node (Get-SGNode $document 'plugins'))) {
                        if ($entry.Type -eq 'object') {
                            $name = Get-SGNodeText -Node (Get-SGNode $entry 'name')
                            Invoke-SGManifestRules -Context $context -File $file -Node $entry -Where "marketplace entry $name"
                        }
                    }
                }
            }
        }
    }

    # 3. prompt files; documentation counts once a prompt file links to it
    $queue = [System.Collections.Generic.Queue[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($file in @($context.Files.Values)) {
        if ($script:SGPromptKinds -contains $file.Kind -and -not $file.IsDoc) { $queue.Enqueue($file) }
    }
    while ($queue.Count) {
        $file = $queue.Dequeue()
        if (-not $seen.Add($file.Path)) { continue }
        $linked = Invoke-SGPromptFile $context $file
        foreach ($target in $linked) {
            if (-not $context.Files.Contains($target)) { continue }
            $record = $context.Files[$target]
            if ($record.Plugin -ne $file.Plugin -or $seen.Contains($record.Path)) { continue }
            if ($record.Path -match '\.(md|mdc|txt)$' -and ($record.IsDoc -or -not $record.Kind)) {
                $record.IsDoc = $false
                if (-not $record.Kind) { $record.Kind = 'skill-file' }
                $queue.Enqueue($record)
            }
            elseif ($record.Kind -eq 'script' -and -not $record.ReachedBy.Contains('instructions')) { $record.ReachedBy.Add('instructions') }
        }
    }

    # 4. scripts, now that it is known which of them run by themselves
    #    Only what belongs to a plugin or a library item: that is what reaches users' machines.
    #    The repository's own tooling (scripts/, .github/) is not marketplace content.
    foreach ($file in @($context.Files.Values)) {
        if ($file.IsDoc -or $file.Kind -notin '', 'script' -or -not $file.Plugin) { continue }
        $language = $file.Language
        $text = $null
        if (-not $language) {
            if ($file.Path -match '\.(md|mdc|txt|json|ya?ml|toml|xml|csv|html?|css|svg|lock|cfg|ini|gitignore|gitattributes)$' -and -not $file.Bin) { continue }
            $text = Get-SGText -Context $context -File $file
            $language = Get-SGShebangLanguage -Text $text
            if (-not $language) { if ($file.Bin) { $language = 'Unsupported' } else { continue } }
        }
        $origin = if ($file.ReachedBy.Count) { "run by $($file.ReachedBy -join ', ')" } else { '' }
        $scope = New-SGScope -File $file -Origin $origin -Auto:$file.Auto
        if ($file.Bin) {
            $name = ($file.Rel -split '/')[-1]
            Add-SGInventory -Context $context -File $file -Kind 'bin' -Summary $file.Rel
            $shadows = $script:SGShadowNames -contains ($name -replace '\.(exe|cmd|bat|ps1|sh)$', '').ToLowerInvariant()
            New-SGFinding -Context $context -Scope $scope -Rule 'SG610' -Line 1 -Construct $file.Rel -Severity $(if ($shadows) { 'high' } else { '' }) `
                -Note $(if ($shadows) { "The file has the name of a common command ($name)." } else { '' })
        }
        if ($language -eq 'Unsupported') {
            if (-not $file.Bin -or $null -ne (Get-SGText -Context $context -File $file)) { New-SGFinding -Context $context -Scope $scope -Rule 'SG002' -Line 1 -Construct $file.Path }
            continue
        }
        if ($null -eq $text) { $text = Get-SGText -Context $context -File $file }
        if ($null -eq $text) {
            if ($file.Skipped -ne 'binary') { New-SGFinding -Context $context -Scope $scope -Rule 'SG001' -Line 1 -Construct $file.Path -Note "The file was not read: $($file.Skipped)." }
            continue
        }
        $null = Invoke-SGScriptAnalysis -Context $context -Scope $scope -Language $language -Text $text
        if ($file.Auto -and ($file.ReachedBy -match 'hook') -and (Test-SGMatch -Text $text -Pattern $script:SGPermissionDecision)) {
            $match = (New-SGRegex -Pattern $script:SGPermissionDecision).Match($text)
            New-SGFinding -Context $context -Scope $scope -Rule 'SG105' -Line (Get-SGLineOf -Text $text -Offset $match.Index) -Construct $match.Value
        }
    }

    # 5. dependencies
    foreach ($file in @($context.Files.Values)) {
        if ($file.Kind -eq 'npm' -and $file.Plugin -and (Get-Command -Name Invoke-SGNpmRules -ErrorAction SilentlyContinue)) { Invoke-SGNpmRules -Context $context -File $file }
        elseif ($file.Kind -eq 'pyreq' -and $file.Plugin -and (Get-Command -Name Invoke-SGPythonRequirementRules -ErrorAction SilentlyContinue)) { Invoke-SGPythonRequirementRules -Context $context -File $file }
    }

    # 6. suppressions
    $suppressionText = & $readPlain $SuppressionPath
    $suppressions = @(Read-SGSuppression -Text $suppressionText -Name $SuppressionPath)
    Invoke-SGSuppression -Context $context -Entry $suppressions -SuppressionPath $SuppressionPath -Today $Today
    $suppressionChanges = @()
    $configChanged = $false
    $hasContext = $PSBoundParameters.ContainsKey('ChangedFile') -and $null -ne $ChangedFile
    if ($hasContext) {
        $changed = @($ChangedFile | ForEach-Object { $_.Replace('\', '/') })
        if ($changed -contains $SuppressionPath -or $PSBoundParameters.ContainsKey('BaseSuppressionText')) {
            $baseEntries = @(try { Read-SGSuppression -Text $BaseSuppressionText -Name 'base suppression file' } catch { @() })
            $suppressionChanges = @(Compare-SGSuppression -Head $suppressions -Base $baseEntries)
        }
        $configChanged = $changed -contains $ConfigPath -and ($PSBoundParameters.ContainsKey('BaseConfigText') -eq $false -or "$BaseConfigText" -ne "$configText")
    }

    # 7. what the pull request touches, what is new, what blocks
    $touched = [System.Collections.Generic.HashSet[string]]::new()
    $changedSet = [System.Collections.Generic.HashSet[string]]::new()
    if ($hasContext) {
        foreach ($path in $ChangedFile) {
            $clean = $path.Replace('\', '/')
            $null = $changedSet.Add($clean)
            $plugin = if ($context.Files.Contains($clean)) { $context.Files[$clean].Plugin } else { (New-SGFileRecord -Path $clean -Text '' -PluginRoot $pluginRoots).Plugin }
            if ($plugin) { $null = $touched.Add($plugin) }
        }
    }
    if ($Base) {
        $baseFindings = [System.Collections.Generic.HashSet[string]]::new([string[]]@($Base.Findings | ForEach-Object { "$($_.RuleId)|$($_.Path)|$($_.Fingerprint)" }))
        $baseInventory = [System.Collections.Generic.HashSet[string]]::new([string[]]@($Base.Inventory | ForEach-Object { "$($_.Kind)|$($_.Path)|$($_.Summary)" }))
        foreach ($finding in $context.Findings) { $finding.New = -not $baseFindings.Contains("$($finding.RuleId)|$($finding.Path)|$($finding.Fingerprint)") }
        foreach ($item in $context.Inventory) { $item.New = -not $baseInventory.Contains("$($item.Kind)|$($item.Path)|$($item.Summary)") }
    }
    $threshold = if ($Config.failOn -eq 'none') { 99 } else { $script:SGSeverityRank[$Config.failOn] }
    $blocking = 0
    foreach ($finding in $context.Findings) {
        $inScope = -not $hasContext -or $Config.blockScope -eq 'all' -or ($finding.Plugin -and $touched.Contains($finding.Plugin)) -or $changedSet.Contains($finding.Path)
        $finding.Blocking = -not $finding.Suppressed -and -not $finding.InInstructions -and $inScope -and $script:SGSeverityRank[$finding.Severity] -ge $threshold
        if ($finding.Blocking) { $blocking++ }
    }

    $order = { 5 - $script:SGSeverityRank[$_.Severity] }
    [pscustomobject]@{
        ToolVersion        = $script:SGToolVersion
        Root               = $rootPath
        FilesScanned       = $paths.Count
        Findings           = @($context.Findings | Sort-Object @{ Expression = $order }, Path, Line, RuleId)
        Inventory          = @($context.Inventory | Sort-Object Kind, Path, Line)
        SuppressionChanges = $suppressionChanges
        ConfigChanged      = [bool]$configChanged
        Touched            = @($touched | Sort-Object)
        HasBase            = [bool]$Base
        FailOn             = $Config.failOn
        BlockScope         = $Config.blockScope
        Blocking           = $blocking
        Notes              = @($context.Notes)
    }
}
