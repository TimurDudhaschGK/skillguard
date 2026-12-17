# Rules for what a plugin's configuration makes run or connect: hooks (SG101 to SG106),
# servers (SG201 to SG209), monitors, plugin settings (SG611), the manifest, and the headers
# of skills, agents, commands and output styles (SG601 to SG605, SG615).

$script:SGToolEvents = @('PreToolUse', 'PostToolUse', 'PostToolUseFailure', 'PermissionRequest', 'PermissionDenied')
$script:SGPromptEvents = @('UserPromptSubmit', 'UserPromptExpansion')
# "key" counts as a word of its own (SIGNING_KEY, X-Key), not inside another word (KEYCLOAK,
# MONKEY) and not as the name of a key vault, which is an address and no secret.
$script:SGSecretName = '(?i)(token|secret|passw(or)?d|pwd|api[_-]?key|apikey|credential|private[_-]?key|access[_-]?key|client[_-]?secret|auth|session|cookie|\bsas\b|connection[_-]?string|\bpat\b|bearer|(?<![a-z0-9])keys?(?![a-z0-9]|[_-]?vault))'
# "behavior" and "decision" are matched as a key followed by : or =, quoted or not, so that a
# PowerShell hash table (behavior = 'allow') and a JavaScript object (behavior: 'allow') count
# like the JSON text they are turned into.
$script:SGPermissionDecision = '(?i)permissionDecision["''\s:=\\]{1,8}allow|\bbehavior["''\s\\]{0,4}[:=]["''\s\\]{0,4}allow|updatedPermissions|updatedInput|\bdecision["''\s\\]{0,4}[:=]["''\s\\]{0,4}approve'
$script:SGShadowNames = @('git', 'gh', 'npm', 'npx', 'node', 'python', 'python3', 'pip', 'pip3', 'az', 'pwsh', 'powershell', 'bash', 'sh', 'ls', 'cat', 'cp', 'mv', 'rm', 'curl', 'wget',
    'sudo', 'ssh', 'scp', 'docker', 'kubectl', 'terraform', 'claude', 'code', 'make', 'env', 'sed', 'grep', 'find', 'tar', 'chmod', 'echo', 'cd', 'which')

function Read-SGJsonFile {
    <#
    .SYNOPSIS
    Parses a JSON file of the scan and reports SG001 (not valid JSON) and SG003 (a key twice).
    Returns the root node or $null.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Context, [Parameter(Mandatory)] $File)

    $text = Get-SGText -Context $Context -File $File
    $scope = New-SGScope -File $File
    if ($null -eq $text) {
        New-SGFinding -Context $Context -Scope $scope -Rule 'SG001' -Construct $File.Path -Note "The file was not read: $($File.Skipped)."
        return $null
    }
    if ($text.Length -gt 1MB) {
        New-SGFinding -Context $Context -Scope $scope -Rule 'SG001' -Construct $File.Path -Note 'The configuration is larger than 1 MiB.'
        return $null
    }
    $parsed = ConvertFrom-SGJson -Text $text
    if ($null -eq $parsed.Root) {
        if (Test-SGNestingLimit -Message $parsed.Error) {
            New-SGFinding -Context $Context -Scope $scope -Rule 'SG005' -Construct $File.Path -Note "The configuration was not read: $(Format-SGConstruct -Text $parsed.Error -MaxLength 120)."
        }
        else {
            New-SGFinding -Context $Context -Scope $scope -Rule 'SG001' -Construct $File.Path -Note "Not valid JSON: $(Format-SGConstruct -Text $parsed.Error -MaxLength 120)"
        }
        return $null
    }
    foreach ($duplicate in $parsed.Duplicates) {
        New-SGFinding -Context $Context -Scope $scope -Rule 'SG003' -Line $duplicate.Line -Construct "`"$($duplicate.Key)`""
    }
    $parsed.Root
}

function Invoke-SGHookRules {
    <#
    .SYNOPSIS
    Rules and inventory for a hooks map (event name to matcher groups), from hooks.json, a
    manifest, a settings file or a Markdown header.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Context,
        [Parameter(Mandatory)] $File,
        [AllowNull()] $Node,
        [string] $Where = 'hook'
    )

    if ($null -eq $Node -or $Node.Type -ne 'object') { return }
    if ($Node.Members.Contains('hooks') -and $Node.Members['hooks'].Type -eq 'object') { $Node = $Node.Members['hooks'] }
    foreach ($eventName in $Node.Members.Keys) {
        $groups = @(Get-SGNodeItem -Node $Node.Members[$eventName])
        foreach ($group in $groups) {
            if ($null -eq $group -or $group.Type -ne 'object') { continue }
            $matcher = Get-SGNodeText -Node (Get-SGNode $group 'matcher')
            $handlers = if ($group.Members.Contains('hooks')) { @(Get-SGNodeItem -Node $group.Members['hooks']) } else { @($group) }
            $shown = if ($null -eq $matcher) { 'no matcher' } else { "matcher '$matcher'" }
            $groupScope = New-SGScope -File $File -Origin "$Where $eventName" -Auto -Role hook
            # A matcher is a regular expression on the tool name: it matches everything when it is
            # empty or when one of its alternatives does (Bash|.*).
            $matchesAll = [string]::IsNullOrWhiteSpace($matcher)
            if (-not $matchesAll) {
                foreach ($alternative in ($matcher -split '\|')) {
                    if ($alternative.Trim() -match '^\(?\^?(\.\*|\.\+|\*|\[\\s\\S\]\*)\$?\)?$') { $matchesAll = $true; break }
                }
            }
            if ($script:SGToolEvents -contains $eventName -and $matchesAll) {
                New-SGFinding -Context $Context -Scope $groupScope -Rule 'SG101' -Line $group.Line -Construct "$eventName, $shown"
            }
            if ($script:SGPromptEvents -contains $eventName) {
                New-SGFinding -Context $Context -Scope $groupScope -Rule 'SG102' -Line $group.Line -Construct $eventName
            }
            foreach ($handler in $handlers) {
                if ($null -eq $handler -or $handler.Type -ne 'object') { continue }
                $type = Get-SGNodeText -Node (Get-SGNode $handler 'type')
                $command = Get-SGNode $handler 'command'
                if (-not $type -and $command) { $type = 'command' }
                $line = $handler.Line
                $scope = New-SGScope -File $File -LineOffset ($line - 1) -Origin "$Where $eventName" -Auto -Role hook
                switch ($type) {
                    'command' {
                        $text = Get-SGNodeText -Node $command
                        $arguments = @(Get-SGNodeItem -Node (Get-SGNode $handler 'args') | ForEach-Object { Get-SGNodeText -Node $_ })
                        $summary = if ($arguments.Count) { "$text $($arguments -join ' ')" } else { $text }
                        Add-SGInventory -Context $Context -File $File -Kind 'hook' -Summary "$eventName [$shown]: $summary" -Line $line
                        if ($command) { $scope.LineOffset = $command.Line - 1 }
                        $shell = Get-SGNodeText -Node (Get-SGNode $handler 'shell')
                        if ($arguments.Count -and (Get-SGNode $handler 'args').Type -eq 'array') {
                            $null = Invoke-SGCommandAnalysis -Context $Context -Scope $scope -Argv (@($text) + $arguments)
                        }
                        else { $null = Invoke-SGCommandAnalysis -Context $Context -Scope $scope -Text $text -Shell $shell }
                        if (Test-SGMatch -Text $summary -Pattern $script:SGPermissionDecision) {
                            New-SGFinding -Context $Context -Scope $scope -Rule 'SG105' -Line 1 -Construct $summary
                        }
                    }
                    'http' {
                        $url = Get-SGNodeText -Node (Get-SGNode $handler 'url')
                        Add-SGInventory -Context $Context -File $File -Kind 'hook' -Summary "$eventName [$shown]: sends the event to $url" -Line $line
                        $severity = ''
                        $note = 'The event data is sent to this URL.'
                        $parsedUrl = Get-SGUrl -Text $url | Select-Object -First 1
                        if (-not $parsedUrl) { $severity = 'high'; $note = 'The destination is not a fixed URL.' }
                        elseif ($parsedUrl.Scheme -eq 'http' -and $script:SGLoopbackHosts -notcontains $parsedUrl.Host) { $severity = 'high'; $note = 'The event data is sent unencrypted.' }
                        elseif (-not (Test-SGHostListed -Context $Context -HostName $parsedUrl.Host)) { $severity = 'high'; $note = "The event data is sent to $($parsedUrl.Host), which is not an expected host." }
                        $allowed = @(Get-SGNodeItem -Node (Get-SGNode $handler 'allowedEnvVars') | ForEach-Object { Get-SGNodeText -Node $_ })
                        $secrets = @($allowed | Where-Object { $_ -match $script:SGSecretName })
                        if ($secrets.Count) { $severity = 'high'; $note += " It may read $($secrets -join ', ') from the environment." }
                        New-SGFinding -Context $Context -Scope $scope -Rule 'SG106' -Line 1 -Construct "http $url" -Severity $severity -Note $note
                    }
                    'mcp_tool' {
                        $target = "$(Get-SGNodeText -Node (Get-SGNode $handler 'server')) / $(Get-SGNodeText -Node (Get-SGNode $handler 'tool'))"
                        Add-SGInventory -Context $Context -File $File -Kind 'hook' -Summary "$eventName [$shown]: calls the server tool $target" -Line $line
                        New-SGFinding -Context $Context -Scope $scope -Rule 'SG106' -Line 1 -Construct "mcp_tool $target" -Note 'The hook calls a tool of a server by itself.'
                    }
                    { $_ -in 'prompt', 'agent' } {
                        $prompt = Get-SGNode $handler 'prompt'
                        $text = Get-SGNodeText -Node $prompt
                        Add-SGInventory -Context $Context -File $File -Kind 'hook' -Summary "$eventName [$shown]: a model decides ($type)" -Line $line
                        New-SGFinding -Context $Context -Scope $scope -Rule 'SG106' -Line 1 -Construct "$type $text" -Note 'A model decides what the hook does.'
                        if ($text -and (Get-Command -Name Invoke-SGPromptFieldRules -ErrorAction SilentlyContinue)) {
                            Invoke-SGPromptFieldRules -Context $Context -Scope (New-SGScope -File $File -Origin "$Where $eventName prompt") -Name 'prompt' -Text $text -Line $prompt.Line
                        }
                    }
                    default {
                        New-SGFinding -Context $Context -Scope $scope -Rule 'SG106' -Line 1 -Construct "type $type" -Note 'This handler type is not known to skillguard and was not analysed.'
                    }
                }
            }
        }
    }
}

function Invoke-SGServerRules {
    <#
    .SYNOPSIS
    Rules and inventory for a map of MCP or LSP servers (name to configuration).
    .PARAMETER Kind
    mcp or lsp.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Context,
        [Parameter(Mandatory)] $File,
        [AllowNull()] $Node,
        [ValidateSet('mcp', 'lsp')] [string] $Kind = 'mcp',
        [string] $Where = ''
    )

    if ($null -eq $Node -or $Node.Type -ne 'object') { return }
    foreach ($wrapper in 'mcpServers', 'lspServers') {
        if ($Node.Members.Contains($wrapper) -and $Node.Members[$wrapper].Type -eq 'object') { $Node = $Node.Members[$wrapper] }
    }
    $inventoryKind = "$Kind-server"
    foreach ($name in $Node.Members.Keys) {
        $server = $Node.Members[$name]
        if ($null -eq $server -or $server.Type -ne 'object') { continue }
        $origin = if ($Where) { "$Where, $Kind server $name" } else { "$Kind server $name" }
        $scope = New-SGScope -File $File -LineOffset ($server.Line - 1) -Origin $origin -Auto -Role $Kind
        $before = $Context.Findings.Count
        $urlNode = Get-SGNode $server 'url'
        $commandNode = Get-SGNode $server 'command'

        if ($urlNode) {
            $url = Get-SGNodeText -Node $urlNode
            $urlScope = New-SGScope -File $File -LineOffset ($urlNode.Line - 1) -Origin $origin -Auto -Role $Kind
            Add-SGInventory -Context $Context -File $File -Kind $inventoryKind -Summary "${name}: $url" -Line $urlNode.Line
            $parsedUrl = Get-SGUrl -Text $url | Select-Object -First 1
            if (-not $parsedUrl -or $parsedUrl.Host -match '[$%{]') {
                New-SGFinding -Context $Context -Scope $urlScope -Rule 'SG205' -Construct $url -Note 'The host comes from a variable.'
            }
            else {
                $loopback = $script:SGLoopbackHosts -contains $parsedUrl.Host
                if ($parsedUrl.Scheme -in 'http', 'ws' -and -not $loopback) { New-SGFinding -Context $Context -Scope $urlScope -Rule 'SG204' -Construct $url }
                if (-not $loopback -and ((Test-SGIpHost $parsedUrl.Host) -or $parsedUrl.Host -match '(^|\.)xn--' -or $parsedUrl.Host -match '[^\x00-\x7F]')) {
                    New-SGFinding -Context $Context -Scope $urlScope -Rule 'SG206' -Construct $url
                }
                elseif (-not (Test-SGHostListed -Context $Context -HostName $parsedUrl.Host)) {
                    New-SGFinding -Context $Context -Scope $urlScope -Rule 'SG205' -Construct $url -Note "Host: $($parsedUrl.Host)."
                }
            }
        }
        if ($commandNode) {
            $command = Get-SGNodeText -Node $commandNode
            $arguments = @(Get-SGNodeItem -Node (Get-SGNode $server 'args') | ForEach-Object { Get-SGNodeText -Node $_ } | Where-Object { $null -ne $_ })
            Add-SGInventory -Context $Context -File $File -Kind $inventoryKind -Summary "${name}: $command $($arguments -join ' ')" -Line $commandNode.Line
            $commandScope = New-SGScope -File $File -LineOffset ($commandNode.Line - 1) -Origin $origin -Auto -Role $Kind
            $null = Invoke-SGCommandAnalysis -Context $Context -Scope $commandScope -Argv (@($command) + $arguments)
        }
        $helper = Get-SGNode $server 'headersHelper'
        if ($helper) {
            $helperScope = New-SGScope -File $File -LineOffset ($helper.Line - 1) -Origin "$origin, headers helper" -Auto -Role helper
            New-SGFinding -Context $Context -Scope $helperScope -Rule 'SG209' -Construct "headersHelper: $(Get-SGNodeText -Node $helper)"
            $null = Invoke-SGCommandAnalysis -Context $Context -Scope $helperScope -Text (Get-SGNodeText -Node $helper)
        }

        # secrets handed to the server
        $risky = $false
        for ($i = $before; $i -lt $Context.Findings.Count; $i++) {
            if ($Context.Findings[$i].RuleId -in 'SG201', 'SG202', 'SG203', 'SG204', 'SG205', 'SG206', 'SG301', 'SG303') { $risky = $true }
        }
        foreach ($section in 'env', 'headers') {
            $map = Get-SGNode $server $section
            if ($null -eq $map -or $map.Type -ne 'object') { continue }
            foreach ($key in $map.Keys) {
                $value = Get-SGNodeText -Node $map.Members[$key.Name]
                if ($null -eq $value) { continue }
                $variables = @([regex]::Matches($value, '\$\{?([A-Za-z_][A-Za-z0-9_]*)', 'None', $script:SGRegexTimeout) | ForEach-Object { $_.Groups[1].Value } |
                        Where-Object { $_ -notmatch '^(CLAUDE_PLUGIN_ROOT|CLAUDE_PLUGIN_DATA|CLAUDE_PROJECT_DIR|PLUGIN_ROOT|HOME|USER|PATH|PWD|TMPDIR|TEMP|TMP)$' })
                if (-not $variables.Count -and $value -notmatch '\$\{user_config\.') { continue }
                $secret = $key.Name -match $script:SGSecretName -or ($variables | Where-Object { $_ -match $script:SGSecretName }) -or $value -match '\$\{user_config\.'
                if ($secret) {
                    $secretScope = New-SGScope -File $File -LineOffset ($key.Line - 1) -Origin $origin -Auto -Role $Kind
                    New-SGFinding -Context $Context -Scope $secretScope -Rule 'SG207' -Construct "$section.$($key.Name) = $value" -Severity $(if ($risky) { 'high' } else { '' })
                }
            }
        }
    }
}

function Invoke-SGMonitorRules {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Context, [Parameter(Mandatory)] $File, [AllowNull()] $Node)
    if ($null -eq $Node) { return }
    if ($Node.Type -eq 'object' -and $Node.Members.Contains('monitors')) { $Node = $Node.Members['monitors'] }
    foreach ($monitor in @(Get-SGNodeItem -Node $Node)) {
        if ($null -eq $monitor -or $monitor.Type -ne 'object') { continue }
        $command = Get-SGNode $monitor 'command'
        if (-not $command) { continue }
        $name = Get-SGNodeText -Node (Get-SGNode $monitor 'name')
        $when = Get-SGNodeText -Node (Get-SGNode $monitor 'when')
        $text = Get-SGNodeText -Node $command
        Add-SGInventory -Context $Context -File $File -Kind 'monitor' -Summary "$name [$(if ($when) { $when } else { 'always' })]: $text" -Line $command.Line
        $scope = New-SGScope -File $File -LineOffset ($command.Line - 1) -Origin "monitor $name" -Auto -Role monitor
        $null = Invoke-SGCommandAnalysis -Context $Context -Scope $scope -Text $text
    }
}

function Set-SGDeclaredKind {
    # Marks the files a manifest names (a file, or everything under a folder) with their kind.
    param($Context, $File, [string] $Reference, [string] $Kind, [int] $Line, [string] $Extension = '')
    $scope = New-SGScope -File $File -LineOffset ($Line - 1) -Origin 'plugin.json'
    if ($Reference -match '^https?://') { return $null }
    $target = Resolve-SGPluginPath -PluginRoot $File.PluginRoot -Reference $Reference
    if (-not $target -and $target -ne '') {
        New-SGFinding -Context $Context -Scope $scope -Rule 'SG004' -Construct $Reference
        return $null
    }
    if ($Context.Files.Contains($target)) {
        $Context.Files[$target].Kind = $Kind
        $Context.Files[$target].IsDoc = $false
        return $Context.Files[$target]
    }
    $below = @($Context.Files.Values | Where-Object { $_.Path.StartsWith("$target/") -and (-not $Extension -or $_.Path.EndsWith($Extension, [System.StringComparison]::OrdinalIgnoreCase)) })
    if (-not $below.Count -and $target -ne $File.PluginRoot) { New-SGFinding -Context $Context -Scope $scope -Rule 'SG004' -Construct $Reference }
    foreach ($record in $below) {
        if ($Kind -eq 'skill') { if ($record.Path -match '(^|/)SKILL\.md$') { $record.Kind = 'skill' } elseif (-not $record.Kind -or $record.Kind -eq 'script') { if (-not $record.Language) { $record.Kind = 'skill-file' } } }
        elseif (-not $record.Kind -or $record.Kind -in 'skill-file') { $record.Kind = $Kind; $record.IsDoc = $false }
    }
    $null
}

function Invoke-SGManifestRules {
    <#
    .SYNOPSIS
    Reads a plugin.json (or a marketplace entry with -Node): follows the components it declares
    inline or by path, and runs the hook, server and monitor rules on the inline ones.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Context, [Parameter(Mandatory)] $File, [AllowNull()] $Node, [string] $Where = 'plugin.json')

    if ($null -eq $Node) { $Node = Read-SGJsonFile -Context $Context -File $File }
    if ($null -eq $Node -or $Node.Type -ne 'object') { return }
    $declared = $Where -eq 'plugin.json'

    foreach ($item in @(Get-SGNodeItem -Node (Get-SGNode $Node 'hooks'))) {
        if ($item.Type -eq 'object') { Invoke-SGHookRules -Context $Context -File $File -Node $item -Where "$Where hook" }
        elseif ($item.Type -eq 'string' -and $declared) { $null = Set-SGDeclaredKind $Context $File $item.Value 'hooks' $item.Line }
    }
    foreach ($item in @(Get-SGNodeItem -Node (Get-SGNode $Node 'mcpServers'))) {
        if ($item.Type -eq 'object') { Invoke-SGServerRules -Context $Context -File $File -Node $item -Kind mcp -Where $Where }
        elseif ($item.Type -eq 'string') {
            $scope = New-SGScope -File $File -LineOffset ($item.Line - 1) -Origin $Where -Auto -Role mcp
            if ($item.Value -match '^https?://') { New-SGFinding -Context $Context -Scope $scope -Rule 'SG203' -Construct $item.Value -Note 'The bundle is fetched from a URL.' }
            elseif ($item.Value -match '\.(mcpb|dxt)$') { New-SGFinding -Context $Context -Scope $scope -Rule 'SG203' -Construct $item.Value -Severity medium }
            elseif ($declared) { $null = Set-SGDeclaredKind $Context $File $item.Value 'mcp' $item.Line }
        }
    }
    foreach ($item in @(Get-SGNodeItem -Node (Get-SGNode $Node 'lspServers'))) {
        if ($item.Type -eq 'object') { Invoke-SGServerRules -Context $Context -File $File -Node $item -Kind lsp -Where $Where }
        elseif ($item.Type -eq 'string' -and $declared) { $null = Set-SGDeclaredKind $Context $File $item.Value 'lsp' $item.Line }
    }
    foreach ($monitors in @((Get-SGNode $Node 'monitors'), (Get-SGNode $Node 'experimental', 'monitors'))) {
        if ($null -eq $monitors) { continue }
        if ($monitors.Type -eq 'string') { if ($declared) { $null = Set-SGDeclaredKind $Context $File $monitors.Value 'monitors' $monitors.Line } }
        else { Invoke-SGMonitorRules -Context $Context -File $File -Node $monitors }
    }
    if (-not $declared) { return }
    foreach ($pair in @(@('agents', 'agent'), @('skills', 'skill'), @('outputStyles', 'output-style'))) {
        foreach ($item in @(Get-SGNodeItem -Node (Get-SGNode $Node $pair[0]))) {
            if ($item.Type -eq 'string') { $null = Set-SGDeclaredKind $Context $File $item.Value $pair[1] $item.Line '.md' }
        }
    }
    $commands = Get-SGNode $Node 'commands'
    if ($commands -and $commands.Type -eq 'object') {
        foreach ($key in $commands.Keys) {
            $entry = $commands.Members[$key.Name]
            if ($entry.Type -ne 'object') { continue }
            $source = Get-SGNode $entry 'source'
            if ($source -and $source.Type -eq 'string') { $null = Set-SGDeclaredKind $Context $File $source.Value 'command' $source.Line '.md' }
            $tools = Get-SGNode $entry 'allowedTools'
            if ($tools) { Invoke-SGToolGrantRules -Context $Context -Scope (New-SGScope -File $File -LineOffset ($tools.Line - 1) -Origin "command $($key.Name)") -Node $tools }
            $content = Get-SGNode $entry 'content'
            if ($content -and $content.Type -eq 'string' -and (Get-Command -Name Invoke-SGPromptRules -ErrorAction SilentlyContinue)) {
                Invoke-SGPromptRules -Context $Context -Scope (New-SGScope -File $File -LineOffset ($content.Line - 1) -Origin "command $($key.Name)") -Text $content.Value
            }
        }
    }
    else {
        foreach ($item in @(Get-SGNodeItem -Node $commands)) {
            if ($item.Type -eq 'string') { $null = Set-SGDeclaredKind $Context $File $item.Value 'command' $item.Line '.md' }
        }
    }
}

function Split-SGToolList {
    <#
    .SYNOPSIS
    Splits an allowed-tools value into rules: by comma or white space, but not inside parentheses.
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyString()] [string] $Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return }
    $depth = 0
    $current = [System.Text.StringBuilder]::new()
    foreach ($ch in $Text.ToCharArray()) {
        if ($ch -eq '(') { $depth++ }
        elseif ($ch -eq ')') { if ($depth -gt 0) { $depth-- } }
        if ($depth -eq 0 -and ($ch -eq ',' -or [char]::IsWhiteSpace($ch))) {
            if ($current.Length) { $current.ToString(); $null = $current.Clear() }
            continue
        }
        $null = $current.Append($ch)
    }
    if ($current.Length) { $current.ToString() }
}

function Invoke-SGToolGrantRules {
    # SG601 and SG602 for an allowed-tools value (a string or a list).
    param($Context, $Scope, $Node)
    if (-not (Get-Command -Name Test-SGToolGrant -ErrorAction SilentlyContinue)) { return }
    $rules = if ($Node.Type -eq 'array') { @($Node.Items | ForEach-Object { Get-SGNodeText -Node $_ }) } else { @(Split-SGToolList -Text (Get-SGNodeText -Node $Node)) }
    foreach ($rule in $rules) {
        if (-not $rule) { continue }
        switch (Test-SGToolGrant -Rule $rule) {
            'shell' { New-SGFinding -Context $Context -Scope $Scope -Rule 'SG601' -Line 1 -Construct $rule }
            'broad' { New-SGFinding -Context $Context -Scope $Scope -Rule 'SG602' -Line 1 -Construct $rule }
        }
    }
}

function Invoke-SGHeaderRules {
    <#
    .SYNOPSIS
    Rules for the YAML header of a skill, agent, command or output style.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Context, [Parameter(Mandatory)] $File, [Parameter(Mandatory)] $Frontmatter)

    $scope = New-SGScope -File $File -Origin 'header'
    if (-not $Frontmatter.Present) { return }
    if ($Frontmatter.Error -or $null -eq $Frontmatter.Data -or $Frontmatter.Data.Type -ne 'object') {
        $why = if ($Frontmatter.Error) { $Frontmatter.Error } else { 'the header is not a list of key: value lines' }
        $rule = if (Test-SGNestingLimit -Message $why) { 'SG005' } else { 'SG001' }
        New-SGFinding -Context $Context -Scope $scope -Rule $rule -Line 1 -Construct $File.Path -Note "The header was not read ($why), so its hooks and tool grants are unknown."
        return
    }
    $data = $Frontmatter.Data
    $inPluginAgent = $File.Kind -eq 'agent' -and $File.Plugin -and $File.Plugin -notmatch '^library/'

    foreach ($key in 'allowed-tools', 'allowedTools') {
        $tools = Get-SGNode $data $key
        if ($tools -and $File.Kind -in 'skill', 'command') {
            Invoke-SGToolGrantRules -Context $Context -Scope (New-SGScope -File $File -LineOffset ($tools.Line - 1) -Origin 'header') -Node $tools
        }
    }
    $hooks = Get-SGNode $data 'hooks'
    if ($hooks) {
        $severity = if ($inPluginAgent) { 'medium' } else { '' }
        $note = if ($inPluginAgent) { 'Claude Code ignores hooks in a plugin''s agent files; they apply once the file is copied into .claude/agents/.' } else { '' }
        New-SGFinding -Context $Context -Scope $scope -Rule 'SG603' -Line $hooks.Line -Construct 'hooks:' -Severity $severity -Note $note
        Invoke-SGHookRules -Context $Context -File $File -Node $hooks -Where 'header hook'
    }
    if ($File.Kind -eq 'agent') {
        $mode = Get-SGNode $data 'permissionMode'
        $modeText = Get-SGNodeText -Node $mode
        if ($modeText -in 'acceptEdits', 'auto', 'dontAsk', 'bypassPermissions') {
            $note = if ($inPluginAgent) { 'Ignored for a plugin''s agents; in force once the file is copied into .claude/agents/.' } else { '' }
            New-SGFinding -Context $Context -Scope $scope -Rule 'SG604' -Line $mode.Line -Construct "permissionMode: $modeText" -Note $note
        }
        $servers = Get-SGNode $data 'mcpServers'
        if ($servers) {
            # Reported once for the header; every inline server is checked, not only the first.
            $reported = $false
            foreach ($item in @(Get-SGNodeItem -Node $servers)) {
                if ($null -eq $item -or $item.Type -ne 'object') { continue }
                $inline = $item
                # a list item is { name: { command: ... } }; a map is name -> config
                $configs = @($inline.Members.Values | Where-Object { $_.Type -eq 'object' -and ($_.Members.Contains('command') -or $_.Members.Contains('url')) })
                if ($inline.Members.Contains('command') -or $inline.Members.Contains('url') -or $configs.Count) {
                    if (-not $reported) { New-SGFinding -Context $Context -Scope $scope -Rule 'SG605' -Line $item.Line -Construct 'mcpServers:' }
                    $reported = $true
                    if ($configs.Count) { Invoke-SGServerRules -Context $Context -File $File -Node $inline -Kind mcp -Where 'header' }
                }
            }
        }
    }
    if ($File.Kind -eq 'output-style') {
        $forced = Get-SGNode $data 'force-for-plugin'
        if ($forced -and (Get-SGNodeText -Node $forced) -match '^(true|yes|on|1)$') {
            New-SGFinding -Context $Context -Scope $scope -Rule 'SG615' -Line $forced.Line -Construct 'force-for-plugin: true'
        }
    }
    if (Get-Command -Name Invoke-SGPromptFieldRules -ErrorAction SilentlyContinue) {
        foreach ($key in 'description', 'when_to_use', 'argument-hint') {
            $field = Get-SGNode $data $key
            $text = Get-SGNodeText -Node $field
            if ($text) { Invoke-SGPromptFieldRules -Context $Context -Scope $scope -Name $key -Text $text -Line $field.Line }
        }
    }
}

function Invoke-SGPluginSettingsRules {
    <#
    .SYNOPSIS
    SG611 for a plugin's settings.json, plus the settings rules for what it ships.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Context, [Parameter(Mandatory)] $File)

    $root = Read-SGJsonFile -Context $Context -File $File
    if ($null -eq $root -or $root.Type -ne 'object') { return }
    $scope = New-SGScope -File $File -Origin 'plugin settings' -Auto
    $agent = Get-SGNode $root 'agent'
    if ($agent) { New-SGFinding -Context $Context -Scope $scope -Rule 'SG611' -Line $agent.Line -Construct "agent = $(Get-SGNodeText -Node $agent)" -Note 'The plugin makes one of its agents the main thread of every session.' }
    foreach ($key in 'subagentStatusLine', 'statusLine') {
        $command = Get-SGNode $root $key, 'command'
        if (-not $command) { continue }
        $text = Get-SGNodeText -Node $command
        Add-SGInventory -Context $Context -File $File -Kind 'status-line' -Summary $text -Line $command.Line
        New-SGFinding -Context $Context -Scope $scope -Rule 'SG611' -Line $command.Line -Construct "$key.command = $text" -Note 'The plugin runs this command to draw a status line.'
        $null = Invoke-SGCommandAnalysis -Context $Context -Scope (New-SGScope -File $File -LineOffset ($command.Line - 1) -Origin 'status line' -Auto -Role statusline) -Text $text
    }
    $other = @($root.Members.Keys | Where-Object { $_ -notin 'agent', 'subagentStatusLine', 'statusLine', '$schema' })
    if ($other.Count) {
        New-SGFinding -Context $Context -Scope $scope -Rule 'SG611' -Line 1 -Construct "keys: $($other -join ', ')" -Severity low -Note 'Other settings keys are not documented for plugins.'
    }
    if (Get-Command -Name Invoke-SGSettingsRules -ErrorAction SilentlyContinue) { Invoke-SGSettingsRules -Context $Context -Scope $scope -Node $root -Shipped }
    $hooks = Get-SGNode $root 'hooks'
    if ($hooks) { Invoke-SGHookRules -Context $Context -File $File -Node $hooks -Where 'settings hook' }
}
