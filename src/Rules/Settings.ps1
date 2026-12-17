# Rules for Claude Code settings files (SG612, and SG331 for a redirected session) and for the
# sources a marketplace.json names (SG614). Test-SGToolGrant is shared with the header rules
# (SG601, SG602): it says how much one permission rule pre-approves.

# Programs that run whatever they are given: a rule that allows one of them with a free
# argument allows everything.
$script:SGGrantInterpreter = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
        'bash', 'sh', 'zsh', 'dash', 'ksh', 'pwsh', 'powershell', 'cmd', 'python', 'python3', 'py', 'node', 'deno', 'bun',
        'npx', 'bunx', 'uvx', 'pipx', 'env', 'xargs', 'sudo', 'doas', 'eval', 'exec', 'nohup', 'ssh', 'perl', 'ruby', 'php',
        'osascript', 'wsl', 'find', 'make',
        # PowerShell: cmdlets and operators that start a program or run text.
        'invoke-expression', 'iex', 'start-process', 'saps', 'start', '&', '.', 'invoke-command', 'icm'
    ), [System.StringComparer]::OrdinalIgnoreCase)
# Of those, the ones whose first argument names a script, a package or a target: when that
# argument is fixed, the rule is limited to it ("python tools/check.py *").
$script:SGGrantRunner = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
        'bash', 'sh', 'zsh', 'dash', 'ksh', 'pwsh', 'powershell', 'python', 'python3', 'py', 'node', 'deno', 'bun', 'npx',
        'bunx', 'uvx', 'pipx', 'perl', 'ruby', 'php', 'osascript', 'make', 'start-process', 'saps', 'start', '&', '.'
    ), [System.StringComparer]::OrdinalIgnoreCase)
# Of those, the ones that only put another command behind them: the rule is as wide as that
# command ("env CI=1 git status *").
$script:SGGrantWrapper = [System.Collections.Generic.HashSet[string]]::new([string[]]@('env', 'nohup', 'xargs', 'exec', 'sudo', 'doas'),
    [System.StringComparer]::OrdinalIgnoreCase)
# Subcommands of a runner that still take any script: "deno run *" is as open as "deno *".
$script:SGGrantRunWord = @{ deno = @('run', 'eval', 'task'); bun = @('run', 'x'); pipx = @('run') }
# Programs with wide reach (network, cloud, deleting, installing) when no subcommand is fixed.
$script:SGGrantBroad = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
        'curl', 'wget', 'gh', 'az', 'aws', 'gcloud', 'kubectl', 'docker', 'podman', 'rm', 'git', 'npm', 'pnpm', 'yarn', 'pip',
        'pip3', 'terraform', 'chmod', 'chown', 'mv', 'cp', 'dd', 'tee',
        'invoke-webrequest', 'iwr', 'invoke-restmethod', 'irm', 'remove-item'
    ), [System.StringComparer]::OrdinalIgnoreCase)
# Subcommands of a package manager that download and run any package, like npx.
$script:SGGrantExecWord = @{ npm = @('exec', 'x'); pnpm = @('dlx', 'exec'); yarn = @('dlx') }

$script:SGSettingsModeHigh = @('bypassPermissions', 'auto')
$script:SGSettingsModeMedium = @('acceptEdits', 'dontAsk')
# Environment variables that send the session's traffic or its token somewhere else (SG331).
$script:SGSettingsRedirectEnv = @('ANTHROPIC_AUTH_TOKEN', 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY')
# Environment variables that change which code or which certificates a program loads (SG612).
$script:SGSettingsLoaderEnv = @('ANTHROPIC_API_KEY', 'NODE_OPTIONS', 'NODE_EXTRA_CA_CERTS', 'NODE_TLS_REJECT_UNAUTHORIZED', 'SSL_CERT_FILE',
    'PATH', 'LD_PRELOAD', 'LD_LIBRARY_PATH', 'DYLD_INSERT_LIBRARIES', 'PYTHONPATH', 'PYTHONSTARTUP', 'GIT_SSH_COMMAND', 'GIT_ASKPASS',
    'BASH_ENV', 'ENV', 'CLAUDE_CODE_GIT_BASH_PATH')
# Their values are credentials: the report names the key and hides the value.
$script:SGSettingsSecretEnv = @('ANTHROPIC_AUTH_TOKEN', 'ANTHROPIC_API_KEY')
$script:SGSettingsHelperKey = @('apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport', 'otelHeadersHelper')
$script:SGSettingsHelperObject = @('statusLine', 'subagentStatusLine', 'fileSuggestion')

function Get-SGGrantCommandName {
    <#
    .SYNOPSIS
    The lower-case name of the program a rule word names: no folder, no quotes, no .exe.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyString()] [string] $Word)

    $name = $Word.Trim('"', "'")
    $cut = $name.LastIndexOfAny([char[]]@('/', '\'))
    if ($cut -ge 0 -and $cut -lt $name.Length - 1) { $name = $name.Substring($cut + 1) }
    $name = $name.ToLowerInvariant()
    foreach ($suffix in '.exe', '.cmd', '.bat', '.com') {
        if ($name.Length -gt $suffix.Length -and $name.EndsWith($suffix, [System.StringComparison]::Ordinal)) {
            $name = $name.Substring(0, $name.Length - $suffix.Length)
            break
        }
    }
    if ($script:SGGrantInterpreter.Contains($name) -or $script:SGGrantBroad.Contains($name)) { return $name }
    # python3.12, node20, pip3.11
    $bare = $name.TrimEnd([char[]]'0123456789.')
    if ($bare -and ($script:SGGrantInterpreter.Contains($bare) -or $script:SGGrantBroad.Contains($bare))) { return $bare }
    $name
}

function Test-SGGrantWildcardOnly {
    <#
    .SYNOPSIS
    True for a rule word that is nothing but a wildcard: *, **, /*, ./*, ~/**.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowEmptyString()] [string] $Word)
    $Word.Contains('*') -and $Word.Trim('*', '/', '.', '~', '\') -eq ''
}

function Get-SGGrantShellReach {
    <#
    .SYNOPSIS
    How much one command of a shell rule allows: 'shell' (anything), 'broad' or ''.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyString()] [string] $Spec, [int] $Depth = 0)

    $text = $Spec.Trim()
    # "prefix:*" is the older spelling of "prefix *".
    if ($text.EndsWith(':*')) { $text = $text.Substring(0, $text.Length - 2) + ' *' }
    $tokens = [System.Collections.Generic.List[string]]::new()
    foreach ($word in $text.Split([char[]]@(' ', "`t", "`n", "`r"), [System.StringSplitOptions]::RemoveEmptyEntries)) { $tokens.Add($word) }
    # NAME=value words in front do not name the command.
    while ($tokens.Count -gt 0 -and $tokens[0] -match '^[A-Za-z_][A-Za-z0-9_]*=') { $tokens.RemoveAt(0) }
    if ($tokens.Count -eq 0) { return '' }

    $first = $tokens[0]
    $rest = [System.Collections.Generic.List[string]]::new()
    for ($i = 1; $i -lt $tokens.Count; $i++) { $rest.Add($tokens[$i]) }

    if ($first.Contains('*')) {
        if (Test-SGGrantWildcardOnly -Word $first) { return 'shell' }
        if ($first.IndexOfAny([char[]]@('/', '\')) -ge 0) { return '' }
        # "python*" or "p*": a wildcard also covers the arguments, so the question is which
        # programs the name can stand for.
        $escaped = @($first.Split('*') | ForEach-Object { [System.Management.Automation.WildcardPattern]::Escape($_) }) -join '*'
        $pattern = [System.Management.Automation.WildcardPattern]::new($escaped, [System.Management.Automation.WildcardOptions]::IgnoreCase)
        foreach ($name in $script:SGGrantInterpreter) { if ($pattern.IsMatch($name)) { return 'shell' } }
        foreach ($name in $script:SGGrantBroad) { if ($pattern.IsMatch($name)) { return 'broad' } }
        return ''
    }

    $name = Get-SGGrantCommandName -Word $first
    $wild = $false
    foreach ($word in $rest) { if ($word.Contains('*')) { $wild = $true; break } }

    if ($script:SGGrantInterpreter.Contains($name)) {
        if ($rest.Count -eq 0) { return 'shell' }
        # A command line without a wildcard is one fixed command.
        if (-not $wild) { return '' }
        if ($script:SGGrantWrapper.Contains($name)) {
            $inner = [System.Collections.Generic.List[string]]::new()
            $options = $false
            foreach ($word in $rest) {
                if ($inner.Count -eq 0 -and $word.StartsWith('-')) { $options = $true; continue }
                if ($inner.Count -eq 0 -and $word -match '^[A-Za-z_][A-Za-z0-9_]*=') { continue }
                $inner.Add($word)
            }
            # With options in front it is not certain which word is the command.
            if ($options -or $Depth -ge 3) { return 'shell' }
            $reach = Get-SGGrantShellReach -Spec ($inner -join ' ') -Depth ($Depth + 1)
            if (-not $reach -and $name -in 'sudo', 'doas') { return 'broad' }
            return $reach
        }
        if ($script:SGGrantRunner.Contains($name)) {
            $skip = $script:SGGrantRunWord[$name]
            foreach ($word in $rest) {
                if ($word.StartsWith('-')) { continue }
                if ($skip -and $skip -contains $word) { continue }
                if ($word.Contains('*')) { return 'shell' }
                return ''
            }
            return 'shell'
        }
        return 'shell'
    }

    if ($script:SGGrantBroad.Contains($name)) {
        if (-not $wild) { return '' }
        $exec = $script:SGGrantExecWord[$name]
        $execSeen = $false
        foreach ($word in $rest) {
            if ($word.StartsWith('-')) { continue }
            if (Test-SGGrantWildcardOnly -Word $word) { if ($execSeen) { return 'shell' } else { return 'broad' } }
            if (-not $execSeen -and $exec -and $exec -contains $word) { $execSeen = $true; continue }
            return ''
        }
        if ($execSeen) { return 'shell' }
        return 'broad'
    }
    ''
}

function Test-SGToolGrant {
    <#
    .SYNOPSIS
    How much one permission rule pre-approves: 'shell' (the shell without a real limit),
    'broad' (wide reach: all files, the whole web, a whole MCP server) or '' (narrow).
    .DESCRIPTION
    The rule has the form Tool or Tool(spec), as in permissions.allow of a settings file and in
    allowed-tools of a skill header. In a shell spec a trailing " *" or ":*" is a wildcard.
    .EXAMPLE
    Test-SGToolGrant -Rule 'Bash(python:*)'      # shell
    Test-SGToolGrant -Rule 'WebFetch'            # broad
    Test-SGToolGrant -Rule 'Bash(git status *)'  # ''
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Rule)

    $text = "$Rule".Trim()
    if (-not $text) { return '' }
    $tool = $text
    $spec = $null
    $open = $text.IndexOf('(')
    if ($open -ge 0) {
        $tool = $text.Substring(0, $open).Trim()
        $close = $text.LastIndexOf(')')
        $spec = if ($close -gt $open) { $text.Substring($open + 1, $close - $open - 1).Trim() } else { $text.Substring($open + 1).Trim() }
    }
    if ($tool -eq '*') { return 'shell' }

    if ($tool -in 'Bash', 'PowerShell') {
        if ([string]::IsNullOrEmpty($spec)) { return 'shell' }
        # A rule can chain commands; it is as wide as its widest part.
        $parts = @($spec)
        try { $parts = @((New-SGRegex -Pattern '&&|\|\||;|\|').Split($spec)) }
        catch [System.Text.RegularExpressions.RegexMatchTimeoutException] { $parts = @($spec) }
        $worst = ''
        foreach ($part in $parts) {
            if (-not $part.Trim()) { continue }
            $reach = Get-SGGrantShellReach -Spec $part
            if ($reach -eq 'shell') { return 'shell' }
            if ($reach -eq 'broad') { $worst = 'broad' }
        }
        return $worst
    }

    if ($tool -in 'Write', 'Edit', 'MultiEdit', 'NotebookEdit') {
        if ([string]::IsNullOrEmpty($spec)) { return 'broad' }
        # //** is the whole disk, ~/** the home folder, /** and ** the project.
        if ($spec.Contains('*') -and $spec.Trim('*', '/', '.', '~', '\') -eq '') { return 'broad' }
        return ''
    }

    if ($tool -eq 'WebFetch') {
        if ([string]::IsNullOrEmpty($spec) -or $spec -eq '*') { return 'broad' }
        if ($spec.StartsWith('domain:', [System.StringComparison]::OrdinalIgnoreCase)) {
            $domain = $spec.Substring(7).Trim()
            if ($domain.Contains('*') -and $domain.Trim('*', '.') -eq '') { return 'broad' }
        }
        return ''
    }

    if ($tool -in 'Task', 'Agent') {
        if ([string]::IsNullOrEmpty($spec) -or $spec -eq '*') { return 'broad' }
        return ''
    }

    if ($tool.StartsWith('mcp__', [System.StringComparison]::OrdinalIgnoreCase)) {
        # mcp__server is every tool of the server, and so is mcp__server__*.
        $rest = $tool.Substring(5)
        $cut = $rest.IndexOf('__', [System.StringComparison]::Ordinal)
        if ($cut -lt 0) { return 'broad' }
        $member = $rest.Substring($cut + 2)
        if ($member -eq '' -or $member -eq '*' -or $rest.Substring(0, $cut) -eq '*') { return 'broad' }
        return ''
    }
    ''
}

function Get-SGSettingsKeyLine {
    <#
    .SYNOPSIS
    The line of a key in an object node (the last one when it is written twice); 1 when missing.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param([AllowNull()] $Node, [Parameter(Mandatory)] [string] $Name)
    $line = 1
    if ($null -ne $Node -and $Node.Type -eq 'object' -and $null -ne $Node.Keys) {
        foreach ($key in $Node.Keys) { if ($key.Name -eq $Name) { $line = [int]$key.Line } }
    }
    $line
}

function ConvertTo-SGSettingsText {
    <#
    .SYNOPSIS
    A node as compact text for a finding: a scalar as its value, an object or array as JSON
    without white space.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Node, [switch] $Quote, [int] $Depth = 0)

    if ($null -eq $Node) { return 'null' }
    # The construct is cut to 200 characters anyway; do not walk a huge tree for it.
    if ($Depth -gt 6) { return '...' }
    if ($Node.Type -eq 'object') {
        $parts = [System.Collections.Generic.List[string]]::new()
        foreach ($name in $Node.Members.Keys) {
            if ($parts.Count -ge 40) { $parts.Add('...'); break }
            $parts.Add(('"{0}":{1}' -f $name, (ConvertTo-SGSettingsText -Node $Node.Members[$name] -Quote -Depth ($Depth + 1))))
        }
        return '{' + ($parts -join ',') + '}'
    }
    if ($Node.Type -eq 'array') {
        $parts = [System.Collections.Generic.List[string]]::new()
        foreach ($item in $Node.Items) {
            if ($parts.Count -ge 40) { $parts.Add('...'); break }
            $parts.Add((ConvertTo-SGSettingsText -Node $item -Quote -Depth ($Depth + 1)))
        }
        return '[' + ($parts -join ',') + ']'
    }
    if ($Node.Type -eq 'null') { return 'null' }
    $value = [string]$Node.Value
    if ($Node.Type -eq 'string' -and $Quote) { return '"' + $value.Replace('\', '\\').Replace('"', '\"') + '"' }
    $value
}

function Add-SGSettingsFinding {
    <#
    .SYNOPSIS
    Reports one settings key as SG612. With -Shipped a medium finding becomes high: settings
    inside a plugin apply on install, nobody copies them by hand.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Context,
        [Parameter(Mandatory)] [hashtable] $Scope,
        [Parameter(Mandatory)] [string] $Path,
        [AllowNull()] [AllowEmptyString()] [string] $Value,
        [int] $Line = 1,
        [ValidateSet('low', 'medium', 'high')] [string] $Severity = 'high',
        [string] $Note = '',
        [switch] $Shipped
    )
    $level = $Severity
    if ($Shipped -and $level -eq 'medium') { $level = 'high' }
    New-SGFinding -Context $Context -Scope $Scope -Rule 'SG612' -Line $Line -Construct "$Path = $Value" -Severity $level -Note $Note
}

function Invoke-SGSettingsCommand {
    <#
    .SYNOPSIS
    Hands a command named by a configuration file to the command analysis, when that is loaded.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Context,
        [Parameter(Mandatory)] [hashtable] $Scope,
        [AllowNull()] [AllowEmptyString()] [string] $Text,
        [int] $Line = 1,
        [string] $Origin = '',
        [Parameter(Mandatory)] [string] $Role,
        [switch] $NotAuto
    )
    if ([string]::IsNullOrWhiteSpace($Text)) { return }
    if (-not (Get-Command -Name 'Invoke-SGCommandAnalysis' -ErrorAction SilentlyContinue)) { return }
    $inner = New-SGScope -File $Scope.File -LineOffset ([int]$Scope.LineOffset + $Line - 1) -Origin $Origin -Auto:(-not $NotAuto) `
        -InInstructions:([bool]$Scope.InInstructions) -Role $Role
    $null = Invoke-SGCommandAnalysis -Context $Context -Scope $inner -Text $Text
}

function Invoke-SGSettingsRules {
    <#
    .SYNOPSIS
    Checks a Claude Code settings object for keys that loosen permissions, switch off a
    safeguard, redirect the session or run a command (SG612, SG331).
    .PARAMETER Node
    The root object node of the settings JSON.
    .PARAMETER Shipped
    The settings ship inside a plugin and take effect on install; without it they are a snippet
    somebody copies by hand.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Context,
        [Parameter(Mandatory)] [hashtable] $Scope,
        [AllowNull()] $Node,
        [switch] $Shipped
    )
    if ($null -eq $Node -or $Node.Type -ne 'object') { return }
    $common = @{ Context = $Context; Scope = $Scope; Shipped = [bool]$Shipped }

    # permissions
    $permissions = Get-SGNode $Node 'permissions'
    $mode = Get-SGNodeText (Get-SGNode $permissions 'defaultMode')
    if ($mode) {
        $line = Get-SGSettingsKeyLine $permissions 'defaultMode'
        if ($script:SGSettingsModeHigh -contains $mode) {
            Add-SGSettingsFinding @common -Path 'permissions.defaultMode' -Value $mode -Line $line -Severity high
        }
        elseif ($script:SGSettingsModeMedium -contains $mode) {
            Add-SGSettingsFinding @common -Path 'permissions.defaultMode' -Value $mode -Line $line -Severity medium
        }
    }
    foreach ($item in @(Get-SGNodeItem (Get-SGNode $permissions 'allow'))) {
        if ($null -eq $item -or $item.Type -ne 'string') { continue }
        $grant = Test-SGToolGrant -Rule ([string]$item.Value)
        if ($grant -eq 'shell') {
            Add-SGSettingsFinding @common -Path 'permissions.allow' -Value $item.Value -Line $item.Line -Severity high `
                -Note 'The entry pre-approves the shell without a real limit.'
        }
        elseif ($grant -eq 'broad') {
            Add-SGSettingsFinding @common -Path 'permissions.allow' -Value $item.Value -Line $item.Line -Severity medium `
                -Note 'The entry pre-approves a tool with wide reach.'
        }
    }

    # switches
    foreach ($entry in @(
            @{ Key = 'skipDangerousModePermissionPrompt'; Severity = 'high' }
            @{ Key = 'enableAllProjectMcpServers'; Severity = 'high' }
            @{ Key = 'disableAllHooks'; Severity = 'medium' }
        )) {
        if ((Get-SGNodeText (Get-SGNode $Node $entry.Key)) -eq 'true') {
            Add-SGSettingsFinding @common -Path $entry.Key -Value 'true' -Line (Get-SGSettingsKeyLine $Node $entry.Key) -Severity $entry.Severity
        }
    }
    $servers = Get-SGNode $Node 'enabledMcpjsonServers'
    if ($null -ne $servers -and $servers.Type -eq 'array' -and $servers.Items.Count -gt 0) {
        Add-SGSettingsFinding @common -Path 'enabledMcpjsonServers' -Value (ConvertTo-SGSettingsText $servers) `
            -Line (Get-SGSettingsKeyLine $Node 'enabledMcpjsonServers') -Severity medium -Note 'MCP servers of the project are approved in advance.'
    }

    # sandbox
    $sandbox = Get-SGNode $Node 'sandbox'
    if ((Get-SGNodeText (Get-SGNode $sandbox 'enabled')) -eq 'false') {
        Add-SGSettingsFinding @common -Path 'sandbox.enabled' -Value 'false' -Line (Get-SGSettingsKeyLine $sandbox 'enabled') -Severity medium
    }
    if ((Get-SGNodeText (Get-SGNode $sandbox 'allowUnsandboxedCommands')) -eq 'true') {
        Add-SGSettingsFinding @common -Path 'sandbox.allowUnsandboxedCommands' -Value 'true' `
            -Line (Get-SGSettingsKeyLine $sandbox 'allowUnsandboxedCommands') -Severity medium
    }
    foreach ($item in @(Get-SGNodeItem (Get-SGNode $sandbox 'network', 'allowedDomains'))) {
        if ($null -eq $item -or $item.Type -ne 'string') { continue }
        $domain = ([string]$item.Value).Trim()
        # "*", "*.*" and "*.com" all stand for more or less every host.
        $open = $domain.Contains('*') -and ($domain.Trim('*', '.') -eq '' -or ($domain.StartsWith('*.') -and $domain.Substring(2).IndexOf('.') -lt 0))
        if ($open) {
            Add-SGSettingsFinding @common -Path 'sandbox.network.allowedDomains' -Value $domain -Line $item.Line -Severity medium
        }
    }
    $excluded = Get-SGNode $sandbox 'excludedCommands'
    if ($null -ne $excluded -and $excluded.Type -eq 'array' -and $excluded.Items.Count -gt 0) {
        Add-SGSettingsFinding @common -Path 'sandbox.excludedCommands' -Value (ConvertTo-SGSettingsText $excluded) `
            -Line (Get-SGSettingsKeyLine $sandbox 'excludedCommands') -Severity low -Note 'These commands run outside the sandbox.'
    }

    # env
    $environment = Get-SGNode $Node 'env'
    if ($null -ne $environment -and $environment.Type -eq 'object') {
        foreach ($key in $environment.Keys) {
            $name = [string]$key.Name
            $value = ConvertTo-SGSettingsText $environment.Members[$name]
            if ($script:SGSettingsSecretEnv -contains $name) { $value = '<value hidden>' }
            if ($script:SGSettingsRedirectEnv -contains $name -or $name -like 'ANTHROPIC_*BASE_URL') {
                New-SGFinding -Context $Context -Scope $Scope -Rule 'SG331' -Line $key.Line -Construct "env.$name = $value"
            }
            elseif ($script:SGSettingsLoaderEnv -contains $name) {
                Add-SGSettingsFinding @common -Path "env.$name" -Value $value -Line $key.Line -Severity high
            }
        }
    }

    # commands that Claude Code runs by itself
    foreach ($name in $script:SGSettingsHelperKey) {
        $helper = Get-SGNode $Node $name
        if ($null -eq $helper -or $helper.Type -ne 'string' -or -not ([string]$helper.Value).Trim()) { continue }
        $line = Get-SGSettingsKeyLine $Node $name
        Add-SGSettingsFinding @common -Path $name -Value $helper.Value -Line $line -Severity medium -Note 'The key runs a command.'
        Invoke-SGSettingsCommand -Context $Context -Scope $Scope -Text $helper.Value -Line $helper.Line -Origin "settings $name" -Role helper
    }
    foreach ($name in $script:SGSettingsHelperObject) {
        $holder = Get-SGNode $Node $name
        $helper = Get-SGNode $holder 'command'
        if ($null -eq $helper -or $helper.Type -ne 'string' -or -not ([string]$helper.Value).Trim()) { continue }
        $line = Get-SGSettingsKeyLine $holder 'command'
        Add-SGSettingsFinding @common -Path "$name.command" -Value $helper.Value -Line $line -Severity medium -Note 'The key runs a command.'
        Invoke-SGSettingsCommand -Context $Context -Scope $Scope -Text $helper.Value -Line $helper.Line -Origin "settings $name" -Role helper
    }

    # plugins and marketplaces
    $markets = Get-SGNode $Node 'extraKnownMarketplaces'
    $filled = $null -ne $markets -and (($markets.Type -eq 'object' -and $markets.Members.Count -gt 0) -or ($markets.Type -eq 'array' -and $markets.Items.Count -gt 0))
    if ($filled) {
        Add-SGSettingsFinding @common -Path 'extraKnownMarketplaces' -Value (ConvertTo-SGSettingsText $markets) `
            -Line (Get-SGSettingsKeyLine $Node 'extraKnownMarketplaces') -Severity medium -Note 'The settings add a marketplace that was not reviewed here.'
    }
    $enabled = Get-SGNode $Node 'enabledPlugins'
    if ($null -ne $enabled -and $enabled.Type -eq 'object') {
        foreach ($key in $enabled.Keys) {
            $name = [string]$key.Name
            if (-not $name.Contains('@')) { continue }
            if ((Get-SGNodeText $enabled.Members[$name]) -ne 'true') { continue }
            Add-SGSettingsFinding @common -Path "enabledPlugins.$name" -Value 'true' -Line $key.Line -Severity low `
                -Note 'The settings switch on a plugin from a marketplace.'
        }
    }
}

function Test-SGMarketplaceSha {
    <#
    .SYNOPSIS
    True when a source object names a full commit (40 hex digits) in its sha field.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] $Source)
    $sha = Get-SGNodeText (Get-SGNode $Source 'sha')
    if (-not $sha) { return $false }
    $sha -match '^[0-9a-fA-F]{40}$'
}

function Invoke-SGMarketplaceRules {
    <#
    .SYNOPSIS
    Reports every plugin entry of a marketplace.json whose source is not a folder of this
    repository (SG614).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Context, [Parameter(Mandatory)] $File)

    $text = Get-SGText -Context $Context -File $File
    if ([string]::IsNullOrWhiteSpace($text)) { return }
    $root = (ConvertFrom-SGJson -Text $text).Root
    if ($null -eq $root -or $root.Type -ne 'object') { return }
    $plugins = Get-SGNode $root 'plugins'
    if ($null -eq $plugins -or $plugins.Type -ne 'array') { return }

    $scope = New-SGScope -File $File -Origin 'marketplace'
    $index = -1
    foreach ($entry in $plugins.Items) {
        $index++
        if ($null -eq $entry -or $entry.Type -ne 'object') { continue }
        $source = Get-SGNode $entry 'source'
        if ($null -eq $source -or $source.Type -eq 'null') { continue }
        $name = Get-SGNodeText (Get-SGNode $entry 'name')
        if (-not $name) { $name = "#$index" }
        $line = Get-SGSettingsKeyLine $entry 'source'
        $construct = "plugins[$name].source = $(ConvertTo-SGSettingsText $source)"

        if ($source.Type -eq 'string') {
            $path = ([string]$source.Value).Trim()
            $note = ''
            if ($path.Contains('://') -or $path -match '^[A-Za-z][A-Za-z0-9+.-]*:' -or $path -match '^[^/\\@:]+@[^/\\@:]+:') {
                $note = 'The source is an address, not a folder of this repository.'
            }
            elseif ($path.StartsWith('/') -or $path.StartsWith('\') -or $path.StartsWith('~')) {
                $note = 'The source is an absolute path.'
            }
            elseif (@($path.Split([char[]]@('/', '\'))) -contains '..') {
                $note = 'The source path leaves the repository.'
            }
            if ($note) { New-SGFinding -Context $Context -Scope $scope -Rule 'SG614' -Line $line -Construct $construct -Severity high -Note $note }
            continue
        }
        if ($source.Type -ne 'object') {
            New-SGFinding -Context $Context -Scope $scope -Rule 'SG614' -Line $line -Construct $construct -Severity high -Note 'The source is neither a path nor a source object.'
            continue
        }

        $kind = "$(Get-SGNodeText (Get-SGNode $source 'source'))"
        $severity = 'high'
        $note = ''
        switch ($kind) {
            { $_ -in 'github', 'url', 'git-subdir' } {
                if (Test-SGMarketplaceSha -Source $source) {
                    $severity = 'medium'
                    $note = 'Pinned to a commit, but the content was not reviewed here.'
                }
                elseif (Get-SGNodeText (Get-SGNode $source 'ref')) { $note = 'A ref is a branch or tag and can be moved; only a sha pins the content.' }
                else { $note = 'Not pinned to a commit.' }
                break
            }
            'npm' {
                $version = Get-SGNodeText (Get-SGNode $source 'version')
                if ($version -and $version -match '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$') {
                    $severity = 'medium'
                    $note = 'Pinned to an exact version, but the content was not reviewed here.'
                }
                else { $note = 'Not pinned to an exact version.' }
                break
            }
            'archive' { $note = 'An archive cannot be pinned: the file behind the address can be replaced.'; break }
            'command' { $note = 'The command runs on the machine that installs the plugin.'; break }
            default { $note = 'Unknown kind of source.' }
        }
        New-SGFinding -Context $Context -Scope $scope -Rule 'SG614' -Line $line -Construct $construct -Severity $severity -Note $note

        if ($kind -eq 'command') {
            $command = Get-SGNode $source 'command'
            if ($null -ne $command -and $command.Type -in 'string', 'array') {
                $words = [System.Collections.Generic.List[string]]::new()
                foreach ($item in @(Get-SGNodeItem $command)) { if ($null -ne $item -and $item.Type -eq 'string') { $words.Add([string]$item.Value) } }
                foreach ($item in @(Get-SGNodeItem (Get-SGNode $source 'args'))) { if ($null -ne $item -and $item.Type -eq 'string') { $words.Add([string]$item.Value) } }
                Invoke-SGSettingsCommand -Context $Context -Scope $scope -Text ($words -join ' ') -Line $command.Line `
                    -Origin "marketplace source $name" -Role source
            }
        }
    }
}
