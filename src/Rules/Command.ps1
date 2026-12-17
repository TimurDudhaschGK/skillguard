# Entry points for analysing code: a script in one of the four languages, and a command of a
# runtime configuration (hook, server, monitor, status line, ! command). Also the launcher
# rules (SG201, SG202, SG208), which apply wherever a launcher is called.

$script:SGPluginVariable = '(?:\$\{?(?:env:)?|%)(CLAUDE_PLUGIN_ROOT|PLUGIN_ROOT|CLAUDE_SKILL_DIR)(?::-[^}]*)?(?:\}|%)?[/\\]+([A-Za-z0-9._+@~/\\-]+)'
$script:SGDockerValueFlags = @('-e', '--env', '-v', '--volume', '--name', '-p', '--publish', '--network', '--net', '--env-file', '-w', '--workdir', '--mount', '--entrypoint',
    '-u', '--user', '--platform', '-l', '--label', '--add-host', '--cap-add', '--cap-drop', '--device', '--memory', '-m', '--cpus', '--restart', '--pull', '-h', '--hostname',
    '--tmpfs', '--ulimit', '--security-opt', '--dns', '--pid', '--ipc', '--runtime', '--gpus', '--shm-size', '--log-driver', '--log-opt', '--volumes-from', '--link', '--expose', '--group-add')
$script:SGSystemBin = '^["'']?(/(usr/)?(local/)?s?bin/|/opt/homebrew/bin/|[A-Za-z]:[/\\]Windows[/\\]System32[/\\]|/usr/bin/env\b)'
# The plugin data folder lies outside the plugin as well; $env: and %...% cover its other spellings.
$script:SGOutsideCommand = '^["'']?(~[/\\]|\$HOME\b|\$\{HOME\}|\$env:|%[A-Za-z_]+%|/|[A-Za-z]:[/\\]|\$TMPDIR|\$\{?TMP|\$\{?CLAUDE_PLUGIN_DATA\b)'

function Invoke-SGLauncherRules {
    <#
    .SYNOPSIS
    SG201, SG202 and SG208 for every call of a package launcher or container runtime.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Context, [Parameter(Mandatory)] [hashtable] $Scope, [Parameter(Mandatory)] $Facts)

    foreach ($call in $Facts.Calls) {
        if ($call.Kind -ne 'command') { continue }
        $name = $call.Name
        $words = @($call.Args)
        $texts = @($call.ArgText)
        $package = $null
        $pinPattern = ''
        if ($name -in 'npx', 'bunx', 'pnpx') { $start = 0; $pinPattern = '.@\d+\.\d+\.\d+[\w.+-]*$' }
        elseif ($name -in 'pnpm', 'yarn', 'npm', 'bun' -and $texts.Count -ge 1 -and $texts[0] -cin 'dlx', 'exec', 'x') { $start = 1; $pinPattern = '.@\d+\.\d+\.\d+[\w.+-]*$' }
        elseif ($name -eq 'uvx') { $start = 0; $pinPattern = '(==|@)\d+(\.\d+)+' }
        elseif ($name -eq 'uv' -and ($texts -join ' ') -match '^\s*tool\s+run\b') { $start = 2; $pinPattern = '(==|@)\d+(\.\d+)+' }
        elseif ($name -eq 'pipx' -and $texts.Count -ge 1 -and $texts[0] -ceq 'run') { $start = 1; $pinPattern = '==\d+(\.\d+)+' }
        elseif ($name -eq 'go' -and $texts.Count -ge 1 -and $texts[0] -cin 'run', 'install') { $start = 1; $pinPattern = '@v?\d+\.\d+\.\d+' }
        elseif ($name -eq 'deno' -and $texts.Count -ge 1 -and $texts[0] -ceq 'run') { $start = 1; $pinPattern = '@v?\d+(\.\d+)+|/v?\d+\.\d+\.\d+/' }
        else { $start = -1 }

        if ($start -ge 0) {
            $from = $null
            for ($i = $start; $i -lt $words.Count; $i++) {
                $word = $texts[$i]
                if ($word -cin '-p', '--package', '--from', '--with', '--spec') { if ($i + 1 -lt $words.Count) { $from = $texts[$i + 1] }; $i++; continue }
                if ($word -cmatch '^--(package|from|with)=(.+)$') { $from = $Matches[2]; continue }
                if ($word -cin '-c', '--call', '--python', '--index-url', '--registry', '-i', '--node-options') { $i++; continue }
                if ($word -match '^-') { continue }
                $package = $word
                break
            }
            if ($from) { $package = $from }
            if ($package -and $package -notmatch '^[.~/\\$]|^[A-Za-z]:' -and ($name -ne 'deno' -or $package -match '^https?://|^(npm|jsr):') -and
                ($name -ne 'go' -or $package -match '\.\w+/')) {
                # A git source pinned to a full commit cannot change after the review (design, SG201).
                $commitPinned = $package -match '^(git\+|git://|github:|gitlab:|bitbucket:|https?://)' -and $package -match '[@#][0-9a-f]{40}$'
                if (-not $commitPinned -and ($package -notmatch $pinPattern -or $package -match '@(latest|next|canary|beta|main|master)$')) {
                    New-SGFinding -Context $Context -Scope $Scope -Rule 'SG201' -Line $call.Line -Construct $call.Text -Severity (Get-SGLoweredSeverity 'SG201' $Scope) -Note "Package: $(Format-SGConstruct -Text $package -MaxLength 80)."
                }
            }
        }
        elseif ($name -in 'docker', 'podman', 'nerdctl' -and $texts.Count -ge 1 -and $texts[0] -cin 'run', 'create') {
            $image = $null
            for ($i = 1; $i -lt $texts.Count; $i++) {
                $word = $texts[$i]
                if ($script:SGDockerValueFlags -ccontains $word) { $i++; continue }
                if ($word -match '^-') { continue }
                $image = if ($words[$i] -is [string]) { $words[$i] } else { $null }
                break
            }
            if ($image) {
                if ($image -notmatch '@sha256:[0-9a-f]{64}$') {
                    $tag = if ($image -match ':([\w][\w.-]*)$') { $Matches[1] } else { '' }
                    $severity = if ($tag -and $tag -notin 'latest', 'stable', 'main', 'master', 'edge', 'nightly') { 'medium' } else { '' }
                    New-SGFinding -Context $Context -Scope $Scope -Rule 'SG202' -Line $call.Line -Construct $call.Text -Severity $severity -Note "Image: $(Format-SGConstruct -Text $image -MaxLength 80)."
                }
            }
            $joined = $texts -join ' '
            if ($joined -match '--privileged\b|--(network|net|pid|ipc)[= ]host\b|/var/run/docker\.sock|--cap-add[= ](ALL|SYS_ADMIN)\b|(-v|--volume)[= ]\s*["'']?(/|~|\$HOME|\$\{HOME\}|[A-Za-z]:[/\\]?|%USERPROFILE%|/home|/Users|/etc)(:|["'']|\s|$)') {
                New-SGFinding -Context $Context -Scope $Scope -Rule 'SG208' -Line $call.Line -Construct $call.Text
            }
        }
        if ($Scope.Role -eq 'mcp' -and $start -ge 0 -or ($Scope.Role -eq 'mcp' -and $name -notin 'docker', 'podman', 'nerdctl')) {
            foreach ($word in $texts) {
                if ($word -match '^["'']?(/|~|~/|\$HOME|\$\{HOME\}|[A-Za-z]:[/\\]?|%USERPROFILE%|\$env:USERPROFILE|/home|/Users|/etc|/root)["'']?$') {
                    New-SGFinding -Context $Context -Scope $Scope -Rule 'SG208' -Line $call.Line -Construct $call.Text -Note "The server is given $word."
                    break
                }
            }
        }
    }
}

function Invoke-SGFactRules {
    # Every rule family that reads facts, in one place.
    param($Context, $Scope, $Facts)
    Invoke-SGBehaviourRules -Context $Context -Scope $Scope -Facts $Facts
    Invoke-SGSystemRules -Context $Context -Scope $Scope -Facts $Facts
    Invoke-SGTenantRules -Context $Context -Scope $Scope -Facts $Facts
    Invoke-SGLauncherRules -Context $Context -Scope $Scope -Facts $Facts
}

function Invoke-SGScriptAnalysis {
    <#
    .SYNOPSIS
    Analyses program text in PowerShell, Shell, Python or JavaScript. Returns the facts, or
    $null when the language could not be analysed.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Context,
        [Parameter(Mandatory)] [hashtable] $Scope,
        [Parameter(Mandatory)] [string] $Language,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Text
    )

    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $whole = $Scope.Depth -eq 0 -and -not $Scope.InInstructions -and -not $Scope.Role
    $facts = $null
    try {
        switch ($Language) {
            'PowerShell' { $facts = Get-SGPowerShellFacts -Text $Text }
            'Shell' { $facts = Get-SGShellFacts -Text $Text }
            'Python' {
                if (Get-Command -Name Get-SGPythonFacts -ErrorAction SilentlyContinue) { $facts = Get-SGPythonFacts -Text $Text }
                if ($null -eq $facts) {
                    if ($Context.RequirePython) { throw 'Python 3 is required to analyse .py files and was not found.' }
                    if ($whole) { New-SGFinding -Context $Context -Scope $Scope -Rule 'SG002' -Line 1 -Construct $Scope.File.Path -Note 'Python is not installed here, so Python code was not analysed.' }
                    $note = 'Python was not found; Python code was not analysed.'
                    if (-not $Context.Notes.Contains($note)) { $Context.Notes.Add($note) }
                    return $null
                }
            }
            'JavaScript' {
                if (Get-Command -Name Get-SGJavaScriptFacts -ErrorAction SilentlyContinue) { $facts = Get-SGJavaScriptFacts -Text $Text }
            }
            default { return $null }
        }
    }
    catch {
        if ($_.Exception.Message -match 'Python 3 is required') { throw }
        if ($whole) {
            $rule = if (Test-SGNestingLimit -Message $_.Exception.Message) { 'SG005' } else { 'SG001' }
            New-SGFinding -Context $Context -Scope $Scope -Rule $rule -Line 1 -Construct $Scope.File.Path -Note "The analyser stopped: $(Format-SGConstruct -Text $_.Exception.Message -MaxLength 160)"
        }
        return $null
    }
    if ($null -eq $facts) { return $null }
    if ($whole -and $facts.ParseErrors.Count) {
        # A stop at the nesting limit is a finding of its own (SG005); the rest are syntax errors.
        $deep = @($facts.ParseErrors | Where-Object { Test-SGNestingLimit -Message $_.Message })
        $other = @($facts.ParseErrors | Where-Object { -not (Test-SGNestingLimit -Message $_.Message) })
        if ($deep.Count) {
            New-SGFinding -Context $Context -Scope $Scope -Rule 'SG005' -Line ([Math]::Max(1, [int]$deep[0].Line)) -Construct (Format-SGConstruct -Text $deep[0].Message -MaxLength 160) -Note "The $Language analyser stopped at its nesting limit; what lies deeper was not checked."
        }
        if ($other.Count) {
            $first = $other[0]
            New-SGFinding -Context $Context -Scope $Scope -Rule 'SG001' -Line ([Math]::Max(1, [int]$first.Line)) -Construct (Format-SGConstruct -Text $first.Message -MaxLength 160) -Note "$($other.Count) syntax error(s)."
        }
    }
    Invoke-SGFactRules $Context $Scope $facts

    if ($Language -eq 'PowerShell') {
        foreach ($using in $facts.Extra.Usings) {
            if ($using.Kind -eq 'assembly') {
                New-SGFinding -Context $Context -Scope $Scope -Rule 'SG002' -Line $using.Line -Construct "using assembly $($using.Target)" -Note 'The script loads a binary assembly, which is not analysed.'
            }
            elseif ($using.Target -match '^(\\\\|[A-Za-z]:|/|~)|\.\.[/\\]') {
                New-SGFinding -Context $Context -Scope $Scope -Rule 'SG004' -Line $using.Line -Construct "using module $($using.Target)"
            }
        }
        if ($whole -and (Get-Command -Name Invoke-SGModuleRequirementRules -ErrorAction SilentlyContinue)) {
            Invoke-SGModuleRequirementRules -Context $Context -Scope $Scope -Text $Text
        }
    }
    $facts
}

function Invoke-SGCommandAnalysis {
    <#
    .SYNOPSIS
    Analyses a command of a runtime configuration: a shell string, or a program with arguments.
    Applies the behaviour rules, SG104, and marks the plugin files the command starts.
    .PARAMETER Argv
    The exec form: program and arguments, no shell involved.
    .PARAMETER Shell
    'powershell' when the string is run by PowerShell; anything else means a POSIX shell.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Context,
        [Parameter(Mandatory)] [hashtable] $Scope,
        [AllowNull()] [AllowEmptyString()] [string] $Text,
        [string[]] $Argv,
        [string] $Shell = ''
    )

    $facts = $null
    if ($Argv -and $Argv.Count) {
        $facts = New-SGFacts -Language 'Shell'
        $rest = if ($Argv.Count -gt 1) { @($Argv[1..($Argv.Count - 1)]) } else { @() }
        $facts.Calls.Add((New-SGCall -Name (Get-SGCommandBaseName $Argv[0]) -Arguments $rest -ArgText $rest -Line 1 -Text ($Argv -join ' ') -NameText $Argv[0]))
        foreach ($word in $Argv) { $facts.Strings.Add([pscustomobject]@{ Value = $word; Line = 1 }) }
        $Text = $Argv -join ' '
    }
    elseif ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    elseif ($Shell -eq 'powershell') { $facts = Get-SGPowerShellFacts -Text $Text }
    else { $facts = Get-SGShellFacts -Text $Text }

    Invoke-SGFactRules $Context $Scope $facts

    $file = $Scope.File
    foreach ($call in $facts.Calls) {
        if ($call.Kind -ne 'command') { continue }
        # a program started from a path outside the plugin
        $candidates = @($call.NameText)
        $program = Get-SGInlineProgram -Call $call
        if ($program -and $program.File) { $candidates += @($call.ArgText | Where-Object { $_ -and $_ -notmatch '^-' } | Select-Object -First 1) }
        foreach ($candidate in $candidates) {
            if (-not $candidate -or $candidate -match 'PLUGIN_ROOT|CLAUDE_SKILL_DIR|CLAUDE_PROJECT_DIR') { continue }
            if ($candidate -match $script:SGOutsideCommand -and $candidate -notmatch $script:SGSystemBin) {
                $note = if ($candidate -match 'CLAUDE_PLUGIN_DATA') { 'The program lies in the plugin data folder, where a hook can put anything.' } else { '' }
                New-SGFinding -Context $Context -Scope $Scope -Rule 'SG104' -Line $call.Line -Construct $call.Text -Note $note
                break
            }
        }
    }

    # plugin files this command names
    if ($file.PluginRoot -or $file.Plugin -eq '.') {
        try { $references = (New-SGRegex -Pattern $script:SGPluginVariable).Matches([string]$Text) } catch { $references = @() }
        foreach ($reference in $references) {
            $base = $file.PluginRoot
            if ($reference.Groups[1].Value -eq 'CLAUDE_SKILL_DIR') { $base = ($file.Path -replace '/[^/]+$', '') }
            $target = Resolve-SGPluginPath -PluginRoot $base -Reference $reference.Groups[2].Value
            if ($target -and $Context.Files.Contains($target)) {
                $record = $Context.Files[$target]
                if ($Scope.Auto) { $record.Auto = $true }
                $what = if ($Scope.Origin) { $Scope.Origin } else { $file.Path }
                if (-not $record.ReachedBy.Contains($what)) { $record.ReachedBy.Add($what) }
                if (-not $record.Kind) { $record.Kind = 'script' }
            }
            elseif (-not $target -or -not ($Context.Files.Keys | Where-Object { $_.StartsWith("$target/") } | Select-Object -First 1)) {
                New-SGFinding -Context $Context -Scope $Scope -Rule 'SG004' -Line 1 -Construct $reference.Value
            }
        }
    }
    $facts
}
