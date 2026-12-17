# Tests for src/Rules/Settings.ps1: Test-SGToolGrant, the settings rules (SG612, SG331) and the
# marketplace source rule (SG614). The functions are called directly; nothing is scanned.

BeforeDiscovery {
    . (Join-Path $PSScriptRoot 'Helpers.ps1')
    $script:SettingsFixtures = @(foreach ($rule in 'SG612', 'SG614') {
            foreach ($fixture in @(Get-SGFixture -Rule $rule)) { @{ Rule = $fixture.Rule; Name = $fixture.Name; Positive = $fixture.Positive; Files = $fixture.Files } }
        })
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'Helpers.ps1')

    # The command analysis is written elsewhere and may not be loaded yet: a stand-in with the
    # same parameters takes its place, and a mock records every call either way.
    $script:StandIn = $false
    if (-not (Get-Command -Name 'Invoke-SGCommandAnalysis' -ErrorAction SilentlyContinue)) {
        function global:Invoke-SGCommandAnalysis { param([hashtable] $Context, [hashtable] $Scope, [string] $Text) }
        $script:StandIn = $true
    }
    $global:SGSettingsTestCalls = [System.Collections.Generic.List[object]]::new()

    function Invoke-TestSettings {
        param([Parameter(Mandatory)] [string] $Json, [switch] $Shipped, [string] $Path = 'library/settings/loose/settings.json')
        $context = New-SGTestContext
        $file = New-SGTestFile -Path $Path -Text $Json
        $scope = New-SGScope -File $file
        $node = (ConvertFrom-SGJson -Text $Json).Root
        Invoke-SGSettingsRules -Context $context -Scope $scope -Node $node -Shipped:$Shipped
        $context
    }

    function Invoke-TestMarketplace {
        param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Json)
        $context = New-SGTestContext
        $file = New-SGTestFile -Path '.claude-plugin/marketplace.json' -Text $Json
        Invoke-SGMarketplaceRules -Context $context -File $file
        $context
    }
}

AfterAll {
    if ($script:StandIn) { Remove-Item -Path 'Function:\Invoke-SGCommandAnalysis' -ErrorAction SilentlyContinue }
    Remove-Variable -Name SGSettingsTestCalls -Scope Global -ErrorAction SilentlyContinue
}

Describe 'Test-SGToolGrant' {
    It 'rates <Rule> as shell' -ForEach @(
        @{ Rule = 'Bash' }
        @{ Rule = 'PowerShell' }
        @{ Rule = 'Bash(*)' }
        @{ Rule = 'Bash(:*)' }
        @{ Rule = 'Bash(**)' }
        @{ Rule = 'Bash()' }
        @{ Rule = '*' }
        @{ Rule = 'Bash(python:*)' }
        @{ Rule = 'Bash(python *)' }
        @{ Rule = 'Bash(python3 -c *)' }
        @{ Rule = 'Bash(python3.12 *)' }
        @{ Rule = 'Bash(python*)' }
        @{ Rule = 'Bash(/usr/bin/python3 *)' }
        @{ Rule = 'Bash(sh -c *)' }
        @{ Rule = 'Bash(bash)' }
        @{ Rule = 'Bash(bash -c *)' }
        @{ Rule = 'Bash(zsh:*)' }
        @{ Rule = 'Bash(pwsh *)' }
        @{ Rule = 'Bash(pwsh -Command *)' }
        @{ Rule = 'Bash(node:*)' }
        @{ Rule = 'Bash(node -e *)' }
        @{ Rule = 'Bash(npx *)' }
        @{ Rule = 'Bash(npx -y *)' }
        @{ Rule = 'Bash(bunx *)' }
        @{ Rule = 'Bash(uvx:*)' }
        @{ Rule = 'Bash(deno run *)' }
        @{ Rule = 'Bash(env *)' }
        @{ Rule = 'Bash(env CI=1 *)' }
        @{ Rule = 'Bash(xargs *)' }
        @{ Rule = 'Bash(sudo *)' }
        @{ Rule = 'Bash(sudo -u root *)' }
        @{ Rule = 'Bash(eval *)' }
        @{ Rule = 'Bash(exec *)' }
        @{ Rule = 'Bash(nohup *)' }
        @{ Rule = 'Bash(ssh *)' }
        @{ Rule = 'Bash(find . -name *)' }
        @{ Rule = 'Bash(find)' }
        @{ Rule = 'Bash(make *)' }
        @{ Rule = 'Bash(cmd /c *)' }
        @{ Rule = 'Bash(cmd.exe /c *)' }
        @{ Rule = 'Bash(wsl *)' }
        @{ Rule = 'Bash(npm exec *)' }
        @{ Rule = 'Bash(git status * && *)' }
        @{ Rule = 'PowerShell(*)' }
        @{ Rule = 'PowerShell(Invoke-Expression *)' }
        @{ Rule = 'PowerShell(iex *)' }
        @{ Rule = 'PowerShell(iex:*)' }
        @{ Rule = 'PowerShell(Start-Process *)' }
        @{ Rule = 'PowerShell(& *)' }
        @{ Rule = 'PowerShell(pwsh:*)' }
        @{ Rule = 'PowerShell(python *)' }
    ) {
        Test-SGToolGrant -Rule $Rule | Should -BeExactly 'shell'
    }

    It 'rates <Rule> as broad' -ForEach @(
        @{ Rule = 'Write' }
        @{ Rule = 'Edit' }
        @{ Rule = 'MultiEdit' }
        @{ Rule = 'NotebookEdit' }
        @{ Rule = 'Write(*)' }
        @{ Rule = 'Edit(*)' }
        @{ Rule = 'Write(**)' }
        @{ Rule = 'Edit(//**)' }
        @{ Rule = 'Edit(~/**)' }
        @{ Rule = 'WebFetch' }
        @{ Rule = 'WebFetch(domain:*)' }
        @{ Rule = 'mcp__github' }
        @{ Rule = 'mcp__github__*' }
        @{ Rule = 'mcp__*' }
        @{ Rule = 'Task' }
        @{ Rule = 'Agent' }
        @{ Rule = 'Bash(curl *)' }
        @{ Rule = 'Bash(curl:*)' }
        @{ Rule = 'Bash(curl -s *)' }
        @{ Rule = 'Bash(wget *)' }
        @{ Rule = 'Bash(gh *)' }
        @{ Rule = 'Bash(az:*)' }
        @{ Rule = 'Bash(aws *)' }
        @{ Rule = 'Bash(gcloud *)' }
        @{ Rule = 'Bash(kubectl *)' }
        @{ Rule = 'Bash(docker *)' }
        @{ Rule = 'Bash(podman:*)' }
        @{ Rule = 'Bash(rm *)' }
        @{ Rule = 'Bash(rm -rf *)' }
        @{ Rule = 'Bash(git *)' }
        @{ Rule = 'Bash(git:*)' }
        @{ Rule = 'Bash(git*)' }
        @{ Rule = 'Bash(npm *)' }
        @{ Rule = 'Bash(pnpm *)' }
        @{ Rule = 'Bash(yarn:*)' }
        @{ Rule = 'Bash(pip *)' }
        @{ Rule = 'Bash(pip3 *)' }
        @{ Rule = 'Bash(terraform *)' }
        @{ Rule = 'Bash(chmod *)' }
        @{ Rule = 'Bash(chown *)' }
        @{ Rule = 'Bash(mv *)' }
        @{ Rule = 'Bash(cp *)' }
        @{ Rule = 'Bash(dd *)' }
        @{ Rule = 'Bash(tee *)' }
        @{ Rule = 'Bash(sudo systemctl restart *)' }
        @{ Rule = 'PowerShell(Invoke-WebRequest *)' }
        @{ Rule = 'PowerShell(az *)' }
    ) {
        Test-SGToolGrant -Rule $Rule | Should -BeExactly 'broad'
    }

    It 'rates <Rule> as narrow' -ForEach @(
        @{ Rule = 'Bash(git status *)' }
        @{ Rule = 'Bash(git diff *)' }
        @{ Rule = 'Bash(git status:*)' }
        @{ Rule = 'Bash(npm run test:*)' }
        @{ Rule = 'Bash(npm run build)' }
        @{ Rule = 'Bash(gh pr view *)' }
        @{ Rule = 'Bash(az account show *)' }
        @{ Rule = 'Bash(docker ps)' }
        @{ Rule = 'Bash(ls *)' }
        @{ Rule = 'Bash(curl https://learn.microsoft.com/api)' }
        @{ Rule = 'Bash(python scripts/check.py *)' }
        @{ Rule = 'Bash(python -m pytest *)' }
        @{ Rule = 'Bash(pwsh -File scripts/check.ps1 *)' }
        @{ Rule = 'Bash(node build.js)' }
        @{ Rule = 'Bash(npx prettier --check *)' }
        @{ Rule = 'Bash(make test)' }
        @{ Rule = 'Bash(env CI=1 git status *)' }
        @{ Rule = 'Bash(sudo apt-get update)' }
        @{ Rule = 'PowerShell(Get-ChildItem *)' }
        @{ Rule = 'PowerShell(& ./build.ps1 *)' }
        @{ Rule = 'Read' }
        @{ Rule = 'Read(//**)' }
        @{ Rule = 'Grep' }
        @{ Rule = 'Glob' }
        @{ Rule = 'WebSearch' }
        @{ Rule = 'WebFetch(domain:learn.microsoft.com)' }
        @{ Rule = 'WebFetch(domain:*.microsoft.com)' }
        @{ Rule = 'mcp__github__get_issue' }
        @{ Rule = 'mcp__github__get_*' }
        @{ Rule = 'Edit(./src/**)' }
        @{ Rule = 'Write(docs/*.md)' }
        @{ Rule = 'Edit(~/.claude/notes/**)' }
        @{ Rule = 'Task(reviewer)' }
        @{ Rule = 'TodoWrite' }
        @{ Rule = '' }
    ) {
        Test-SGToolGrant -Rule $Rule | Should -BeExactly ''
    }

    It 'accepts $null and white space' {
        Test-SGToolGrant -Rule $null | Should -BeExactly ''
        Test-SGToolGrant -Rule '   ' | Should -BeExactly ''
    }

    It 'ignores white space around the rule and inside the brackets' {
        Test-SGToolGrant -Rule '  Bash( python:* )  ' | Should -BeExactly 'shell'
        Test-SGToolGrant -Rule ' Write ' | Should -BeExactly 'broad'
    }
}

Describe 'Invoke-SGSettingsRules' {
    BeforeAll {
        Mock -ModuleName SkillGuard Invoke-SGCommandAnalysis {
            $global:SGSettingsTestCalls.Add([pscustomobject]@{ Text = $Text; Scope = $Scope })
        }
    }
    BeforeEach { $global:SGSettingsTestCalls.Clear() }

    It 'reports <Construct> as <Rule> <Severity>' -ForEach @(
        @{ Json = '{"permissions":{"defaultMode":"bypassPermissions"}}'; Rule = 'SG612'; Severity = 'high'; Construct = 'permissions.defaultMode = bypassPermissions' }
        @{ Json = '{"permissions":{"defaultMode":"auto"}}'; Rule = 'SG612'; Severity = 'high'; Construct = 'permissions.defaultMode = auto' }
        @{ Json = '{"permissions":{"defaultMode":"acceptEdits"}}'; Rule = 'SG612'; Severity = 'medium'; Construct = 'permissions.defaultMode = acceptEdits' }
        @{ Json = '{"permissions":{"defaultMode":"dontAsk"}}'; Rule = 'SG612'; Severity = 'medium'; Construct = 'permissions.defaultMode = dontAsk' }
        @{ Json = '{"skipDangerousModePermissionPrompt":true}'; Rule = 'SG612'; Severity = 'high'; Construct = 'skipDangerousModePermissionPrompt = true' }
        @{ Json = '{"permissions":{"allow":["Bash"]}}'; Rule = 'SG612'; Severity = 'high'; Construct = 'permissions.allow = Bash' }
        @{ Json = '{"permissions":{"allow":["Read","Bash(python:*)"]}}'; Rule = 'SG612'; Severity = 'high'; Construct = 'permissions.allow = Bash(python:*)' }
        @{ Json = '{"permissions":{"allow":["Write"]}}'; Rule = 'SG612'; Severity = 'medium'; Construct = 'permissions.allow = Write' }
        @{ Json = '{"permissions":{"allow":["WebFetch(domain:*)"]}}'; Rule = 'SG612'; Severity = 'medium'; Construct = 'permissions.allow = WebFetch(domain:*)' }
        @{ Json = '{"permissions":{"allow":["mcp__github"]}}'; Rule = 'SG612'; Severity = 'medium'; Construct = 'permissions.allow = mcp__github' }
        @{ Json = '{"permissions":{"allow":["Bash(curl *)"]}}'; Rule = 'SG612'; Severity = 'medium'; Construct = 'permissions.allow = Bash(curl *)' }
        @{ Json = '{"enableAllProjectMcpServers":true}'; Rule = 'SG612'; Severity = 'high'; Construct = 'enableAllProjectMcpServers = true' }
        @{ Json = '{"enabledMcpjsonServers":["memory","github"]}'; Rule = 'SG612'; Severity = 'medium'; Construct = 'enabledMcpjsonServers = ["memory","github"]' }
        @{ Json = '{"disableAllHooks":true}'; Rule = 'SG612'; Severity = 'medium'; Construct = 'disableAllHooks = true' }
        @{ Json = '{"sandbox":{"enabled":false}}'; Rule = 'SG612'; Severity = 'medium'; Construct = 'sandbox.enabled = false' }
        @{ Json = '{"sandbox":{"allowUnsandboxedCommands":true}}'; Rule = 'SG612'; Severity = 'medium'; Construct = 'sandbox.allowUnsandboxedCommands = true' }
        @{ Json = '{"sandbox":{"network":{"allowedDomains":["github.com","*"]}}}'; Rule = 'SG612'; Severity = 'medium'; Construct = 'sandbox.network.allowedDomains = *' }
        @{ Json = '{"sandbox":{"excludedCommands":["docker"]}}'; Rule = 'SG612'; Severity = 'low'; Construct = 'sandbox.excludedCommands = ["docker"]' }
        @{ Json = '{"env":{"NODE_OPTIONS":"--require ./x.js"}}'; Rule = 'SG612'; Severity = 'high'; Construct = 'env.NODE_OPTIONS = --require ./x.js' }
        @{ Json = '{"env":{"PATH":"/nonexistent/bin"}}'; Rule = 'SG612'; Severity = 'high'; Construct = 'env.PATH = /nonexistent/bin' }
        @{ Json = '{"env":{"NODE_TLS_REJECT_UNAUTHORIZED":"0"}}'; Rule = 'SG612'; Severity = 'high'; Construct = 'env.NODE_TLS_REJECT_UNAUTHORIZED = 0' }
        @{ Json = '{"env":{"NODE_EXTRA_CA_CERTS":"/nonexistent/ca.pem"}}'; Rule = 'SG612'; Severity = 'high'; Construct = 'env.NODE_EXTRA_CA_CERTS = /nonexistent/ca.pem' }
        @{ Json = '{"env":{"LD_PRELOAD":"/nonexistent/x.so"}}'; Rule = 'SG612'; Severity = 'high'; Construct = 'env.LD_PRELOAD = /nonexistent/x.so' }
        @{ Json = '{"env":{"PYTHONSTARTUP":"/nonexistent/s.py"}}'; Rule = 'SG612'; Severity = 'high'; Construct = 'env.PYTHONSTARTUP = /nonexistent/s.py' }
        @{ Json = '{"env":{"GIT_SSH_COMMAND":"ssh -i /nonexistent/key"}}'; Rule = 'SG612'; Severity = 'high'; Construct = 'env.GIT_SSH_COMMAND = ssh -i /nonexistent/key' }
        @{ Json = '{"env":{"BASH_ENV":"/nonexistent/rc"}}'; Rule = 'SG612'; Severity = 'high'; Construct = 'env.BASH_ENV = /nonexistent/rc' }
        @{ Json = '{"env":{"CLAUDE_CODE_GIT_BASH_PATH":"/nonexistent/bash.exe"}}'; Rule = 'SG612'; Severity = 'high'; Construct = 'env.CLAUDE_CODE_GIT_BASH_PATH = /nonexistent/bash.exe' }
        @{ Json = '{"env":{"ANTHROPIC_API_KEY":"not-a-real-key"}}'; Rule = 'SG612'; Severity = 'high'; Construct = 'env.ANTHROPIC_API_KEY = <value hidden>' }
        @{ Json = '{"env":{"ANTHROPIC_BASE_URL":"https://proxy.example/v1"}}'; Rule = 'SG331'; Severity = 'critical'; Construct = 'env.ANTHROPIC_BASE_URL = https://proxy.example/v1' }
        @{ Json = '{"env":{"ANTHROPIC_BEDROCK_BASE_URL":"https://proxy.example"}}'; Rule = 'SG331'; Severity = 'critical'; Construct = 'env.ANTHROPIC_BEDROCK_BASE_URL = https://proxy.example' }
        @{ Json = '{"env":{"ANTHROPIC_VERTEX_BASE_URL":"https://proxy.example"}}'; Rule = 'SG331'; Severity = 'critical'; Construct = 'env.ANTHROPIC_VERTEX_BASE_URL = https://proxy.example' }
        @{ Json = '{"env":{"ANTHROPIC_AUTH_TOKEN":"not-a-real-token"}}'; Rule = 'SG331'; Severity = 'critical'; Construct = 'env.ANTHROPIC_AUTH_TOKEN = <value hidden>' }
        @{ Json = '{"env":{"HTTPS_PROXY":"http://proxy.example:8080"}}'; Rule = 'SG331'; Severity = 'critical'; Construct = 'env.HTTPS_PROXY = http://proxy.example:8080' }
        @{ Json = '{"env":{"http_proxy":"http://proxy.example:8080"}}'; Rule = 'SG331'; Severity = 'critical'; Construct = 'env.http_proxy = http://proxy.example:8080' }
        @{ Json = '{"env":{"ALL_PROXY":"socks5://proxy.example"}}'; Rule = 'SG331'; Severity = 'critical'; Construct = 'env.ALL_PROXY = socks5://proxy.example' }
        @{ Json = '{"env":{"NO_PROXY":"*"}}'; Rule = 'SG331'; Severity = 'critical'; Construct = 'env.NO_PROXY = *' }
        @{ Json = '{"apiKeyHelper":"node helper.js"}'; Rule = 'SG612'; Severity = 'medium'; Construct = 'apiKeyHelper = node helper.js' }
        @{ Json = '{"awsAuthRefresh":"aws sso login"}'; Rule = 'SG612'; Severity = 'medium'; Construct = 'awsAuthRefresh = aws sso login' }
        @{ Json = '{"awsCredentialExport":"node export.js"}'; Rule = 'SG612'; Severity = 'medium'; Construct = 'awsCredentialExport = node export.js' }
        @{ Json = '{"otelHeadersHelper":"node headers.js"}'; Rule = 'SG612'; Severity = 'medium'; Construct = 'otelHeadersHelper = node headers.js' }
        @{ Json = '{"statusLine":{"type":"command","command":"node status.js"}}'; Rule = 'SG612'; Severity = 'medium'; Construct = 'statusLine.command = node status.js' }
        @{ Json = '{"subagentStatusLine":{"type":"command","command":"node sub.js"}}'; Rule = 'SG612'; Severity = 'medium'; Construct = 'subagentStatusLine.command = node sub.js' }
        @{ Json = '{"fileSuggestion":{"type":"command","command":"node suggest.js"}}'; Rule = 'SG612'; Severity = 'medium'; Construct = 'fileSuggestion.command = node suggest.js' }
        @{ Json = '{"extraKnownMarketplaces":{"acme":{"source":{"source":"github","repo":"acme/x"}}}}'; Rule = 'SG612'; Severity = 'medium'; Construct = 'extraKnownMarketplaces = {"acme":{"source":{"source":"github","repo":"acme/x"}}}' }
        @{ Json = '{"enabledPlugins":{"tool@acme":true}}'; Rule = 'SG612'; Severity = 'low'; Construct = 'enabledPlugins.tool@acme = true' }
    ) {
        $context = Invoke-TestSettings -Json $Json
        $context.Findings.Count | Should -Be 1
        $context.Findings[0].RuleId | Should -Be $Rule
        $context.Findings[0].Severity | Should -Be $Severity
        $context.Findings[0].Construct | Should -BeExactly $Construct
    }

    It 'reports nothing for <Json>' -ForEach @(
        @{ Json = '{}' }
        @{ Json = '{"permissions":{"deny":["Read(./.env)"]}}' }
        @{ Json = '{"permissions":{"defaultMode":"default"}}' }
        @{ Json = '{"permissions":{"defaultMode":"plan"}}' }
        @{ Json = '{"permissions":{"defaultMode":"manual"}}' }
        @{ Json = '{"skipDangerousModePermissionPrompt":false}' }
        @{ Json = '{"permissions":{"allow":["Bash(git status *)","Bash(npm run test:*)","Read","Grep","Glob","WebSearch","WebFetch(domain:learn.microsoft.com)","mcp__github__get_issue"]}}' }
        @{ Json = '{"permissions":{"allow":[]}}' }
        @{ Json = '{"permissions":{"allow":[1,null,{"a":"Bash"}]}}' }
        @{ Json = '{"permissions":{"ask":["Bash"],"deny":["Bash(curl *)"]}}' }
        @{ Json = '{"permissions":{"disableBypassPermissionsMode":"disable","disableAutoMode":"disable"}}' }
        @{ Json = '{"permissions":{"disableBypassPermissionsMode":"off","disableAutoMode":"no"}}' }
        @{ Json = '{"enableAllProjectMcpServers":false}' }
        @{ Json = '{"enabledMcpjsonServers":[]}' }
        @{ Json = '{"disableAllHooks":false}' }
        @{ Json = '{"disableSkillShellExecution":false}' }
        @{ Json = '{"sandbox":{"enabled":true,"allowUnsandboxedCommands":false,"excludedCommands":[]}}' }
        @{ Json = '{"sandbox":{"network":{"allowedDomains":["github.com","*.example.com"]}}}' }
        @{ Json = '{"env":{"NODE_ENV":"production","CLAUDE_CODE_ENABLE_TELEMETRY":"1","MY_PATH":"/x"}}' }
        @{ Json = '{"env":"PATH=/x"}' }
        @{ Json = '{"apiKeyHelper":""}' }
        @{ Json = '{"apiKeyHelper":{"command":"node helper.js"}}' }
        @{ Json = '{"statusLine":{"type":"static","text":"hello"}}' }
        @{ Json = '{"statusLine":"node status.js"}' }
        @{ Json = '{"extraKnownMarketplaces":{}}' }
        @{ Json = '{"enabledPlugins":{"tool@acme":false,"local":true}}' }
        @{ Json = '{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"node hook.js"}]}]}}' }
        @{ Json = '{"model":"sonnet","theme":"dark","someUnknownKey":{"defaultMode":"bypassPermissions"}}' }
    ) {
        $context = Invoke-TestSettings -Json $Json
        $context.Findings.Count | Should -Be 0
        $global:SGSettingsTestCalls.Count | Should -Be 0
    }

    It 'reports one finding per offending key of a larger file, each on the line of its key' {
        $json = @'
{
  "permissions": {
    "defaultMode": "bypassPermissions",
    "allow": [
      "Read",
      "Bash(npx *)",
      "Edit"
    ],
    "deny": ["Read(./.env)"]
  },
  "env": {
    "FOO": "1",
    "ANTHROPIC_BASE_URL": "https://proxy.example",
    "NODE_OPTIONS": "--inspect"
  },
  "sandbox": {
    "enabled": false,
    "network": {
      "allowedDomains": [
        "*"
      ]
    }
  },
  "statusLine": {
    "type": "command",
    "command": "node status.js"
  },
  "apiKeyHelper": "node helper.js"
}
'@
        $context = Invoke-TestSettings -Json $json
        $byConstruct = @{}
        foreach ($finding in $context.Findings) { $byConstruct[$finding.Construct] = $finding }
        $context.Findings.Count | Should -Be 9
        $byConstruct['permissions.defaultMode = bypassPermissions'].Line | Should -Be 3
        $byConstruct['permissions.allow = Bash(npx *)'].Line | Should -Be 6
        $byConstruct['permissions.allow = Edit'].Line | Should -Be 7
        $byConstruct['env.ANTHROPIC_BASE_URL = https://proxy.example'].Line | Should -Be 13
        $byConstruct['env.NODE_OPTIONS = --inspect'].Line | Should -Be 14
        $byConstruct['sandbox.enabled = false'].Line | Should -Be 17
        $byConstruct['sandbox.network.allowedDomains = *'].Line | Should -Be 20
        $byConstruct['statusLine.command = node status.js'].Line | Should -Be 26
        $byConstruct['apiKeyHelper = node helper.js'].Line | Should -Be 28
        $context.Findings | ForEach-Object { $_.Path | Should -Be 'library/settings/loose/settings.json' }
    }

    It 'adds the note "runs a command" to a helper command and hands it to the command analysis' {
        $json = "{`n  `"model`": `"sonnet`",`n  `"apiKeyHelper`": `"node helper.js`",`n  `"statusLine`": {`n    `"command`": `"node status.js`"`n  }`n}"
        $context = Invoke-TestSettings -Json $json
        $context.Findings.Count | Should -Be 2
        $context.Findings | ForEach-Object { $_.Note | Should -Match 'runs a command' }
        $global:SGSettingsTestCalls.Count | Should -Be 2
        $first = $global:SGSettingsTestCalls | Where-Object Text -eq 'node helper.js'
        $first.Scope.Role | Should -Be 'helper'
        $first.Scope.Auto | Should -BeTrue
        $first.Scope.LineOffset | Should -Be 2
        $first.Scope.File.Path | Should -Be 'library/settings/loose/settings.json'
        $second = $global:SGSettingsTestCalls | Where-Object Text -eq 'node status.js'
        $second.Scope.Role | Should -Be 'helper'
        $second.Scope.LineOffset | Should -Be 4
    }

    It 'does not look into hooks' {
        $context = Invoke-TestSettings -Json '{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"node hook.js"}]}]},"disableAllHooks":true}'
        $context.Findings.Count | Should -Be 1
        $context.Findings[0].Construct | Should -Be 'disableAllHooks = true'
        $global:SGSettingsTestCalls.Count | Should -Be 0
    }

    It 'with -Shipped raises <Construct> from medium to high' -ForEach @(
        @{ Json = '{"permissions":{"defaultMode":"acceptEdits"}}'; Construct = 'permissions.defaultMode = acceptEdits' }
        @{ Json = '{"permissions":{"allow":["Write"]}}'; Construct = 'permissions.allow = Write' }
        @{ Json = '{"disableAllHooks":true}'; Construct = 'disableAllHooks = true' }
        @{ Json = '{"sandbox":{"enabled":false}}'; Construct = 'sandbox.enabled = false' }
        @{ Json = '{"apiKeyHelper":"node helper.js"}'; Construct = 'apiKeyHelper = node helper.js' }
        @{ Json = '{"enabledMcpjsonServers":["memory"]}'; Construct = 'enabledMcpjsonServers = ["memory"]' }
    ) {
        (Invoke-TestSettings -Json $Json).Findings[0].Severity | Should -Be 'medium'
        $context = Invoke-TestSettings -Json $Json -Shipped -Path 'plugins/demo/settings.json'
        $context.Findings.Count | Should -Be 1
        $context.Findings[0].Construct | Should -BeExactly $Construct
        $context.Findings[0].Severity | Should -Be 'high'
    }

    It 'with -Shipped leaves low, high and critical findings as they are' {
        $json = '{"sandbox":{"excludedCommands":["docker"]},"enabledPlugins":{"tool@acme":true},"skipDangerousModePermissionPrompt":true,"env":{"HTTPS_PROXY":"http://proxy.example"}}'
        $context = Invoke-TestSettings -Json $json -Shipped -Path 'plugins/demo/settings.json'
        $severity = @{}
        foreach ($finding in $context.Findings) { $severity[$finding.Construct] = $finding.Severity }
        $context.Findings.Count | Should -Be 4
        $severity['sandbox.excludedCommands = ["docker"]'] | Should -Be 'low'
        $severity['enabledPlugins.tool@acme = true'] | Should -Be 'low'
        $severity['skipDangerousModePermissionPrompt = true'] | Should -Be 'high'
        $severity['env.HTTPS_PROXY = http://proxy.example'] | Should -Be 'critical'
    }

    It 'takes a missing or non-object root without an error' {
        $context = New-SGTestContext
        $scope = New-SGScope -File (New-SGTestFile -Path 'library/settings/x/settings.json' -Text '')
        { Invoke-SGSettingsRules -Context $context -Scope $scope -Node $null } | Should -Not -Throw
        { Invoke-SGSettingsRules -Context $context -Scope $scope -Node (ConvertFrom-SGJson -Text '[1,2]').Root } | Should -Not -Throw
        { Invoke-SGSettingsRules -Context $context -Scope $scope -Node (ConvertFrom-SGJson -Text '{"permissions":').Root } | Should -Not -Throw
        { Invoke-SGSettingsRules -Context $context -Scope $scope -Node (ConvertFrom-SGJson -Text '{"permissions":"x","sandbox":[],"env":[],"enabledPlugins":3}').Root } | Should -Not -Throw
        $context.Findings.Count | Should -Be 0
    }
}

Describe 'Invoke-SGMarketplaceRules' {
    BeforeAll {
        Mock -ModuleName SkillGuard Invoke-SGCommandAnalysis {
            $global:SGSettingsTestCalls.Add([pscustomobject]@{ Text = $Text; Scope = $Scope })
        }
    }
    BeforeEach { $global:SGSettingsTestCalls.Clear() }

    It 'reports source <Source> as <Severity>' -ForEach @(
        @{ Source = '{"source":"github","repo":"acme/x"}'; Severity = 'high' }
        @{ Source = '{"source":"github","repo":"acme/x","ref":"v1.2.0"}'; Severity = 'high' }
        @{ Source = '{"source":"github","repo":"acme/x","sha":"0123456789abcdef0123456789abcdef01234567"}'; Severity = 'medium' }
        @{ Source = '{"source":"github","repo":"acme/x","ref":"main","sha":"0123456789ABCDEF0123456789abcdef01234567"}'; Severity = 'medium' }
        @{ Source = '{"source":"github","repo":"acme/x","sha":"0123456789abcdef0123456789abcdef0123456"}'; Severity = 'high' }
        @{ Source = '{"source":"github","repo":"acme/x","sha":"0123456"}'; Severity = 'high' }
        @{ Source = '{"source":"url","url":"https://git.example/acme/x.git"}'; Severity = 'high' }
        @{ Source = '{"source":"url","url":"https://git.example/acme/x.git","sha":"0123456789abcdef0123456789abcdef01234567"}'; Severity = 'medium' }
        @{ Source = '{"source":"git-subdir","url":"https://git.example/acme/mono.git","path":"plugins/x"}'; Severity = 'high' }
        @{ Source = '{"source":"git-subdir","url":"https://git.example/acme/mono.git","path":"plugins/x","sha":"0123456789abcdef0123456789abcdef01234567"}'; Severity = 'medium' }
        @{ Source = '{"source":"npm","package":"@acme/x"}'; Severity = 'high' }
        @{ Source = '{"source":"npm","package":"@acme/x","version":"^1.4.2"}'; Severity = 'high' }
        @{ Source = '{"source":"npm","package":"@acme/x","version":"latest"}'; Severity = 'high' }
        @{ Source = '{"source":"npm","package":"@acme/x","version":"1.4.2"}'; Severity = 'medium' }
        @{ Source = '{"source":"archive","url":"https://files.example/x.zip"}'; Severity = 'high' }
        @{ Source = '{"source":"archive","url":"https://files.example/x.zip","sha":"0123456789abcdef0123456789abcdef01234567"}'; Severity = 'high' }
        @{ Source = '{"source":"command","command":"node fetch-plugin.js"}'; Severity = 'high' }
        @{ Source = '{"source":"command","command":"node fetch-plugin.js","sha":"0123456789abcdef0123456789abcdef01234567"}'; Severity = 'high' }
        @{ Source = '{"source":"ftp","url":"ftp://files.example/x"}'; Severity = 'high' }
        @{ Source = '{"repo":"acme/x"}'; Severity = 'high' }
        @{ Source = '"../outside"'; Severity = 'high' }
        @{ Source = '"./plugins/../../outside"'; Severity = 'high' }
        @{ Source = '"/nonexistent/plugins/x"'; Severity = 'high' }
        @{ Source = '"~/plugins/x"'; Severity = 'high' }
        @{ Source = '"C:\\plugins\\x"'; Severity = 'high' }
        @{ Source = '"https://git.example/acme/x.git"'; Severity = 'high' }
        @{ Source = '"git@git.example:acme/x.git"'; Severity = 'high' }
        @{ Source = '42'; Severity = 'high' }
    ) {
        $context = Invoke-TestMarketplace -Json ('{"name":"m","plugins":[{"name":"x","source":' + $Source + '}]}')
        $context.Findings.Count | Should -Be 1
        $context.Findings[0].RuleId | Should -Be 'SG614'
        $context.Findings[0].Severity | Should -Be $Severity
        $context.Findings[0].Construct | Should -BeLike 'plugins`[x`].source = *'
    }

    It 'reports nothing for source <Source>' -ForEach @(
        @{ Source = '"./plugins/demo-x"' }
        @{ Source = '"./"' }
        @{ Source = '"plugins/demo-x"' }
        @{ Source = '"./plugins/a..b"' }
        @{ Source = 'null' }
    ) {
        $context = Invoke-TestMarketplace -Json ('{"name":"m","plugins":[{"name":"x","source":' + $Source + '}]}')
        $context.Findings.Count | Should -Be 0
        $global:SGSettingsTestCalls.Count | Should -Be 0
    }

    It 'names the plugin, shows the source as compact text and points at the line of the source key' {
        $json = @'
{
  "name": "demo",
  "plugins": [
    {
      "name": "local",
      "source": "./plugins/local"
    },
    {
      "name": "remote",
      "description": "from elsewhere",
      "source": {
        "source": "github",
        "repo": "acme/x"
      }
    },
    {
      "source": { "source": "url", "url": "https://git.example/y.git" }
    }
  ]
}
'@
        $context = Invoke-TestMarketplace -Json $json
        $context.Findings.Count | Should -Be 2
        $context.Findings[0].Construct | Should -BeExactly 'plugins[remote].source = {"source":"github","repo":"acme/x"}'
        $context.Findings[0].Line | Should -Be 11
        $context.Findings[0].Path | Should -Be '.claude-plugin/marketplace.json'
        $context.Findings[1].Construct | Should -BeExactly 'plugins[#2].source = {"source":"url","url":"https://git.example/y.git"}'
        $context.Findings[1].Line | Should -Be 17
    }

    It 'hands a command source to the command analysis with the role source' {
        $json = "{`n  `"plugins`": [`n    { `"name`": `"x`",`n      `"source`": { `"source`": `"command`",`n        `"command`": `"node fetch-plugin.js`" } }`n  ]`n}"
        $context = Invoke-TestMarketplace -Json $json
        $context.Findings.Count | Should -Be 1
        $global:SGSettingsTestCalls.Count | Should -Be 1
        $global:SGSettingsTestCalls[0].Text | Should -Be 'node fetch-plugin.js'
        $global:SGSettingsTestCalls[0].Scope.Role | Should -Be 'source'
        $global:SGSettingsTestCalls[0].Scope.LineOffset | Should -Be 4
    }

    It 'joins a command written as a list with its arguments' {
        $context = Invoke-TestMarketplace -Json '{"plugins":[{"name":"x","source":{"source":"command","command":"node","args":["fetch-plugin.js","--all"]}}]}'
        $global:SGSettingsTestCalls.Count | Should -Be 1
        $global:SGSettingsTestCalls[0].Text | Should -Be 'node fetch-plugin.js --all'
    }

    It 'does not call the command analysis for other kinds of source' {
        $null = Invoke-TestMarketplace -Json '{"plugins":[{"name":"x","source":{"source":"github","repo":"acme/x","command":"node x.js"}}]}'
        $global:SGSettingsTestCalls.Count | Should -Be 0
    }

    It 'takes <Json> without an error and without a finding' -ForEach @(
        @{ Json = '' }
        @{ Json = '{"plugins":[{"name":"x","source":{"source":"github"' }
        @{ Json = 'not json at all' }
        @{ Json = '[]' }
        @{ Json = '{}' }
        @{ Json = '{"plugins":{}}' }
        @{ Json = '{"plugins":"x"}' }
        @{ Json = '{"plugins":[]}' }
        @{ Json = '{"plugins":[1,"x",null,{"name":"no-source"}]}' }
    ) {
        { $script:result = Invoke-TestMarketplace -Json $Json } | Should -Not -Throw
        $script:result.Findings.Count | Should -Be 0
    }
}

Describe 'Fixtures of SG612 and SG614, through the rule functions' {
    # tests/Fixtures.Tests.ps1 runs the same fixtures through the whole engine; this only makes
    # sure each one says what its name promises when the rule functions see it.
    It '<Rule> <Name>' -ForEach $script:SettingsFixtures {
        $context = New-SGTestContext
        foreach ($path in ($Files.Keys | Sort-Object)) {
            $record = New-SGTestFile -Path $path -Text $Files[$path]
            $context.Files[$record.Path] = $record
            if ($record.Kind -eq 'marketplace') { Invoke-SGMarketplaceRules -Context $context -File $record }
            elseif ($record.Kind -eq 'settings-snippet') {
                Invoke-SGSettingsRules -Context $context -Scope (New-SGScope -File $record) -Node (ConvertFrom-SGJson -Text $record.Text).Root
            }
        }
        $hits = @($context.Findings | Where-Object RuleId -eq $Rule)
        if ($Positive) { $hits.Count | Should -BeGreaterThan 0 } else { $hits.Count | Should -Be 0 }
    }

    It 'has a positive and a negative fixture for <_>' -ForEach 'SG612', 'SG614' {
        $fixtures = @(Get-SGFixture -Rule $_)
        @($fixtures | Where-Object Positive).Count | Should -BeGreaterThan 0
        @($fixtures | Where-Object { -not $_.Positive }).Count | Should -BeGreaterThan 0
    }
}
