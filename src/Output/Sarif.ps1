# SARIF 2.1.0 for GitHub code scanning.

$script:SGSarifLevel = @{ critical = 'error'; high = 'error'; medium = 'warning'; low = 'note' }
# GitHub reads security-severity as a CVSS-like score: 9.0+ critical, 7.0+ high, 4.0+ medium, else low.
$script:SGSarifScore = @{ critical = '9.5'; high = '8.0'; medium = '5.5'; low = '2.0' }

function ConvertTo-SGSarifText {
    <#
    .SYNOPSIS
    Text for a SARIF message: one line, nothing invisible, and "[", "]" and "\" escaped,
    because a plain-text SARIF message may hold links written as [text](target).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Text)
    (ConvertTo-SGPlainText -Text $Text).Trim().Replace('\', '\\').Replace('[', '\[').Replace(']', '\]')
}

function New-SGSarifRule {
    <#
    .SYNOPSIS
    The SARIF description of one rule.
    #>
    [CmdletBinding()]
    param([string] $Id, [string] $Name, [string] $Severity, [string] $Why, [string] $Fix)

    $level = ([string]$Severity).ToLowerInvariant()
    if (-not $script:SGSarifLevel.ContainsKey($level)) { $level = 'medium' }
    $whyText = (ConvertTo-SGPlainText -Text $Why).Trim()
    $fixText = (ConvertTo-SGPlainText -Text $Fix).Trim()
    if (-not $whyText) { $whyText = $Id }
    $help = if ($fixText) { "$whyText`n`nFix: $fixText" } else { $whyText }
    $markdown = ConvertTo-SGMarkdownText -Text $whyText
    if ($fixText) { $markdown += "`n`n**Fix:** " + (ConvertTo-SGMarkdownText -Text $fixText) }
    [ordered]@{
        id                   = $Id
        name                 = (ConvertTo-SGPlainText -Text $Name).Trim()
        shortDescription     = [ordered]@{ text = $whyText }
        fullDescription      = [ordered]@{ text = ("$whyText $fixText").Trim() }
        help                 = [ordered]@{ text = $help; markdown = $markdown }
        defaultConfiguration = [ordered]@{ level = $script:SGSarifLevel[$level] }
        properties           = [ordered]@{
            'security-severity' = $script:SGSarifScore[$level]
            tags                = [string[]]@('security')
        }
    }
}

function ConvertTo-SGSarif {
    <#
    .SYNOPSIS
    The scan result as SARIF 2.1.0 JSON text: one run, every rule of the registry, one result
    per finding. Suppressed findings are included and carry a suppression.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [object] $Result)

    $rules = [System.Collections.Generic.List[object]]::new()
    $ruleIndex = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::Ordinal)
    foreach ($rule in Get-SGRule) {
        $ruleIndex[$rule.Id] = $rules.Count
        $rules.Add((New-SGSarifRule -Id $rule.Id -Name $rule.Name -Severity $rule.Severity -Why $rule.Why -Fix $rule.Fix))
    }

    $results = [System.Collections.Generic.List[object]]::new()
    foreach ($finding in @(Get-SGOrderedFinding -Finding @($Result.Findings))) {
        $id = (ConvertTo-SGPlainText -Text ([string]$finding.RuleId)).Trim()
        if (-not $id) { $id = 'SG000' }
        if (-not $ruleIndex.ContainsKey($id)) {
            # A finding of a rule the registry does not know still needs a rule to point to.
            $ruleIndex[$id] = $rules.Count
            $rules.Add((New-SGSarifRule -Id $id -Name ([string]$finding.Name) -Severity ([string]$finding.Severity) -Why ([string]$finding.Why) -Fix ([string]$finding.Fix)))
        }
        $severity = ([string]$finding.Severity).ToLowerInvariant()
        $level = if ($script:SGSarifLevel.ContainsKey($severity)) { $script:SGSarifLevel[$severity] } else { 'warning' }

        $message = [System.Collections.Generic.List[string]]::new()
        foreach ($text in (ConvertTo-SGSarifText -Text ([string]$finding.Why)), (ConvertTo-SGSarifText -Text ([string]$finding.Note))) {
            if ($text) { $message.Add($text) }
        }
        $fix = ConvertTo-SGSarifText -Text ([string]$finding.Fix)
        if ($fix) { $message.Add("Fix: $fix") }
        if ($message.Count -eq 0) { $message.Add($id) }

        $region = [ordered]@{ startLine = Get-SGLineNumber -Value $finding.Line }
        $column = $finding.Column -as [int]
        if ($column -gt 0) { $region.startColumn = $column }
        $snippet = ConvertTo-SGPlainText -Text ([string]$finding.Construct)
        if ($snippet) { $region.snippet = [ordered]@{ text = $snippet } }

        $entry = [ordered]@{
            ruleId              = $id
            ruleIndex           = $ruleIndex[$id]
            level               = $level
            message             = [ordered]@{ text = ($message -join ' ') }
            locations           = @(
                [ordered]@{
                    physicalLocation = [ordered]@{
                        artifactLocation = [ordered]@{ uri = (ConvertTo-SGUriPath -Path ([string]$finding.Path)); uriBaseId = '%SRCROOT%' }
                        region           = $region
                    }
                }
            )
            partialFingerprints = [ordered]@{ 'skillguard/v1' = [string]$finding.Fingerprint }
            properties          = [ordered]@{
                severity = $severity
                plugin   = if ($finding.Plugin) { (ConvertTo-SGPlainText -Text ([string]$finding.Plugin)) } else { $null }
                origin   = ConvertTo-SGPlainText -Text ([string]$finding.Origin)
                new      = [bool]$finding.New
            }
        }
        if ($finding.Suppressed) {
            $reason = (ConvertTo-SGPlainText -Text ([string]$finding.SuppressReason)).Trim()
            $entry.suppressions = @([ordered]@{ kind = 'external'; justification = $reason })
        }
        $results.Add($entry)
    }

    $version = (ConvertTo-SGPlainText -Text ([string]$Result.ToolVersion)).Trim()
    if (-not $version) { $version = '0.0.0' }
    $document = [ordered]@{
        '$schema' = 'https://json.schemastore.org/sarif-2.1.0.json'
        version   = '2.1.0'
        runs      = @(
            [ordered]@{
                tool       = [ordered]@{
                    driver = [ordered]@{
                        name           = 'skillguard'
                        version        = $version
                        informationUri = 'https://github.com/TimurDudhaschGK/skillguard'
                        rules          = $rules.ToArray()
                    }
                }
                # Columns are counted as PowerShell counts them, in UTF-16 code units.
                columnKind = 'utf16CodeUnits'
                results    = $results.ToArray()
            }
        )
    }
    ConvertTo-SGJsonText -InputObject $document -Depth 20
}
