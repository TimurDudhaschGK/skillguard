# GitHub workflow commands that put findings on the file and line in a pull request.

function Format-SGAnnotation {
    <#
    .SYNOPSIS
    One workflow command line for a finding: ::<level> file=<path>,line=<line>,title=<title>::<message>
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [ValidateSet('error', 'warning', 'notice')] [string] $Level,
        [Parameter(Mandatory)] $Finding
    )

    # Format-SGConstruct puts each part on one line and caps its length; the escape functions
    # then make the line safe as a workflow command.
    $parts = [System.Collections.Generic.List[string]]::new()
    foreach ($text in (Format-SGConstruct -Text ([string]$Finding.Why) -MaxLength 300), (Format-SGConstruct -Text ([string]$Finding.Note) -MaxLength 300)) {
        if ($text) { $parts.Add($text) }
    }
    $construct = Format-SGConstruct -Text ([string]$Finding.Construct)
    if ($construct) { $parts.Add("Construct: $construct") }
    $fix = Format-SGConstruct -Text ([string]$Finding.Fix) -MaxLength 300
    if ($fix) { $parts.Add("Fix: $fix") }

    $properties = [System.Collections.Generic.List[string]]::new()
    if ($Finding.Path) {
        $properties.Add('file=' + (ConvertTo-SGAnnotationProperty -Text ([string]$Finding.Path)))
        $properties.Add('line=' + (Get-SGLineNumber -Value $Finding.Line))
    }
    $title = Format-SGConstruct -Text "skillguard $($Finding.RuleId) $($Finding.Name)" -MaxLength 120
    $properties.Add('title=' + (ConvertTo-SGAnnotationProperty -Text $title))

    '::' + $Level + ' ' + ($properties -join ',') + '::' + (ConvertTo-SGAnnotationData -Text ($parts -join ' -- '))
}

function Write-SGAnnotation {
    <#
    .SYNOPSIS
    Writes one GitHub workflow command per finding to the output stream, and nothing else.
    .DESCRIPTION
    Blocking findings become errors. Other unsuppressed findings that are new or lie in a
    touched plugin (in any plugin when the scan has no pull request context) become warnings
    from medium upwards and notices for low. Findings elsewhere in the repository and
    suppressed findings get no annotation; they are in the report.
    GitHub shows only the first 10 errors and 10 warnings of a step, so errors come first and
    the most severe first within each level.
    .PARAMETER Max
    Number of annotations written. When there are more, one notice says how many are left.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Result,
        [ValidateRange(0, 10000)] [int] $Max = 30
    )

    $view = Get-SGResultView -Result $Result
    $queue = [System.Collections.Generic.List[object]]::new()
    foreach ($finding in $view.Blocking) { $queue.Add(@{ Level = 'error'; Finding = $finding }) }
    # New and Other are each sorted; sorted together, low severity comes last, after every warning.
    foreach ($finding in @(Get-SGOrderedFinding -Finding (@($view.New) + @($view.Other)))) {
        $level = if ([int]$script:SGSeverityRank[[string]$finding.Severity] -ge 2) { 'warning' } else { 'notice' }
        $queue.Add(@{ Level = $level; Finding = $finding })
    }

    $written = 0
    foreach ($entry in $queue) {
        if ($written -ge $Max) { break }
        Write-Output (Format-SGAnnotation -Level $entry.Level -Finding $entry.Finding)
        $written++
    }
    $left = $queue.Count - $written
    if ($left -gt 0) {
        $text = if ($left -eq 1) { '1 more finding is in the job summary.' } else { "$left more findings are in the job summary." }
        Write-Output "::notice title=skillguard::$text"
    }
}
