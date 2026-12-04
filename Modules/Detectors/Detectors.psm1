#Requires -Version 5.1

# AerionScanner Detection Engine
# All keyword matching, regex compilation, and hit testing logic

using module ..\Types\Types.psm1

# Module-level state
$script:config = [DetectionConfig]::new()
$script:rx = $null
$script:forgeRx = $null
$script:anchors = @()
$script:keywordTotal = 0

function Initialize-Detectors([DetectionConfig] $config) {
    $script:config = $config
    Build-Regex
    Build-Anchors
    $script:forgeRx = New-Object System.Text.RegularExpressions.Regex('(?i)ModLauncher running|Forge Mod Loader version|NeoForge')
    $script:keywordTotal = (@($config.ClientNames) + @($config.AmbiguousNames) + @($config.SpecialNames) + @($config.ModuleTerms) + @($config.ExploitTerms) | Sort-Object -Unique).Count
}

function Build-Regex {
    $cPart = (@($script:config.ClientNames | ForEach-Object { [regex]::Escape($_) }) +
              @($script:config.AmbiguousNames | ForEach-Object { [regex]::Escape($_) + '[\s_\-.]?client' }) +
              @($script:config.AmbiguousNames | ForEach-Object { [regex]::Escape($_) + '[\s_\-]?v?[0-9][0-9.a-z_\-]*\.(?:jar|exe|zip|dll)' }) +
              @($script:config.AmbiguousNames | ForEach-Object { [regex]::Escape($_) + '[^\\/\s]*\.(?:jar|exe|dll|pf|lnk|zip|bat)' }) +
              @($script:config.AmbiguousNames | ForEach-Object { [regex]::Escape($_) + '[\s_\-]v?[0-9]+\.[0-9]' }) +
              $script:config.SpecialNames) -join '|'
    $mPart = ($script:config.ModuleTerms | ForEach-Object { [regex]::Escape($_) }) -join '|'
    $ePart = ($script:config.ExploitTerms | ForEach-Object { [regex]::Escape($_) }) -join '|'
    $pattern = "(?i)((?<![a-z])(?:$cPart)|(?<![a-z])(?:$mPart)(?![a-z])|(?<![a-z])(?:$ePart))"
    $script:rx = New-Object System.Text.RegularExpressions.Regex($pattern, 'Compiled')
}

function Build-Anchors {
    $anchorSource = @(@($script:config.ClientNames) + @($script:config.ModuleTerms) + @($script:config.ExploitTerms) + @($script:config.AmbiguousNames) |
        ForEach-Object { $_.ToLowerInvariant() } | Sort-Object -Unique)
    $script:anchors = @($anchorSource | Where-Object {
        $a = $_
        -not ($anchorSource | Where-Object { $_ -ne $a -and $a.Contains($_) })
    })
}

function Get-KeywordTotal { return $script:keywordTotal }

function Get-Anchors { return $script:anchors }

function Get-PresentAnchors([string] $low) {
    $out = New-Object System.Collections.Generic.List[string]
    if (-not $low) { return $out }
    foreach ($a in $script:anchors) {
        if ($low.IndexOf($a, [StringComparison]::Ordinal) -ge 0) { $out.Add($a) }
    }
    return $out
}

function Test-Hit([string] $s) {
    if (-not $s) { return $null }
    $m = $script:rx.Match($s)
    if ($m.Success) { return $m.Groups[1].Value }
    return $null
}

function Test-HitFast([string] $s) {
    if (-not $s) { return $null }
    $low = $s.ToLowerInvariant()
    $any = $false
    foreach ($a in $script:anchors) {
        if ($low.IndexOf($a, [StringComparison]::Ordinal) -ge 0) { $any = $true; break }
    }
    if (-not $any) { return $null }
    return (Test-Hit $s)
}

function Test-ChatLine([string] $line) {
    if ($line -match '\[CHAT\]') { return $true }
    return ($line -match '(?<![.\w])<[A-Za-z0-9_]{2,16}>\s+\S')
}

function Get-JavaArgFindings([string] $cmd) {
    $out = New-Object System.Collections.Generic.List[string]
    if (-not $cmd) { return $out }
    foreach ($p in $script:config.JavaArgPatterns) {
        foreach ($m in [regex]::Matches($cmd, $p.Rx)) { $out.Add("$($p.What): $($m.Value)") }
    }
    return $out
}

function Get-ForgeRx { return $script:forgeRx }

function Get-CheatPackagesPattern { return $script:config.CheatPackages -join '|' }

function Get-SeeThroughKeys { return $script:config.SeeThroughKeys }

function Get-ClientConfigNames { return $script:config.ClientConfigNames }

function Get-AmbiguousNames { return $script:config.AmbiguousNames }

Export-ModuleMember -Function Initialize-Detectors, Get-KeywordTotal, Get-Anchors, Get-PresentAnchors, Test-Hit, Test-HitFast, Test-ChatLine, Get-JavaArgFindings, Get-ForgeRx, Get-CheatPackagesPattern, Get-SeeThroughKeys, Get-ClientConfigNames, Get-AmbiguousNames