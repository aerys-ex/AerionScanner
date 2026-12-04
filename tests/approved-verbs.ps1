# Enforce PowerShell's approved verbs across the module code.
#
# Import-Module only reports unapproved verbs as a runtime warning (and it is
# silenced in the wrapper with -DisableNameChecking). This gate catches the
# same class of problem at CI time instead.
#
# The names below are intentional, stable and already shipped, so they are
# grandfathered. Anything new that uses an unapproved verb fails the gate:
# either rename it to an approved verb (Get-Verb) or add it to this list with
# a reason.

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

if (-not (Get-Module -ListAvailable -Name PSScriptAnalyzer)) {
    throw 'PSScriptAnalyzer is required. Install it with: Install-Module PSScriptAnalyzer -Scope CurrentUser'
}

$grandfathered = @(
    'Build-Anchors'
    'Build-Regex'
    'Build-JsonReport'
    'Build-TextReport'
    'Collect-BrowserHistory'
    'Collect-ClientConfigs'
    'Collect-CrashReports'
    'Collect-InstanceNames'
    'Collect-JavaProcesses'
    'Collect-JumpLists'
    'Collect-LauncherProfiles'
    'Collect-Logs'
    'Collect-ModJarsAndVersions'
    'Collect-NameScan'
    'Collect-Prefetch'
    'Collect-RecentFiles'
    'Collect-RecycleBin'
    'Collect-ResourcePacks'
    'Collect-RunDialog'
    'Collect-ShadowCopies'
    'Collect-UserAssist'
    'Collect-UsnJournal'
    'Discover-Launchers'
    'Scan-Logs'
)

$approved = @((Get-Verb).Verb)
$results = @(Invoke-ScriptAnalyzer -Path (Join-Path $root 'Modules') -Recurse -IncludeRule PSUseApprovedVerbs)

# Only care about verbs that are actually outside Get-Verb (future-proofing in
# case the rule ever flags something else).
$unapproved = @($results | Where-Object {
    $verb = ($_.Extent.Text -split '-')[0]
    $approved -notcontains $verb
})

$new = @($unapproved | Where-Object { $grandfathered -notcontains $_.Extent.Text })

if ($unapproved.Count -gt 0) {
    Write-Host "Unapproved verbs found: $($unapproved.Count) (grandfathered: $($unapproved.Count - $new.Count))"
    $unapproved | Sort-Object ScriptName, Line | ForEach-Object {
        $mark = if ($grandfathered -contains $_.Extent.Text) { 'ok  ' } else { 'NEW ' }
        Write-Host ("  {0} {1}:{2}  {3}" -f $mark, $_.ScriptName, $_.Line, $_.Message)
    }
}

if ($new.Count -gt 0) {
    Write-Host ''
    Write-Host "FAIL: $($new.Count) function(s) use an unapproved verb and are not grandfathered." -ForegroundColor Red
    Write-Host 'Rename to an approved verb (Get-Verb) or add the name to tests/approved-verbs.ps1 with a reason.' -ForegroundColor Red
    exit 1
}

Write-Host "approved-verbs: OK ($($unapproved.Count) grandfathered, 0 new)"
exit 0
