#Requires -Version 5.1

<#
.SYNOPSIS
    AerionScanner - Read-only Minecraft log + deleted-evidence collector for screenshares.

.DESCRIPTION
    A small, free, read-only Windows tool that helps chat cops and staff collect Minecraft logs
    during a screenshare (SS) and flag suspicious names.

    It does not detect cheats by itself. It gathers evidence so you can review it faster.

.PARAMETER Quick
    Skip the search for portable / custom launcher folders.

.PARAMETER Forensics
    (Admin) Also read the NTFS change journal and old Volume Shadow Copies.

.PARAMETER DeepJars
    Open jars and read mod metadata + nested jars to catch renamed cheats.

.PARAMETER NoZip
    Leave the results folder as-is instead of zipping it.

.PARAMETER NoOpen
    Do not open Explorer on the result when the run finishes (for automation).

.PARAMETER MaxLogLines
    Stop scanning a single log after N lines (0 = no limit, default 300000).

.PARAMETER SelfTest
    Run the built-in detection/parser tests and exit (used by CI).

.PARAMETER WhatIf
    Dry-run mode: show what would be collected without writing any files.

.PARAMETER Since
    Only collect files modified after this timestamp (ISO 8601 format, e.g., 2026-01-01T12:00:00).

.PARAMETER CustomDetections
    Path to a JSON file with custom detection rules (client names, module terms, etc.).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File AerionScanner.ps1 -DeepJars

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File AerionScanner.ps1 -Forensics -DeepJars -NoOpen

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File AerionScanner.ps1 -WhatIf

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File AerionScanner.ps1 -CustomDetections .\my-detections.json

.NOTES
    Version: 1.7.3
    Author: Agio12 (ae.rys) and Nice_EX (nice_ex.)
    License: AGPL-3.0
#>

param(
    [switch] $Quick,
    [switch] $Forensics,
    [switch] $DeepJars,
    [switch] $NoZip,
    [switch] $NoOpen,
    [int] $MaxLogLines = 300000,
    [switch] $SelfTest,
    [switch] $WhatIf,
    [string] $Since,
    [string] $CustomDetections
)

$ErrorActionPreference = 'Stop'

# Determine module path
$modulePath = Join-Path $PSScriptRoot 'Modules\AerionScanner.psd1'

if (-not (Test-Path -LiteralPath $modulePath)) {
    Write-Error "Module not found at $modulePath. Ensure the Modules folder is next to this script."
    exit 1
}

# Import the module. -DisableNameChecking covers the root module; the nested
# `using module` imports (Collectors/Reporting) still emit the approved-verb
# warning, so silence the warning stream for the duration of the import.
$previousWarningPreference = $WarningPreference
$WarningPreference = 'SilentlyContinue'
try {
    Import-Module -Name $modulePath -Force -DisableNameChecking -ErrorAction Stop
} finally {
    $WarningPreference = $previousWarningPreference
}

# Invoke the scanner
try {
    Invoke-AerionScanner -Quick:$Quick -Forensics:$Forensics -DeepJars:$DeepJars -NoZip:$NoZip -NoOpen:$NoOpen -MaxLogLines $MaxLogLines -SelfTest:$SelfTest -WhatIf:$WhatIf -Since $Since -CustomDetections $CustomDetections -BaseDir $PSScriptRoot
} catch {
    Write-Error "AerionScanner failed: $($_.Exception.Message)"
    exit 1
}