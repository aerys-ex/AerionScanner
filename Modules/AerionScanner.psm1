#Requires -Version 5.1

# AerionScanner Main Module
# Orchestrates all modules to perform the scan

using module Types\Types.psm1
using module Tests\SelfTest.psm1

function Invoke-AerionScanner {
    param(
        [switch] $Quick,
        [switch] $Forensics,
        [switch] $DeepJars,
        [switch] $NoZip,
        [switch] $NoOpen,
        [int] $MaxLogLines = 300000,
        [switch] $SelfTest,
        [switch] $WhatIf,
        [string] $BaseDir,
        [string] $Since,
        [string] $CustomDetections
    )

    $ErrorActionPreference = 'SilentlyContinue'
    $ProgressPreference    = 'SilentlyContinue'

    $version    = 'v1.7.2'
    $runStart   = Get-Date
    $compName   = if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { 'unknown-pc' }
    $scriptHash = 'unavailable'
    try { $scriptHash = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256 -ErrorAction Stop).Hash } catch {}
    $maxLogLines = if ($MaxLogLines -lt 0) { 0 } else { $MaxLogLines }

    # Parse -Since timestamp if provided
    $sinceTime = $null
    if ($Since) {
        try { $sinceTime = [DateTime]::Parse($Since) } catch {
            Write-Host "Invalid -Since timestamp: $Since. Use ISO 8601 format (e.g., 2026-01-01T12:00:00)" -ForegroundColor Red
            exit 1
        }
    }

    # Load custom detections if provided
    $config = [DetectionConfig]::new()
    if ($CustomDetections -and (Test-Path -LiteralPath $CustomDetections)) {
        try {
            $custom = Get-Content -LiteralPath $CustomDetections -Raw | ConvertFrom-Json -ErrorAction Stop
            if ($custom.ClientNames) { $config.ClientNames = $custom.ClientNames }
            if ($custom.AmbiguousNames) { $config.AmbiguousNames = $custom.AmbiguousNames }
            if ($custom.SpecialNames) { $config.SpecialNames = $custom.SpecialNames }
            if ($custom.ModuleTerms) { $config.ModuleTerms = $custom.ModuleTerms }
            if ($custom.ExploitTerms) { $config.ExploitTerms = $custom.ExploitTerms }
            if ($custom.CheatPackages) { $config.CheatPackages = $custom.CheatPackages }
            if ($custom.SeeThroughKeys) { $config.SeeThroughKeys = $custom.SeeThroughKeys }
            if ($custom.ClientConfigNames) { $config.ClientConfigNames = $custom.ClientConfigNames }
            if ($custom.JavaArgPatterns) {
                $config.JavaArgPatterns = @()
                foreach ($p in $custom.JavaArgPatterns) {
                    $config.JavaArgPatterns += @{ Rx = $p.Rx; What = $p.What }
                }
            }
            Write-Host "Loaded custom detections from $CustomDetections"
        } catch {
            Write-Host "Failed to load custom detections: $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }

    # Initialize detectors with config
    Initialize-Detectors $config

    # Read errors tracking
    $readErrors     = New-Object System.Collections.Generic.List[string]
    $readErrorCount = 0
    $readErrSeen    = @{}
    function Add-ReadError([string] $path, [string] $what) {
        $key = "$what|$path"
        if ($readErrSeen.ContainsKey($key)) { return }
        $readErrSeen[$key] = $true
        $script:readErrorCount++
        if ($readErrors.Count -lt 50) { $readErrors.Add("  ${what}: $path") }
    }
    function Add-ReadErrors($errs, [string] $what) {
        foreach ($e in @($errs)) {
            if (-not $e) { continue }
            $t = $e.TargetObject
            if (-not $t) { $t = $e.CategoryInfo.TargetName }
            if (-not $t) { $t = $e.Exception.Message }
            Add-ReadError ([string]$t) $what
        }
    }

    if (-not $PSScriptRoot) {
        Write-Host 'Run this script with: powershell -ExecutionPolicy Bypass -File AerionScanner.ps1'
        exit 1
    }

    # Output belongs next to the launcher script, not inside Modules\.
    if (-not $BaseDir) { $BaseDir = Split-Path -Parent $PSScriptRoot }
    $out     = Join-Path $BaseDir 'AerionScanner_Results'
    $logsOut = Join-Path $out 'logs'
    $crashOut = Join-Path $out 'crash-reports'
    $zip     = Join-Path $BaseDir ("AerionScanner_Results_{0}_{1}.zip" -f $compName, (Get-Date -Format 'yyyyMMdd-HHmmss'))

    # Start from a clean output folder
    if (-not $SelfTest -and -not $WhatIf) {
        try {
            if (Test-Path -LiteralPath $out) { [IO.Directory]::Delete($out, $true) }
            New-Item -ItemType Directory -Force -Path $logsOut -ErrorAction Stop | Out-Null
            New-Item -ItemType Directory -Force -Path $crashOut -ErrorAction Stop | Out-Null
        } catch {
            Write-Host "Cannot create $out." -ForegroundColor Red
            Write-Host 'Extract the tool to a normal folder you can write to (not inside the zip), then run it again.'
            exit 1
        }
    }

    $ad = $env:APPDATA
    $la = $env:LOCALAPPDATA
    $up = $env:USERPROFILE
    $recentCount = 10

    if (-not $up) {
        Write-Host 'Cannot find your user profile (USERPROFILE is empty). Run this from a normal desktop session.' -ForegroundColor Red
        exit 1
    }

    $isAdmin = $false
    try {
        $winId = [Security.Principal.WindowsIdentity]::GetCurrent()
        $isAdmin = (New-Object Security.Principal.WindowsPrincipal($winId)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {}

    $otherHome = $null
    try {
        $consoleUser = (Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).UserName
        if ($consoleUser -match '\\' -and $env:SystemDrive) {
            $cu        = ($consoleUser -split '\\')[-1]
            $candidate = Join-Path (Join-Path $env:SystemDrive 'Users') $cu
            if ($cu -and $cu -ne $env:USERNAME -and (Test-Path -LiteralPath $candidate)) { $otherHome = $candidate }
        }
    } catch {}

    $userHomes = @([pscustomobject]@{ Home = $up; AppData = $ad; LocalAppData = $la; Other = $false })
    if ($otherHome) {
        $userHomes += [pscustomobject]@{
            Home         = $otherHome
            AppData      = Join-Path $otherHome 'AppData\Roaming'
            LocalAppData = Join-Path $otherHome 'AppData\Local'
            Other        = $true
        }
    }

    # Create scan context
    $ctx = [ScanContext]::new()
    $ctx.Version = $version
    $ctx.RunStart = $runStart
    $ctx.ComputerName = $compName
    $ctx.ScriptHash = $scriptHash
    $ctx.Quick = $Quick
    $ctx.Forensics = $Forensics
    $ctx.DeepJars = $DeepJars
    $ctx.NoZip = $NoZip
    $ctx.NoOpen = $NoOpen
    $ctx.WhatIf = [bool]$WhatIf
    $ctx.HasSince = [bool]($null -ne $sinceTime)
    if ($sinceTime) { $ctx.SinceTime = $sinceTime }
    $ctx.MaxLogLines = $maxLogLines
    $ctx.IsAdmin = $isAdmin
    $ctx.OtherHome = $otherHome
    $ctx.UserHomes = @($userHomes | ForEach-Object { $_.Home })
    $ctx.ReadErrors = $readErrors
    $ctx.ReadErrSeen = $readErrSeen
    $ctx.KeywordTotal = Get-KeywordTotal

    if ($SelfTest) {
        Write-Host "AerionScanner $version self-test"
        $stFails = Invoke-SelfTest
        if ($stFails -gt 0) { exit 1 }
        exit 0
    }

    # ======================================================================
    # 1. Discover Launchers & Instances
    # ======================================================================
    try { $discovery = Discover-Launchers $ctx $userHomes $ctx.RootsAll $Quick $up $BaseDir } catch { Write-Host "Error in Discover-Launchers: $($_.Exception.Message)" -ForegroundColor Red; throw }
    $roots = $discovery.Roots
    $rootsAll = $discovery.RootsAll
    $discovered = $discovery.Discovered
    $instanceDirs = $discovery.InstanceDirs
    $launcherList = $discovery.LauncherList
    $ctx.RootsAll = $rootsAll

    if ($roots.Count -eq 0) {
        Write-Host 'No Minecraft/launcher roots found. Nothing to scan.' -ForegroundColor Yellow
    }

    # ======================================================================
    # 2. Collect Logs
    # ======================================================================
    Write-Host 'Collecting logs...'
    $logResult = Collect-Logs $ctx $roots $recentCount $logsOut $otherHome
    $copied = $logResult.Copied
    $failed = $logResult.Failed
    $logDirs = $logResult.LogDirs
    foreach ($c in $copied) { $ctx.Copied.Add($c) }
    foreach ($d in $logDirs) {
        $parent = Split-Path $d -Parent
        # Add instance if not already tracked
        $found = $false
        foreach ($inst in $instanceDirs) { if ($inst -eq $parent) { $found = $true; break } }
        if (-not $found) { $instanceDirs += $parent }
    }

    # ======================================================================
    # 3. Shadow Copies (-Forensics)
    # ======================================================================
    try { $shadowResult = Collect-ShadowCopies $ctx $isAdmin $rootsAll $logsOut } catch { Write-Host "Error in Collect-ShadowCopies: $($_.Exception.Message)" -ForegroundColor Red; throw }
    $secShadow = $shadowResult.Section
    $shadowLogsRecovered = $shadowResult.Recovered

    # ======================================================================
    # 4. Recycle Bin
    # ======================================================================
    try { $binResult = Collect-RecycleBin $ctx $DeepJars $logsOut } catch { Write-Host "Error in Collect-RecycleBin: $($_.Exception.Message)" -ForegroundColor Red; throw }
    $secBin = $binResult.Section
    $secBinMods = $binResult.Mods
    $secBinLogs = $binResult.Logs
    $secBinMeta = $binResult.Meta
    $binHits = $binResult.Hits
    $binModHits = $binResult.ModHits
    $binLogHits = $binResult.LogHits
    $binMetaHits = $binResult.MetaHits
    $binLogsRecovered = $binResult.LogsRecovered

    # ======================================================================
    # 5. Scan Logs (Keyword Hits + Mod Lists)
    # ======================================================================
    $copied = @($ctx.Copied)
    Write-Host "Scanning $($copied.Count) copied log file(s)..."
    try { $scanResult = Scan-Logs $ctx $copied $maxLogLines } catch { Write-Host "Error in Scan-Logs: $($_.Exception.Message)" -ForegroundColor Red; throw }
    $secHits = $scanResult.Hits
    $secMods = $scanResult.Mods
    $logHits = $scanResult.LogHits
    $chatHits = $scanResult.ChatHits
    $flaggedMods = $scanResult.FlaggedMods
    $scanSkipped = $scanResult.ScanSkipped
    $kwCounts = $scanResult.KeywordCounts

    # ======================================================================
    # 6. Mods Folders & Versions
    # ======================================================================
    try { $jarResult = Collect-ModJarsAndVersions $ctx $instanceDirs } catch { Write-Host "Error in Collect-ModJarsAndVersions: $($_.Exception.Message)" -ForegroundColor Red; throw }
    $secJars = $jarResult.Jars
    $secVers = $jarResult.Versions
    $flaggedJars = $jarResult.FlaggedJars
    $flaggedVers = $jarResult.FlaggedVers
    $jarsOpened = $jarResult.JarsOpened
    $ctx.JarsOpened = $jarsOpened

    # ======================================================================
    # 7. Resource Packs (-DeepJars)
    # ======================================================================
    try { $packResult = Collect-ResourcePacks $ctx $instanceDirs } catch { Write-Host "Error in Collect-ResourcePacks: $($_.Exception.Message)" -ForegroundColor Red; throw }
    $secPacks = $packResult.Section
    $packsChecked = $packResult.Checked
    $packFindings = $packResult.Findings
    $ctx.PacksChecked = $packsChecked
    $ctx.PackFindings = $packFindings

    # ======================================================================
    # 8. Crash Reports
    # ======================================================================
    try { $crashResult = Collect-CrashReports $ctx $instanceDirs $crashOut } catch { Write-Host "Error in Collect-CrashReports: $($_.Exception.Message)" -ForegroundColor Red; throw }
    $secCrash = $crashResult.Section
    $crashHits = $crashResult.Hits
    $crashFiles = $crashResult.Files
    $crashCopied = $crashResult.Copied

    # ======================================================================
    # 9. Instance Name Scans
    # ======================================================================
    try { $instResult = Collect-InstanceNames $ctx $instanceDirs } catch { Write-Host "Error in Collect-InstanceNames: $($_.Exception.Message)" -ForegroundColor Red; throw }
    $secInst = $instResult.Section
    $instNameHits = $instResult.Hits

    # ======================================================================
    # 10. Client Config Folders Outside Instances
    # ======================================================================
    try { $cfgResult = Collect-ClientConfigs $ctx $userHomes } catch { Write-Host "Error in Collect-ClientConfigs: $($_.Exception.Message)" -ForegroundColor Red; throw }
    $secCfg = $cfgResult.Section
    $cfgHits = $cfgResult.Hits

    # ======================================================================
    # 11. UserAssist
    # ======================================================================
    $hkuBases = New-Object System.Collections.Generic.List[string]
    $hkuBases.Add('Registry::HKEY_CURRENT_USER')
    try {
        foreach ($sku in (Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue -ErrorVariable +uaErrs)) {
            if ($sku.PSChildName -match '^S-1-5-21-') { $hkuBases.Add("Registry::HKEY_USERS\$($sku.PSChildName)") }
        }
    } catch {}
    try { $uaResult = Collect-UserAssist $ctx $hkuBases } catch { Write-Host "Error in Collect-UserAssist: $($_.Exception.Message)" -ForegroundColor Red; throw }
    $secUA = $uaResult.Section
    $uaHits = $uaResult.Hits
    $uaChecked = $uaResult.Checked

    # ======================================================================
    # 12. Run Dialog & Typed Paths
    # ======================================================================
    try { $runResult = Collect-RunDialog $ctx $hkuBases } catch { Write-Host "Error in Collect-RunDialog: $($_.Exception.Message)" -ForegroundColor Red; throw }
    $secRun = $runResult.Section
    $runHits = $runResult.Hits
    $runChecked = $runResult.Checked

    # ======================================================================
    # 13. Jump Lists
    # ======================================================================
    try { $jumpResult = Collect-JumpLists $ctx $userHomes } catch { Write-Host "Error in Collect-JumpLists: $($_.Exception.Message)" -ForegroundColor Red; throw }
    $secJump = $jumpResult.Section
    $jumpHits = $jumpResult.Hits
    $jumpChecked = $jumpResult.Checked

    # ======================================================================
    # 14. Browser History
    # ======================================================================
    try { $browserResult = Collect-BrowserHistory $ctx $userHomes } catch { Write-Host "Error in Collect-BrowserHistory: $($_.Exception.Message)" -ForegroundColor Red; throw }
    $secBrowser = $browserResult.Section
    $browserHits = $browserResult.Hits
    $browserFiles = $browserResult.Files

    # ======================================================================
    # 15. NTFS USN Journal (-Forensics)
    # ======================================================================
    try { $usnResult = Collect-UsnJournal $ctx $isAdmin } catch { Write-Host "Error in Collect-UsnJournal: $($_.Exception.Message)" -ForegroundColor Red; throw }
    $secUsn = $usnResult.Section
    $usnHits = $usnResult.Hits
    $usnRecords = $usnResult.Records

    # ======================================================================
    # 16. Name Scan (Cheat-looking files/folders)
    # ======================================================================
    try { $nameResult = Collect-NameScan $ctx $roots $userHomes } catch { Write-Host "Error in Collect-NameScan: $($_.Exception.Message)" -ForegroundColor Red; throw }
    $nameHitList = $nameResult.List

    # ======================================================================
    # 17. Recent Files
    # ======================================================================
    try { $recentResult = Collect-RecentFiles $ctx $userHomes } catch { Write-Host "Error in Collect-RecentFiles: $($_.Exception.Message)" -ForegroundColor Red; throw }
    $secRecent = $recentResult.Section

    # ======================================================================
    # 18. Prefetch
    # ======================================================================
    try { $preResult = Collect-Prefetch $ctx } catch { Write-Host "Error in Collect-Prefetch: $($_.Exception.Message)" -ForegroundColor Red; throw }
    $secPre = $preResult.Section

    # ======================================================================
    # 19. Running Java Processes
    # ======================================================================
    try { $procResult = Collect-JavaProcesses $ctx } catch { Write-Host "Error in Collect-JavaProcesses: $($_.Exception.Message)" -ForegroundColor Red; throw }
    $secProc = $procResult.Section
    $procChecked = $procResult.Checked
    $procHits = $procResult.Hits

    # ======================================================================
    # 20. Launcher Profiles
    # ======================================================================
    try { $profResult = Collect-LauncherProfiles $ctx $userHomes } catch { Write-Host "Error in Collect-LauncherProfiles: $($_.Exception.Message)" -ForegroundColor Red; throw }
    $secProf = $profResult.Section
    $profChecked = $profResult.Checked
    $profHits = $profResult.Hits

    # ======================================================================
    # 21. Launchers Found
    # ======================================================================
    $secLaunch = New-Object System.Collections.Generic.List[string]
    foreach ($l in $launcherList) { if (Test-Path -LiteralPath $l[1]) { $secLaunch.Add("  $($l[0])   ->  $($l[1])") } }
    foreach ($d in ($discovered | Sort-Object -Unique)) { $secLaunch.Add("  (found by search)   ->  $d") }
    if ($secLaunch.Count -eq 0) { $secLaunch.Add('  none of the known launcher folders exist') }

    # Fold every -ErrorVariable collection into the readable-paths accounting
    $errGroups = [ordered]@{
        'logs listing'            = $logFileErrs
        'mods folder listing'     = $modErrs
        'resource pack listing'   = $packErrs
        'versions folder listing' = $verErrs
        'crash-reports listing'   = $crashErrs
        'instance name scan'      = $instScanErrs
        'UserAssist registry'     = $uaErrs
        'jump lists'              = $jumpErrs
        'Recent shortcuts'        = $recentErrs
        'cheat-name scan'         = $nameErrs
        'Recycle Bin'             = $binErrs
    }
    foreach ($g in $errGroups.GetEnumerator()) { Add-ReadErrors $g.Value $g.Key }

    # ======================================================================
    # 22. Build Results Hashtable for Reporting
    # ======================================================================
    $results = @{
        Copied = $copied
        Failed = $failed
        LogHits = $logHits
        ChatHits = $chatHits
        FlaggedMods = $flaggedMods
        FlaggedJars = $flaggedJars
        FlaggedVers = $flaggedVers
        PacksChecked = $packsChecked
        PackFindings = $packFindings
        NameHitCount = $nameHitList.Count
        NameHitList = $nameHitList
        CrashHits = $crashHits
        CrashFiles = $crashFiles
        CrashCopied = $crashCopied
        InstNameHits = $instNameHits
        BinHits = $binHits
        BinModHits = $binModHits
        BinLogHits = $binLogHits
        BinLogsRecovered = $binLogsRecovered
        BinMetaHits = $binMetaHits
        UAHits = $uaHits
        UAChecked = $uaChecked
        JumpHits = $jumpHits
        JumpChecked = $jumpChecked
        BrowserHits = $browserHits
        BrowserFiles = $browserFiles
        ProcChecked = $procChecked
        ProcHits = $procHits
        ProfChecked = $profChecked
        ProfHits = $profHits
        CfgHits = $cfgHits
        RunHits = $runHits
        RunChecked = $runChecked
        Hits = $secHits
        Mods = $secMods
        Jars = $secJars
        Versions = $secVers
        Packs = $secPacks
        Crash = $secCrash
        InstanceNames = $secInst
        ClientConfigs = $secCfg
        RecycleBin = $secBin
        RecycleBinMods = $secBinMods
        RecycleBinLogs = $secBinLogs
        RecycleBinMeta = $secBinMeta
        UserAssist = $secUA
        RunDialog = $secRun
        JumpLists = $secJump
        BrowserHistory = $secBrowser
        RecentFiles = $secRecent
        Prefetch = $secPre
        JavaProcesses = $secProc
        LauncherProfiles = $secProf
        Launchers = $secLaunch
        ShadowCopies = $secShadow
        UsnJournal = $secUsn
        ShadowLogsRecovered = $shadowLogsRecovered
        UsnHits = $usnHits
        KeywordCounts = $kwCounts
        ScanSkipped = $scanSkipped
        JarsOpened = $jarsOpened
    }

    # ======================================================================
    # 23. Write Reports
    # ======================================================================
    try {
        $writeResult = Write-Reports $ctx $results $out $NoZip $compName -WhatIf:$WhatIf
    } catch {
        Write-Host "Error in Write-Reports: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "Stack trace: $($_.ScriptStackTrace)" -ForegroundColor Red
        throw
    }

    if ($WhatIf) {
        Write-Host ''
        Write-Host '[WhatIf] Dry run complete. No files written.'
        Write-Host "[WhatIf] Would write: $($writeResult.TextReport)"
        Write-Host "[WhatIf] Would write: $($writeResult.JsonReport)"
        Write-Host "[WhatIf] Would write: $($writeResult.Manifest)"
        if (-not $NoZip) { Write-Host "[WhatIf] Would create zip: $($writeResult.ZipPath)" }
        exit 0
    }

    Write-Host ''
    Write-Host "Done. $($copied.Count) logs copied ($scanSkipped had no keyword and were skipped). Log hits: $logHits, chat hits (other players): $chatHits, flagged mods: $flaggedMods, flagged jars: $flaggedJars, resource pack findings: $packFindings, crash hits: $crashHits, recycle-bin hits: $binHits, UserAssist hits: $uaHits, run-dialog hits: $runHits, jump-list hits: $jumpHits, browser hits: $browserHits, config folders: $cfgHits, java process hits: $procHits, paths unreadable: $readErrorCount."
    if ($failed.Count -gt 0) { Write-Host "Warning: $($failed.Count) log file(s) could not be copied (listed at the end of the report)." -ForegroundColor Yellow }
    if ($NoZip) {
        Write-Host "Zipping skipped (-NoZip). Send this folder: $out"
        if (-not $NoOpen) { Start-Process explorer.exe "/select,`"$out`"" }
    } elseif ($writeResult.ZipOk) {
        Write-Host "Send this file: $($writeResult.ZipPath)"
        if (-not $NoOpen) { Start-Process explorer.exe "/select,`"$($writeResult.ZipPath)`"" }
    } else {
        Write-Host "Send this folder: $out"
        if (-not $NoOpen) { Start-Process explorer.exe "/select,`"$out`"" }
    }
}

Export-ModuleMember -Function Invoke-AerionScanner