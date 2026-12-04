#Requires -Version 5.1

# AerionScanner Reporting
# Report generation (text + JSON), manifest, zip, and findings rollup

using module ..\Types\Types.psm1

function Get-RollupLines([System.Collections.Generic.List[string]] $report) {
    $hits = New-Object System.Collections.Generic.List[string]
    $seen = @{}
    for ($i = 0; $i -lt $report.Count; $i++) {
        if ($report[$i] -notmatch '<-- (FLAGGED|POSSIBLE)') { continue }
        $t = $report[$i].Trim()
        if ($t.StartsWith('<--') -and $i -gt 0) { $t = $report[$i - 1].Trim() + '  ' + $t }
        $t = $t -replace '\s+', ' '
        if ($seen.ContainsKey($t)) { continue }
        $seen[$t] = $true
        $hits.Add($t)
    }
    $out = New-Object System.Collections.Generic.List[string]
    $out.Add("== FINDINGS AT A GLANCE ($($hits.Count) flagged line(s)) ==")
    if ($hits.Count -eq 0) {
        $out.Add('  nothing flagged by name, jar content, deletion, history or command line')
        $out.Add('  a clean result is not proof of innocence - see Limits in the README')
    } else {
        foreach ($r in ($hits | Select-Object -First 100)) { $out.Add("  $r") }
        if ($hits.Count -gt 100) { $out.Add("  ... $($hits.Count - 100) more flagged line(s), see the sections below") }
        $out.Add('  Each line is a lead, not proof. Its section is further down.')
    }
    $out.Add('')
    return $out
}

function New-ManifestText([CollectedFile[]] $files, [string] $ver, [string] $computer, [string] $scriptSha, [string] $reportSha, [string] $switches, [DateTime] $started) {
    $ml = New-Object System.Collections.Generic.List[string]
    $osText = ''
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        if ($os) { $osText = "$($os.Caption) $($os.Version) ($($os.OSArchitecture))" }
    } catch {}
    if (-not $osText) { $osText = [Environment]::OSVersion.VersionString }
    $ml.Add("AerionScanner $ver evidence manifest")
    $ml.Add("Generated     : $((Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))")
    if ($started) { $ml.Add("Run started   : $($started.ToString('yyyy-MM-dd HH:mm:ss'))") }
    $ml.Add("Computer      : $computer")
    $ml.Add("User          : $([Environment]::UserName)")
    $ml.Add("OS            : $osText")
    $ml.Add("PowerShell    : $($PSVersionTable.PSVersion)")
    $ml.Add("Switches      : $switches")
    $ml.Add("Script SHA256 : $scriptSha")
    $ml.Add("Report SHA256 : $reportSha")
    $ml.Add("Files         : $(@($files).Count)")
    $ml.Add("")
    $ml.Add("Re-hash any file with:  Get-FileHash <path> -Algorithm SHA256")
    $ml.Add("A matching hash proves the file is byte-identical to what this run collected.")
    $ml.Add("")
    $ml.Add('SHA256' + (' ' * 58) + '  bytes  collected as  <- original location')
    $bytesHashed = 0; $skipped = 0
    foreach ($f in @($files)) {
        if (-not $f -or -not $f.Path) { continue }
        if ($bytesHashed -gt 2GB) { $skipped++; continue }
        $h = ''; $len = 0
        try {
            $h = (Get-FileHash -LiteralPath $f.Path -Algorithm SHA256 -ErrorAction Stop).Hash
            $len = (New-Object IO.FileInfo $f.Path).Length
        } catch {}
        if (-not $h) {
            $ml.Add(('{0}  {1,10}  {2}  <- {3}' -f ('UNREADABLE'.PadRight(64)), '-', $f.Name, $f.Source))
            continue
        }
        $bytesHashed += $len
        $ml.Add(('{0}  {1,10}  {2}  <- {3}' -f $h, $len, $f.Name, $f.Source))
    }
    if ($skipped -gt 0) { $ml.Add("  ... $skipped file(s) not hashed (2 GB limit reached)") }
    return $ml
}

function Build-TextReport([ScanContext] $ctx, [hashtable] $results) {
    $rep = New-Object System.Collections.Generic.List[string]
    $rep.Add("AerionScanner $($ctx.Version) report - $(Get-Date -Format 'yyyy-MM-dd HH:mm')")
    $rep.Add("Computer: $($ctx.ComputerName)   User: $env:USERNAME   Administrator: $($ctx.IsAdmin)")
    $rep.Add("Script SHA-256: $($ctx.ScriptHash)")
    $rep.Add("Run started: $($ctx.RunStart.ToString('yyyy-MM-dd HH:mm:ss'))   finished: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $flags = @()
    if ($ctx.Quick) { $flags += 'Quick' }
    if ($ctx.Forensics) { $flags += 'Forensics' }
    if ($ctx.DeepJars) { $flags += 'DeepJars' }
    if ($ctx.NoZip) { $flags += 'NoZip' }
    if ($ctx.MaxLogLines -ne 300000) { $flags += "MaxLogLines=$($ctx.MaxLogLines)" }
    $rep.Add("Flags: $($flags -join '  ')")
    $rep.Add("Evidence manifest: manifest.txt holds a SHA-256 of every collected file and of this report.")
    $rep.Add("A keyword hit is a LEAD, not proof. Check every hit by hand.")
    $rep.Add("Names catch most cheats; -DeepJars also reads jar metadata for renamed ones. A clean report does not mean a clean player.")
    $rep.Add("Paths in this report include your Windows username. Remove personal paths before posting it publicly.")
    $rep.Add("")
    if ($ctx.OtherHome) {
        $rep.Add("NOTE: started as a different administrator account, so the logged-in user's profile was checked too: $($ctx.OtherHome)")
        $rep.Add("")
    }
    $rep.Add("== SUMMARY (checked against $($ctx.KeywordTotal) client/module/exploit names) ==")
    $rep.Add("  Log hits (game/system lines):            $($results.LogHits)")
    $rep.Add("  Chat hits (other players talking):       $($results.ChatHits)")
    $rep.Add("  Flagged loaded mods:                     $($results.FlaggedMods)")
    $rep.Add("  Flagged jars in mods folders:            $($results.FlaggedJars)")
    $rep.Add("  Flagged version folders:                 $($results.FlaggedVers)")
    $rep.Add("  Resource packs inspected:                $($results.PacksChecked)")
    $rep.Add("  See-through/hidden block findings:       $($results.PackFindings)")
    $rep.Add("  Cheat-looking files/folders on PC:       $($results.NameHitCount)")
    $rep.Add("  Crash-report hits:                       $($results.CrashHits)")
    $rep.Add("  Crash reports read / copied:             $($results.CrashFiles) / $($results.CrashCopied)")
    $rep.Add("  Config/instance name hits:               $($results.InstNameHits)")
    $rep.Add("  Recycle Bin deleted-name hits:           $($results.BinHits)")
    $rep.Add("  Deleted mod jars in Recycle Bin:         $($results.BinModHits)")
    $rep.Add("  Deleted logs/folders in Recycle Bin:    $($results.BinLogHits)")
    $rep.Add("  Deleted logs recovered & scanned:        $($results.BinLogsRecovered)")
    $rep.Add("  Deleted-jar metadata hits:               $($results.BinMetaHits)")
    $rep.Add("  UserAssist hits:                         $($results.UAHits)")
    $rep.Add("  Jump list hits:                          $($results.JumpHits)")
    $rep.Add("  Running Java processes:                  $($results.ProcChecked)")
    $rep.Add("  Java command-line hits:                  $($results.ProcHits)")
    $rep.Add("  Launcher profiles read:                  $($results.ProfChecked)")
    $rep.Add("  Client config folders found:             $($results.CfgHits)")
    $rep.Add("  Run dialog / typed path hits:            $($results.RunHits)")
    $rep.Add("  Browser URL hits:                        $($results.BrowserHits)")
    $rep.Add("  Paths that could not be read:            $($ctx.ReadErrorCount.Count)")
    if ($ctx.Forensics) {
        $rep.Add("  Logs recovered from shadow copies:       $($results.ShadowLogsRecovered)")
        $rep.Add("  USN journal hits:                        $($results.UsnHits)")
    }
    $rep.Add("  User profile(s) checked:                 $(($ctx.UserHomes) -join ', ')")
    if ($results.KeywordCounts.Count -gt 0) {
        $top = ($results.KeywordCounts.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 15 | ForEach-Object { "$($_.Key) x$($_.Value)" }) -join ', '
        $rep.Add("  Most common matches: $top")
    }
    if ($results.Failed.Count -gt 0) { $rep.Add("  Could not copy $($results.Failed.Count) file(s), see the end of this report.") }
    $rep.Add("")

    # Remember where the rollup belongs (right after the summary)
    $rollupAt = $rep.Count

    $rep.Add("== Timeline (newest first: one view of when things happened) ==")
    $rep.Add("  A bucket-per-check report hides the order. Here 'logs deleted 19:02, config written 19:03' is visible.")
    if ($ctx.Timeline.Count -eq 0) {
        $rep.Add('  no timestamped events collected')
    } else {
        $tl = @($ctx.Timeline | Sort-Object Time -Descending)
        foreach ($ev in ($tl | Select-Object -First 200)) {
            $rep.Add(("  {0}  {1,-14} {2}" -f $ev.Time.ToString('yyyy-MM-dd HH:mm:ss'), $ev.Kind, $ev.What))
        }
        if ($tl.Count -gt 200) { $rep.Add("  ... $($tl.Count - 200) more events not shown") }
    }
    $rep.Add("")

    $rep.Add("== Launchers / clients found on this PC ==")
    foreach ($x in $results.Launchers) { $rep.Add($x) }
    $rep.Add("")

    $rep.Add("== Cheat-looking files and folders (names only) ==")
    if ($results.NameHitList.Count -eq 0) { $rep.Add('  none found') } else { foreach ($x in $results.NameHitList) { $rep.Add($x) } }
    $rep.Add("")

    $rep.Add("== Files copied: $($results.Copied.Count) ==")
    foreach ($c in $results.Copied) { $rep.Add("  $($c.Name)   (modified $($c.Time))   from $($c.Source)") }
    $rep.Add("")

    $rep.Add("== Keyword hits in logs and chat ==")
    $rep.Add("  [LOG ] = the game/mod itself wrote the line (startup, mod list, errors).")
    $rep.Add("  [CHAT] = a player typed it. It is usually someone else talking, so it is not proof")
    $rep.Add("          the scanned player cheated; use it as a lead about what was discussed.")
    foreach ($x in $results.Hits) { $rep.Add($x) }
    $rep.Add("")

    $rep.Add("== Loaded mods (Fabric/Quilt lists and Forge/NeoForge log lines) ==")
    foreach ($x in $results.Mods) { $rep.Add($x) }
    $rep.Add("")

    $rep.Add("== Jar files in mods folders (.disabled = not loaded, hidden files included) ==")
    foreach ($x in $results.Jars) { $rep.Add($x) }
    if ($ctx.DeepJars) {
        $rep.Add("  (metadata read from $($results.JarsOpened) jar(s); a metadata hit under a harmless filename is a renamed cheat.")
        $rep.Add("   Class package names and java-agent manifests are also checked, so editing the metadata does not hide them.)")
    } else {
        $rep.Add("  (jar contents were not opened; run with -DeepJars to read mod metadata, class packages and nested jars)")
    }
    $rep.Add("")

    $rep.Add("== Resource packs (a renamed zip is still read; only see-through blocks are judged) ==")
    foreach ($x in $results.Packs) { $rep.Add($x) }
    $rep.Add("")

    $rep.Add("== Installed versions ==")
    foreach ($x in $results.Versions) { $rep.Add($x) }
    $rep.Add("")

    $rep.Add("== Crash reports (loaded mod lists that survive deleted logs) ==")
    foreach ($x in $results.Crash) { $rep.Add($x) }
    $rep.Add("")

    $rep.Add("== Names inside instances (config folders and other leftovers) ==")
    foreach ($x in $results.InstanceNames) { $rep.Add($x) }
    $rep.Add("")

    $rep.Add("== Client config folders outside an instance (AppData / user folder) ==")
    foreach ($x in $results.ClientConfigs) { $rep.Add($x) }
    $rep.Add("")

    $rep.Add("== Recycle Bin (deleted files: original path + delete time) ==")
    foreach ($x in $results.RecycleBin) { $rep.Add($x) }
    if ($results.RecycleBinMods.Count -gt 0) {
        $rep.Add("  -- deleted mod jars (any name; a renamed cheat can hide here) --")
        foreach ($x in $results.RecycleBinMods) { $rep.Add($x) }
    }
    if ($results.RecycleBinLogs.Count -gt 0) {
        $rep.Add("  -- deleted logs / Minecraft folders (proof they were removed; $($results.BinLogsRecovered) log(s) recovered and scanned) --")
        foreach ($x in $results.RecycleBinLogs) { $rep.Add($x) }
    }
    if ($results.RecycleBinMeta.Count -gt 0) {
        $rep.Add("  -- deleted jars whose own metadata names a cheat --")
        foreach ($x in $results.RecycleBinMeta) { $rep.Add($x) }
    }
    $rep.Add("")

    $rep.Add("== UserAssist (files/programs started from Explorer, survives deletion) ==")
    foreach ($x in $results.UserAssist) { $rep.Add($x) }
    $rep.Add("")

    $rep.Add("== Run dialog and typed paths (what was typed into Win+R / the address bar) ==")
    foreach ($x in $results.RunDialog) { $rep.Add($x) }
    $rep.Add("")

    $rep.Add("== Jump lists (recently opened files, survives deletion) ==")
    foreach ($x in $results.JumpLists) { $rep.Add($x) }
    $rep.Add("")

    $rep.Add("== Browser history (URLs only; a downloaded client leaves a URL behind) ==")
    foreach ($x in $results.BrowserHistory) { $rep.Add($x) }
    $rep.Add("")

    $rep.Add("== Recent files (Windows Recent list, shortcut names and targets) ==")
    foreach ($x in $results.RecentFiles) { $rep.Add($x) }
    $rep.Add("")

    $rep.Add("== Prefetch (programs that were run, even if deleted later) ==")
    foreach ($x in $results.Prefetch) { $rep.Add($x) }
    $rep.Add("")

    $rep.Add("== Running java / javaw processes (command lines show -javaagent and mods paths) ==")
    foreach ($x in $results.JavaProcesses) { $rep.Add($x) }
    $rep.Add("")

    $rep.Add("== Launcher profiles (launcher_profiles.json: last version and java args) ==")
    foreach ($x in $results.LauncherProfiles) { $rep.Add($x) }
    $rep.Add("")

    $rep.Add("== Volume Shadow Copies (old snapshots of the disk) ==")
    if ($results.ShadowCopies.Count -eq 0) { $rep.Add('  not checked (run with -Forensics as administrator)') } else { foreach ($x in $results.ShadowCopies) { $rep.Add($x) } }
    $rep.Add("")

    $rep.Add("== NTFS change journal (created/deleted/renamed names) ==")
    if ($results.UsnJournal.Count -eq 0) { $rep.Add('  not checked (run with -Forensics as administrator)') } else { foreach ($x in $results.UsnJournal) { $rep.Add($x) } }
    $rep.Add("")

    $rep.Add("== Paths that could not be read (access denied / locked / gone) ==")
    if ($ctx.ReadErrorCount.Count -eq 0) { $rep.Add('  none') } else {
        foreach ($x in $ctx.ReadErrors) { $rep.Add($x) }
        if ($ctx.ReadErrorCount.Count -gt $ctx.ReadErrors.Count) { $rep.Add("  ... $($ctx.ReadErrorCount.Count - $ctx.ReadErrors.Count) more not shown") }
    }
    if ($results.Failed.Count -gt 0) {
        $rep.Add("")
        $rep.Add("== Could not copy ==")
        foreach ($x in $results.Failed) { $rep.Add("  $x") }
    }

    # ---- Findings at a glance ----
    $rollupLines = [string[]]@(Get-RollupLines $rep)
    $rep.InsertRange([Math]::Min($rollupAt, $rep.Count), $rollupLines)

    return $rep
}

function Build-JsonReport([ScanContext] $ctx, [hashtable] $results) {
    $json = @{
        version = $ctx.Version
        computer = $ctx.ComputerName
        user = $env:USERNAME
        isAdmin = $ctx.IsAdmin
        scriptSha256 = $ctx.ScriptHash
        runStarted = $ctx.RunStart.ToString('o')
        runFinished = (Get-Date).ToString('o')
        flags = @{
            Quick = $ctx.Quick
            Forensics = $ctx.Forensics
            DeepJars = $ctx.DeepJars
            NoZip = $ctx.NoZip
            MaxLogLines = $ctx.MaxLogLines
        }
        summary = @{
            logHits = $results.LogHits
            chatHits = $results.ChatHits
            flaggedMods = $results.FlaggedMods
            flaggedJars = $results.FlaggedJars
            flaggedVersions = $results.FlaggedVers
            packsChecked = $results.PacksChecked
            packFindings = $results.PackFindings
            nameHitCount = $results.NameHitCount
            crashHits = $results.CrashHits
            crashFiles = $results.CrashFiles
            crashCopied = $results.CrashCopied
            instanceNameHits = $results.InstNameHits
            binHits = $results.BinHits
            binModHits = $results.BinModHits
            binLogHits = $results.BinLogHits
            binLogsRecovered = $results.BinLogsRecovered
            binMetaHits = $results.BinMetaHits
            uaHits = $results.UAHits
            jumpHits = $results.JumpHits
            procChecked = $results.ProcChecked
            procHits = $results.ProcHits
            profChecked = $results.ProfChecked
            cfgHits = $results.CfgHits
            runHits = $results.RunHits
            browserHits = $results.BrowserHits
            readErrorCount = $ctx.ReadErrorCount.Count
            shadowLogsRecovered = $results.ShadowLogsRecovered
            usnHits = $results.UsnHits
            userProfilesChecked = @($ctx.UserHomes)
            topMatches = if ($results.KeywordCounts.Count -gt 0) { ($results.KeywordCounts.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 15 | ForEach-Object { @{ keyword = $_.Key; count = $_.Value } }) } else { @() }
            failedCopies = $results.Failed.Count
        }
        timeline = @($ctx.Timeline | Sort-Object Time -Descending | Select-Object -First 200 | ForEach-Object {
            @{ time = $_.Time.ToString('o'); kind = $_.Kind; what = $_.What; sourcePath = $_.SourcePath }
        })
        launchers = $results.Launchers
        nameHits = $results.NameHitList
        copiedFiles = @($results.Copied | ForEach-Object {
            @{ name = $_.Name; source = $_.Source; time = $_.Time.ToString('o'); extension = $_.Extension; size = $_.Size; hash = $_.Hash }
        })
        logHits = $results.Hits
        loadedMods = $results.Mods
        modJars = $results.Jars
        resourcePacks = $results.Packs
        versions = $results.Versions
        crashReports = $results.Crash
        instanceNames = $results.InstanceNames
        clientConfigs = $results.ClientConfigs
        recycleBin = $results.RecycleBin
        recycleBinMods = $results.RecycleBinMods
        recycleBinLogs = $results.RecycleBinLogs
        recycleBinMeta = $results.RecycleBinMeta
        userAssist = $results.UserAssist
        runDialog = $results.RunDialog
        jumpLists = $results.JumpLists
        browserHistory = $results.BrowserHistory
        recentFiles = $results.RecentFiles
        prefetch = $results.Prefetch
        javaProcesses = $results.JavaProcesses
        launcherProfiles = $results.LauncherProfiles
        shadowCopies = $results.ShadowCopies
        usnJournal = $results.UsnJournal
        readErrors = $ctx.ReadErrors
        failedCopiesList = $results.Failed
    }
    return $json | ConvertTo-Json -Depth 10 -Compress
}

function Write-Reports([ScanContext] $ctx, [hashtable] $results, [string] $outDir, [bool] $noZip, [string] $compName, [switch] $whatIf) {
    $reportTxt = Join-Path $outDir 'report.txt'
    $reportJson = Join-Path $outDir 'report.json'
    $manifestTxt = Join-Path $outDir 'manifest.txt'

    $textReport = Build-TextReport $ctx $results
    $jsonReport = Build-JsonReport $ctx $results

    if (-not $whatIf) {
        try {
            $repText = [string]::Join([Environment]::NewLine, $textReport)
            [IO.File]::WriteAllText($reportTxt, $repText, (New-Object Text.UTF8Encoding($false)))
            [IO.File]::WriteAllText($reportJson, $jsonReport, (New-Object Text.UTF8Encoding($false)))
        } catch {
            Write-Host "Could not write report files: $($_.Exception.Message)" -ForegroundColor Red
            throw
        }
    }

    # Compute report hash for manifest
    $reportSha = ''
    if (-not $whatIf) {
        try { $reportSha = (Get-FileHash -LiteralPath $reportTxt -Algorithm SHA256 -ErrorAction Stop).Hash } catch {}
    }

    $swUsed = @()
    if ($ctx.Quick) { $swUsed += '-Quick' }
    if ($ctx.Forensics) { $swUsed += '-Forensics' }
    if ($ctx.DeepJars) { $swUsed += '-DeepJars' }
    if ($ctx.NoZip) { $swUsed += '-NoZip' }
    if ($ctx.HasSince) { $swUsed += ("-Since " + $ctx.SinceTime.ToString('yyyy-MM-ddTHH:mm:ss')) }
    if ($ctx.MaxLogLines -ne 300000) { $swUsed += "-MaxLogLines $($ctx.MaxLogLines)" }
    if ($swUsed.Count -eq 0) { $swUsed = @('(none)') }

    $manifestLines = New-ManifestText $results.Copied $ctx.Version $compName $ctx.ScriptHash $reportSha ($swUsed -join ' ') $ctx.RunStart

    if (-not $whatIf) {
        try {
            [IO.File]::WriteAllText($manifestTxt, ([string]::Join([Environment]::NewLine, $manifestLines)), (New-Object Text.UTF8Encoding($false)))
        } catch {
            Write-Host "Could not write the evidence manifest: $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }

    # Zip results
    $zipOk = $false
    $zipPath = $null
    if (-not $noZip -and -not $whatIf) {
        $zipPath = Join-Path (Split-Path -Parent $outDir) ("AerionScanner_Results_{0}_{1}.zip" -f $compName, (Get-Date -Format 'yyyyMMdd-HHmmss'))
        $zipTmp = "$zipPath.tmp"
        try {
            $totalBytes = 0
            try { $totalBytes = (Get-ChildItem -LiteralPath $outDir -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum } catch {}
            if ($totalBytes -gt 1.8GB) {
                Write-Host 'Warning: the results are larger than 1.8 GB. Zipping may fail; the folder can be sent as-is.' -ForegroundColor Yellow
            }
            if (Test-Path -LiteralPath $zipTmp) { Remove-Item -LiteralPath $zipTmp -Force -ErrorAction Stop }
            Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
            [IO.Compression.ZipFile]::CreateFromDirectory($outDir, $zipTmp, [IO.Compression.CompressionLevel]::Optimal, $false)
            Move-Item -LiteralPath $zipTmp -Destination $zipPath -Force -ErrorAction Stop
            $zipOk = $true
        } catch {
            Write-Host "Could not create $zipPath : $($_.Exception.Message)" -ForegroundColor Red
            Write-Host 'Close the old zip if it is open and run again, or send the results folder instead.'
            if (Test-Path -LiteralPath $zipTmp) { Remove-Item -LiteralPath $zipTmp -Force -ErrorAction SilentlyContinue }
        }
    }

    return @{ TextReport = $reportTxt; JsonReport = $reportJson; Manifest = $manifestTxt; ZipPath = $zipPath; ZipOk = $zipOk }
}

Export-ModuleMember -Function Get-RollupLines, New-ManifestText, Build-TextReport, Build-JsonReport, Write-Reports