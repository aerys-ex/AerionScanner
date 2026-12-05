#Requires -Version 5.1

# AerionScanner Collectors
# All file system scanning, log copying, jar inspection, resource pack analysis, etc.

using module ..\Types\Types.psm1
using module ..\Detectors\Detectors.psm1

# Module-level state for walk pruning
$script:walkPrune = @(
    'assets','libraries','versions','logs','crash-reports','screenshots','saves','resourcepacks',
    'shaderpacks','mods','config','node_modules','.git','bin','obj','.gradle','.cache',
    'Windows','Users','$Recycle.Bin','System Volume Information','Program Files','Program Files (x86)',
    'ProgramData','Recovery','PerfLogs','$WinREAgent','Windows.old','$SysReset','$Windows.~BT',
    '$Windows.~WS','MSOCache','Config.Msi',
    'site-packages','__pycache__','.venv','venv','.npm','npm-cache','.pnpm-store','.cargo','.rustup',
    'WinSxS','assembly','Installer','packages','dist','target','vendor','.vs','.idea','.vscode',
    'Temp','tmp','pkgs','.conda','anaconda3','miniconda3','Lib','Scripts','include'
)

$script:instanceMarkers = @('logs','mods','versions','crash-reports')

function Get-WalkPrune { return $script:walkPrune }
function Get-InstanceMarkers { return $script:instanceMarkers }

# ======================================================================
# Folder Walking Helpers
# ======================================================================
function Get-SubDirs([string] $path, [string] $what, [System.Collections.Generic.List[string]] $readErrors, $readErrorCount, [hashtable] $readErrSeen) {
    $isRef = $readErrorCount -is [System.Management.Automation.PSReference]
    $isHash = $readErrorCount -is [hashtable] -and $readErrorCount.ContainsKey('Count')
    
    $out = New-Object System.Collections.Generic.List[string]
    try {
        foreach ($d in ([IO.DirectoryInfo]::new($path)).GetDirectories()) {
            if (($d.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
            $out.Add($d.FullName)
        }
    } catch {
        if ($isRef) { Add-ReadError $path $what $readErrors $readErrorCount $readErrSeen }
        elseif ($isHash) { $readErrorCount.Count++; Add-ReadError $path $what $readErrors (New-Object System.Management.Automation.PSReference $readErrorCount.Count) $readErrSeen }
        else { Add-ReadError $path $what $readErrors $readErrorCount $readErrSeen }
    }
    return $out
}

function Find-NamedDirs([string] $start, [string[]] $names, [int] $maxDepth, [string] $what, [System.Collections.Generic.List[string]] $readErrors, $readErrorCount, [hashtable] $readErrSeen) {
    $hits  = New-Object System.Collections.Generic.List[string]
    $queue = New-Object System.Collections.Generic.Queue[object]
    $queue.Enqueue(@($start, 0))
    while ($queue.Count -gt 0) {
        $cur = $queue.Dequeue()
        $dir = $cur[0]; $depth = $cur[1]
        if ($depth -ge $maxDepth) { continue }
        foreach ($d in (Get-SubDirs $dir $what $readErrors $readErrorCount $readErrSeen)) {
            $leaf = [IO.Path]::GetFileName($d)
            if ($names -contains $leaf) { $hits.Add($d) }
            if ($script:walkPrune -notcontains $leaf) { $queue.Enqueue(@($d, $depth + 1)) }
        }
    }
    return $hits
}

function Test-InstanceFolder([string] $dir) {
    foreach ($m in $script:instanceMarkers) {
        if ([IO.Directory]::Exists((Join-Path $dir $m))) { return $true }
    }
    return $false
}

function Get-InstLabel([string] $p) {
    $leaf = Split-Path $p -Leaf
    if ($leaf -eq '.minecraft' -or $leaf -eq 'minecraft') {
        $pp = Split-Path (Split-Path $p -Parent) -Leaf
        if ($pp -and $pp -ne 'Roaming' -and $pp -ne $env:USERNAME) { $leaf = "$pp-$leaf" }
    }
    $leaf = $leaf.TrimStart('.')
    if (-not $leaf) { $leaf = 'minecraft' }
    return ($leaf -replace '[\\/:*?"<>|]', '_')
}

function Get-Label([string] $logsDir) {
    return (Get-InstLabel (Split-Path $logsDir -Parent))
}

function Add-ReadError([string] $path, [string] $what, [System.Collections.Generic.List[string]] $readErrors, $readErrorCount, [hashtable] $readErrSeen) {
    $isRef = $readErrorCount -is [System.Management.Automation.PSReference]
    $isHash = $readErrorCount -is [hashtable] -and $readErrorCount.ContainsKey('Count')
    $key = "$what|$path"
    if ($readErrSeen.ContainsKey($key)) { return }
    $readErrSeen[$key] = $true
    if ($isRef) { $readErrorCount.Value++ }
    elseif ($isHash) { $readErrorCount.Count++ }
    if ($readErrors.Count -lt 50) { $readErrors.Add("  ${what}: $path") }
}

function Add-ReadErrors($errs, [string] $what, [System.Collections.Generic.List[string]] $readErrors, $readErrorCount, [hashtable] $readErrSeen) {
    $isRef = $readErrorCount -is [System.Management.Automation.PSReference]
    $isHash = $readErrorCount -is [hashtable] -and $readErrorCount.ContainsKey('Count')
    foreach ($e in @($errs)) {
        if (-not $e) { continue }
        $t = $e.TargetObject
        if (-not $t) { $t = $e.CategoryInfo.TargetName }
        if (-not $t) { $t = $e.Exception.Message }
        if ($isRef) { Add-ReadError ([string]$t) $what $readErrors $readErrorCount $readErrSeen }
        elseif ($isHash) { Add-ReadError ([string]$t) $what $readErrors $readErrorCount $readErrSeen }
        else { Add-ReadError ([string]$t) $what $readErrors $readErrorCount $readErrSeen }
    }
}

function Add-Timeline([object] $when, [string] $kind, [string] $what, [string] $source, [System.Collections.Generic.List[TimelineEvent]] $timeline) {
    if (-not $when) { return }
    $dt = $when -as [DateTime]
    if (-not $dt -or $dt.Year -lt 2000) { return }
    $timeline.Add([TimelineEvent]::new($dt, $kind, $what, $source))
}

# ======================================================================
# Log Collection
# ======================================================================
function Test-Since([ScanContext] $ctx, $item) {
    if (-not $ctx.HasSince) { return $true }
    $t = $null
    if ($item -is [DateTime]) { $t = $item }
    elseif ($null -ne $item) {
        try {
            $prop = $item.PSObject.Properties['LastWriteTime']
            if ($prop) { $t = $prop.Value }
        } catch {}
    }
    if (-not $t) { return $true }
    return ($t -ge $ctx.SinceTime)
}

function Copy-Safe($src, $dest, $time) {
    try { Copy-Item -LiteralPath $src -Destination $dest -ErrorAction Stop; return $true } catch {}
    $in = $null; $o = $null
    try {
        $in = New-Object IO.FileStream($src, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        $o  = [IO.File]::Create($dest)
        $in.CopyTo($o)
        $o.Close(); $o = $null
        (Get-Item -LiteralPath $dest).LastWriteTime = $time
        return $true
    } catch { return $false }
    finally {
        if ($o)  { try { $o.Dispose() }  catch {} }
        if ($in) { try { $in.Dispose() } catch {} }
    }
}

function Get-LogText($path, $ext) {
    if ($ext -eq '.gz') {
        $fs = $null; $gz = $null; $sr = $null
        try {
            $fs = [IO.File]::OpenRead($path)
            $gz = New-Object IO.Compression.GZipStream($fs, [IO.Compression.CompressionMode]::Decompress)
            $sr = New-Object IO.StreamReader($gz, [Text.Encoding]::UTF8)
            return $sr.ReadToEnd()
        } catch { return $null }
        finally {
            if ($sr) { try { $sr.Dispose() } catch {} }
            elseif ($gz) { try { $gz.Dispose() } catch {} }
            elseif ($fs) { try { $fs.Dispose() } catch {} }
        }
    }
    try { return [IO.File]::ReadAllText($path, [Text.Encoding]::UTF8) } catch { return $null }
}

function Collect-Logs([ScanContext] $ctx, [string[]] $roots, [int] $recentCount, [string] $logsOut, [string] $otherHome) {
    if (-not $roots -or $roots.Count -eq 0) {
        return @{ Copied = @(); Failed = @(); LogDirs = @() }
    }
    $logDirs = @(foreach ($r in $roots) {
        Find-NamedDirs $r @('logs') 6 'logs folder search' $ctx.ReadErrors $ctx.ReadErrorCount $ctx.ReadErrSeen
    }) | Sort-Object -Unique

    $logs = @(foreach ($d in $logDirs) {
        $label = Get-Label $d
        if ($otherHome -and $d.StartsWith($otherHome, [StringComparison]::OrdinalIgnoreCase)) {
            $label = "$(Split-Path $otherHome -Leaf)-$label"
        }
        Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue -ErrorVariable +logFileErrs |
            Where-Object { $_.Extension -eq '.log' -or $_.Extension -eq '.gz' } |
            ForEach-Object { $_ | Add-Member -NotePropertyName Instance -NotePropertyValue $label -PassThru }
    }) | Sort-Object FullName -Unique
    if ($ctx.HasSince) { $logs = @($logs | Where-Object { Test-Since $ctx $_ }) }

    Add-ReadErrors $logFileErrs 'logs listing' $ctx.ReadErrors $ctx.ReadErrorCount $ctx.ReadErrSeen

    # Pick the newest logs *inside each logs folder*. A single global top-N lets
    # one instance (or a launcher's own logs) crowd out another instance
    # completely, leaving that instance with only latest.log.
    $picked = @()
    foreach ($g in @($logs | Group-Object -Property DirectoryName)) {
        $items  = @($g.Group)
        $recent = @($items | Sort-Object LastWriteTime -Descending | Select-Object -First $recentCount)
        $latest = @($items | Where-Object { $_.Name -eq 'latest.log' })
        $picked += @(@($recent) + @($latest) | Sort-Object FullName -Unique)
    }
    $picked = @($picked | Sort-Object FullName -Unique)
    Write-Host "Collecting $($picked.Count) log file(s) from $(@($logDirs).Count) logs folder(s)..."

    $copied = @()
    $failed = @()
    $i = 0
    foreach ($f in $picked) {
        $i++
        $name = ('{0}-{1}-{2}' -f $i, $f.Instance, $f.Name) -replace '[\\/:*?"<>|]', '_'
        if ($name.Length -gt 100) { $name = $name.Substring(0, 100) }
        $dest = Join-Path $logsOut $name
        if ($ctx.WhatIf) {
            # Preview: read the original in place, write nothing.
            $copied += [CollectedFile]::new($f.FullName, $name, $f.FullName, $f.LastWriteTime, $f.Extension, $f.Length)
            Add-Timeline $f.LastWriteTime 'log' "$($f.Name) last written ($($f.FullName))" $f.FullName $ctx.Timeline
        } elseif (Copy-Safe $f.FullName $dest $f.LastWriteTime) {
            try { (Get-Item -LiteralPath $dest -Force).Attributes = [IO.FileAttributes]::Normal } catch {}
            $size = (New-Object IO.FileInfo $dest).Length
            $copied += [CollectedFile]::new($dest, $name, $f.FullName, $f.LastWriteTime, $f.Extension, $size)
            Add-Timeline $f.LastWriteTime 'log' "$($f.Name) last written ($($f.FullName))" $f.FullName $ctx.Timeline
        } else { $failed += $f.FullName }
    }
    return @{ Copied = $copied; Failed = $failed; LogDirs = $logDirs }
}

# ======================================================================
# Volume Shadow Copies (-Forensics)
# ======================================================================
function Collect-ShadowCopies([ScanContext] $ctx, [bool] $isAdmin, [string[]] $shadowRoots, [string] $logsOut) {
    $secShadow = New-Object System.Collections.Generic.List[string]
    $shadowCopies = @()
    $shadowLogsRecovered = 0

    if (-not $ctx.Forensics) { return @{ Section = $secShadow; Recovered = 0 } }
    if (-not $isAdmin) {
        $secShadow.Add('  skipped: -Forensics needs administrator (use RunSS-Forensics.bat).')
        return @{ Section = $secShadow; Recovered = 0 }
    }

    try {
        $vss = @(& vssadmin list shadows 2>$null)
        foreach ($line in $vss) {
            if ($line -match 'HarddiskVolumeShadowCopy(\d+)') {
                $idx = [int]$matches[1]
                if (-not ($shadowCopies | Where-Object { $_.Index -eq $idx })) {
                    $shadowCopies += [pscustomobject]@{ Index = $idx; Created = 'unknown' }
                }
            } elseif ($shadowCopies.Count -gt 0 -and $line -match '(?i)creation time[: ]+(.+)$') {
                $shadowCopies[-1].Created = $matches[1].Trim()
            }
        }
    } catch {}

    if ($shadowCopies.Count -eq 0) {
        $secShadow.Add('  no shadow copies exist on this PC (System Restore is off or never ran).')
    } else {
        foreach ($sc in $shadowCopies) {
            $prefix = "\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy$($sc.Index)\"
            $secShadow.Add("  -- shadow copy $($sc.Index)  (created: $($sc.Created))")
            $foundInCopy = 0
            foreach ($lr in $shadowRoots) {
                if ($lr -notmatch '^([A-Za-z]):\\(.*)$') { continue }
                $sroot = $prefix + $matches[2]
                $slogs = Join-Path $sroot 'logs'
                try {
                    if ([IO.Directory]::Exists($slogs)) {
                        $files = @([IO.Directory]::GetFiles($slogs) | Where-Object { $_ -match '(?i)\.(log|log\.gz)$' } |
                            Sort-Object { [IO.File]::GetLastWriteTime($_) } -Descending | Select-Object -First 3)
                        foreach ($sf in $files) {
                            $leaf = [IO.Path]::GetFileName($sf)
                            $label = (($sroot -split '\\')[-1]).TrimStart('.')
                            if (-not $label) { $label = 'minecraft' }
                            $name = ('shadow{0}-{1}-{2}' -f $sc.Index, $label, $leaf) -replace '[\\/:*?"<>|]', '_'
                            if ($name.Length -gt 100) { $name = $name.Substring(0, 100) }
                            $dest = Join-Path $logsOut $name
                            $when = [IO.File]::GetLastWriteTime($sf)
                            if (-not (Test-Since $ctx $when)) { continue }
                            if ($ctx.WhatIf) {
                                $ctx.Copied.Add([CollectedFile]::new($sf, $name, $sf, $when, [IO.Path]::GetExtension($leaf), 0))
                                $shadowLogsRecovered++
                                $foundInCopy++
                                $secShadow.Add("     would recover $leaf  (from $sroot\logs)")
                                Add-Timeline $when 'shadow copy' "$leaf from $sroot\logs" $sf $ctx.Timeline
                            } elseif (Copy-Safe $sf $dest $when) {
                                $size = (New-Object IO.FileInfo $dest).Length
                                $ctx.Copied += [CollectedFile]::new($dest, $name, $sf, $when, [IO.Path]::GetExtension($leaf), $size)
                                $shadowLogsRecovered++
                                $foundInCopy++
                                $secShadow.Add("     recovered $leaf  (from $sroot\logs)")
                                Add-Timeline $when 'shadow copy' "$leaf from $sroot\logs" $sf $ctx.Timeline
                            }
                        }
                    }
                    $smods = Join-Path $sroot 'mods'
                    if ([IO.Directory]::Exists($smods)) {
                        $jars = @([IO.Directory]::GetFiles($smods) | Where-Object {
                            if ($_ -notmatch '(?i)\.jar(\.disabled)?$') { return $false }
                            try { return (Test-Since $ctx ([IO.File]::GetLastWriteTime($_))) } catch { return $true }
                        })
                        if ($jars.Count -gt 0) {
                            $foundInCopy++
                            $secShadow.Add("     mods folder with $($jars.Count) jar(s): $smods")
                            foreach ($j in $jars) {
                                $jn = Split-Path $j -Leaf
                                $jk = Test-HitFast $jn
                                if ($jk) { $secShadow.Add("       $jn  <-- FLAGGED ($jk)") }
                            }
                        }
                    }
                } catch {}
            }
            if ($foundInCopy -eq 0) { $secShadow.Add('     no readable Minecraft logs or mods in this copy') }
        }
    }
    return @{ Section = $secShadow; Recovered = $shadowLogsRecovered }
}

# ======================================================================
# Recycle Bin
# ======================================================================
function Read-RecycleInfo([string] $path) {
    try {
        $b = [IO.File]::ReadAllBytes($path)
        if ($b.Length -lt 28) { return $null }
        $ver   = [BitConverter]::ToInt64($b, 0)
        $bytes = [BitConverter]::ToInt64($b, 8)
        $ft    = [BitConverter]::ToInt64($b, 16)
        $when  = $null
        try { $when = [DateTime]::FromFileTime($ft) } catch {}
        if ($ver -ge 2) {
            $len = [BitConverter]::ToInt32($b, 24)
            if ($len -le 0 -or $len -gt 32767) { return $null }
            $avail = [int](($b.Length - 28) / 2)
            if ($len -gt $avail) { $len = $avail }
            $orig = [Text.Encoding]::Unicode.GetString($b, 28, $len * 2).TrimEnd([char]0)
        } else {
            $n = [Math]::Min(520, $b.Length - 28)
            $orig = [Text.Encoding]::Unicode.GetString($b, 28, $n).TrimEnd([char]0)
        }
        return [pscustomobject]@{ Path = $orig; Deleted = $when; Bytes = $bytes }
    } catch { return $null }
}

function Collect-RecycleBin([ScanContext] $ctx, [bool] $deepJars, [string] $logsOut) {
    $secBin = New-Object System.Collections.Generic.List[string]
    $secBinMods = New-Object System.Collections.Generic.List[string]
    $secBinLogs = New-Object System.Collections.Generic.List[string]
    $secBinMeta = New-Object System.Collections.Generic.List[string]
    $binHits = 0; $binChecked = 0; $binModHits = 0; $binLogHits = 0; $binMetaHits = 0; $binLogsRecovered = 0

    $binDirs = New-Object System.Collections.Generic.List[string]
    foreach ($drive in [IO.DriveInfo]::GetDrives()) {
        if (-not $drive.IsReady) { continue }
        if ($drive.DriveType -ne 'Fixed' -and $drive.DriveType -ne 'Removable') { continue }
        $rb = Join-Path $drive.RootDirectory.FullName '$Recycle.Bin'
        if (Test-Path -LiteralPath $rb) { $binDirs.Add($rb) }
    }

    foreach ($rb in $binDirs) {
        foreach ($sid in (Get-ChildItem -LiteralPath $rb -Directory -Force -ErrorAction SilentlyContinue -ErrorVariable +binErrs)) {
            foreach ($it in (Get-ChildItem -LiteralPath $sid.FullName -File -Force -Filter '$I*' -ErrorAction SilentlyContinue -ErrorVariable +binErrs)) {
                $binChecked++
                $info = Read-RecycleInfo $it.FullName
                if (-not $info -or -not $info.Path) { continue }
                if (-not (Test-Since $ctx $info.Deleted)) { continue }
                $k = Test-HitFast $info.Path
                if ($k) {
                    $binHits++
                    if ($secBin.Count -lt 200) {
                        $secBin.Add("  $($info.Path)  (deleted $($info.Deleted), match: $k, $([math]::Round($info.Bytes / 1KB, 1)) KB)")
                    }
                    Add-Timeline $info.Deleted 'deleted' "$($info.Path) (match: $k)" $info.Path $ctx.Timeline
                }
                $isLogItem = ($info.Path -match '(?i)[\\/]logs[\\/][^\\/]*\.log(\.gz)?$' -or $info.Path -match '(?i)[\\/]logs$')
                $isMcItem  = ($info.Path -match '(?i)[\\/](\.minecraft|minecraft|mods|crash-reports|config)$')
                $rpath = Join-Path (Split-Path $it.FullName -Parent) ('$R' + $it.Name.Substring(2))
                $rIsFile = $false; $rIsDir = $false
                try { $rIsFile = [IO.File]::Exists($rpath); $rIsDir = [IO.Directory]::Exists($rpath) } catch {}

                if ($isLogItem -or $isMcItem) {
                    $binLogHits++
                    if ($secBinLogs.Count -lt 100) { $secBinLogs.Add("  $($info.Path)  (deleted $($info.Deleted))") }
                    Add-Timeline $info.Deleted 'deleted folder' $info.Path $info.Path $ctx.Timeline
                    $recovered = @()
                    if ($rIsFile -and $isLogItem) {
                        $recovered += Get-Item -LiteralPath $rpath -Force
                    } elseif ($rIsDir) {
                        $recovered += Get-ChildItem -LiteralPath $rpath -File -Recurse -Depth 3 -Force -ErrorAction SilentlyContinue |
                            Where-Object { $_.Extension -eq '.log' -or $_.Extension -eq '.gz' } |
                            Sort-Object LastWriteTime -Descending | Select-Object -First 15
                        foreach ($rj in (Get-ChildItem -LiteralPath $rpath -File -Recurse -Depth 3 -Force -ErrorAction SilentlyContinue |
                            Where-Object { $_.Name -match '(?i)\.jar(\.disabled)?$' } | Select-Object -First 50)) {
                            $jn = $rj.Name
                            $jk = Test-HitFast $jn
                            if ($jk) {
                                $binModHits++
                                if ($secBinMods.Count -lt 50) {
                                    $secBinMods.Add("  $($info.Path) -> $jn  (deleted $($info.Deleted), match: $jk)")
                                }
                            }
                            if ($deepJars) {
                                foreach ($fnd in (Get-JarFindings (Get-JarMeta $rj.FullName) $jn)) {
                                    $binMetaHits++
                                    if ($secBinMeta.Count -lt 50) { $secBinMeta.Add("  $($info.Path) -> $jn  $fnd") }
                                }
                            }
                        }
                    }
                    foreach ($rf in $recovered) {
                        if ($rf.Extension -ne '.log' -and $rf.Extension -ne '.gz') { continue }
                        $rname = ('recycle-{0}-{1}' -f ($ctx.Copied.Count + 1), $rf.Name) -replace '[\\/:*?"<>|]', '_'
                        if ($rname.Length -gt 100) { $rname = $rname.Substring(0, 100) }
                        $rdest = Join-Path $logsOut $rname
                        if ($ctx.WhatIf) {
                            $ctx.Copied.Add([CollectedFile]::new($rf.FullName, $rname, "$($rf.FullName) (deleted from $($info.Path))", $info.Deleted, $rf.Extension, 0))
                            $binLogsRecovered++
                            Add-Timeline $info.Deleted 'recovered log' "$($rf.Name) from $($info.Path)" $rf.FullName $ctx.Timeline
                        } elseif (Copy-Safe $rf.FullName $rdest $info.Deleted) {
                            try { (Get-Item -LiteralPath $rdest -Force).Attributes = [IO.FileAttributes]::Normal } catch {}
                            $size = (New-Object IO.FileInfo $rdest).Length
                            $ctx.Copied += [CollectedFile]::new($rdest, $rname, "$($rf.FullName) (deleted from $($info.Path))", $info.Deleted, $rf.Extension, $size)
                            $binLogsRecovered++
                            Add-Timeline $info.Deleted 'recovered log' "$($rf.Name) from $($info.Path)" $rf.FullName $ctx.Timeline
                        }
                    }
                }
                if (-not $k -and $info.Path -match '(?i)[\\/]mods[\\/]([^\\/]+\.jar)$') {
                    $binModHits++
                    if ($secBinMods.Count -lt 50) {
                        $secBinMods.Add("  $($info.Path)  (deleted $($info.Deleted), renamed cheats cannot be name-matched)")
                    }
                }
                if ($deepJars -and $rIsFile -and $info.Path -match '(?i)\.jar(\.disabled)?$') {
                    foreach ($fnd in (Get-JarFindings (Get-JarMeta $rpath) (Split-Path $info.Path -Leaf))) {
                        $binMetaHits++
                        if ($secBinMeta.Count -lt 50) { $secBinMeta.Add("  $($info.Path)  -> $fnd") }
                    }
                }
            }
        }
    }
    Add-ReadErrors $binErrs 'Recycle Bin' $ctx.ReadErrors $ctx.ReadErrorCount $ctx.ReadErrSeen
    if ($binHits -eq 0) { $secBin.Add("  no known cheat names found ($binChecked deleted-file entries checked)") }
    if ($binHits -gt $secBin.Count) { $secBin.Add("  ... $($binHits - $secBin.Count) more name hits not shown (list capped)") }
    if ($binModHits -gt $secBinMods.Count) { $secBinMods.Add("  ... $($binModHits - $secBinMods.Count) more deleted jars not shown (list capped)") }
    if ($binLogHits -gt $secBinLogs.Count) { $secBinLogs.Add("  ... $($binLogHits - $secBinLogs.Count) more deleted logs/folders not shown (list capped)") }
    if ($binMetaHits -gt $secBinMeta.Count) { $secBinMeta.Add("  ... $($binMetaHits - $secBinMeta.Count) more metadata hits not shown (list capped)") }

    return @{
        Section = $secBin
        Mods = $secBinMods
        Logs = $secBinLogs
        Meta = $secBinMeta
        Hits = $binHits
        ModHits = $binModHits
        LogHits = $binLogHits
        MetaHits = $binMetaHits
        LogsRecovered = $binLogsRecovered
    }
}

# ======================================================================
# Jar Metadata Extraction (-DeepJars)
# ======================================================================
function Get-JarMeta([string] $jar) {
    $ids    = New-Object System.Collections.Generic.List[string]
    $nested = New-Object System.Collections.Generic.List[string]
    $classHits = New-Object System.Collections.Generic.List[string]
    $agent = ''
    $hasClasses = $false
    $hasMeta = $false
    $cheatPackagesPattern = Get-CheatPackagesPattern
    $cheatRx = New-Object System.Text.RegularExpressions.Regex("(?i)(?:^|/)($cheatPackagesPattern)(?:/|$)")

    $grab = {
        param($txt, $list)
        if (-not $txt) { return }
        foreach ($m in [regex]::Matches($txt, '(?i)"(?:id|modid|modId)"\s*:\s*"([^"]{1,80})"')) { $list.Add($m.Groups[1].Value) }
        foreach ($m in [regex]::Matches($txt, '(?i)"(?:name|displayName)"\s*:\s*"([^"]{1,80})"')) { $list.Add($m.Groups[1].Value) }
        foreach ($m in [regex]::Matches($txt, '(?im)^\s*modId\s*=\s*"([^"]{1,80})"')) { $list.Add($m.Groups[1].Value) }
        foreach ($m in [regex]::Matches($txt, '(?im)^\s*displayName\s*=\s*"([^"]{1,80})"')) { $list.Add($m.Groups[1].Value) }
    }

    try {
        if (-not ('System.IO.Compression.ZipArchive' -as [type])) {
            Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
            Add-Type -AssemblyName System.IO.Compression -ErrorAction SilentlyContinue
        }
        $z = [IO.Compression.ZipFile]::OpenRead($jar)
        try {
            $innerCount = 0
            foreach ($e in $z.Entries) {
                $n = $e.FullName
                if ($n -match '(?i)\.class$') { $hasClasses = $true }

                if ($n -match '(?i)^META-INF[\\/]MANIFEST\.MF$' -and $e.Length -le 256KB) {
                    $sr = New-Object IO.StreamReader($e.Open())
                    try { $mtxt = $sr.ReadToEnd() } finally { $sr.Dispose() }
                    $am = [regex]::Match($mtxt, '(?im)^\s*(Premain-Class|Agent-Class|Launcher-Agent-Class)\s*:\s*(\S+)')
                    if ($am.Success) { $agent = "$($am.Groups[1].Value): $($am.Groups[2].Value)" }
                }
                if (($n -match $cheatRx) -and $classHits.Count -lt 10) {
                    $pm = [regex]::Match($n, $cheatRx)
                    $classHits.Add("$($pm.Groups[1].Value): $n")
                }
                if ($n -match '(?i)^META-INF[\\/]jars[\\/].+\.jar$') {
                    $nested.Add([IO.Path]::GetFileName($n))
                    if ($innerCount -lt 20 -and $e.Length -le 4MB) {
                        $innerCount++
                        try {
                            $ms = New-Object IO.MemoryStream
                            $s = $e.Open(); $s.CopyTo($ms); $s.Dispose()
                            $ms.Position = 0
                            $iz = New-Object IO.Compression.ZipArchive($ms, [IO.Compression.ZipArchiveMode]::Read)
                            try {
                                foreach ($ie in $iz.Entries) {
                                    if ($ie.FullName -match '(?i)^(fabric\.mod\.json|quilt\.mod\.json|mcmod\.info|META-INF[\\/](neoforge\.)?mods\.toml)$' -and $ie.Length -le 1MB) {
                                        $sr = New-Object IO.StreamReader($ie.Open())
                                        try { $t = $sr.ReadToEnd() } finally { $sr.Dispose() }
                                        & $grab $t $ids
                                    }
                                }
                            } finally { $iz.Dispose(); $ms.Dispose() }
                        } catch {}
                    }
                    continue
                }
                if ($n -match '(?i)\.jar$') {
                    $nested.Add([IO.Path]::GetFileName($n))
                    continue
                }
                if ($n -match '(?i)^(fabric\.mod\.json|quilt\.mod\.json|mcmod\.info|META-INF[\\/](neoforge\.)?mods\.toml)$') {
                    $hasMeta = $true
                    if ($e.Length -gt 1MB) { continue }
                    $sr = New-Object IO.StreamReader($e.Open())
                    try { $txt = $sr.ReadToEnd() } finally { $sr.Dispose() }
                    & $grab $txt $ids
                }
            }
        } finally { $z.Dispose() }
    } catch {}

    $meta = [JarMetadata]::new()
    $meta.Ids = @($ids | Sort-Object -Unique)
    $meta.NestedJars = @($nested | Sort-Object -Unique)
    $meta.ClassHits = @($classHits | Sort-Object -Unique)
    $meta.Agent = $agent
    $meta.HasClasses = $hasClasses
    $meta.HasMetadata = $hasMeta
    return $meta
}

function Get-JarFindings([JarMetadata] $meta, [string] $jarName) {
    $out = New-Object System.Collections.Generic.List[string]
    if (-not $meta) { return $out }
    foreach ($id in $meta.Ids) {
        $mk = Test-Hit $id
        if (-not $mk -and (Get-AmbiguousNames) -contains $id.ToLower()) { $mk = "mod id '$id'" }
        if ($mk) {
            $renamed = ''
            if ($jarName -and $jarName -notmatch [regex]::Escape($id)) { $renamed = '  [renamed jar]' }
            $out.Add("metadata: $id  <-- FLAGGED ($mk)$renamed")
        }
    }
    foreach ($nj in $meta.NestedJars) {
        $nk = Test-Hit $nj
        if ($nk) { $out.Add("nested jar: $nj  <-- FLAGGED ($nk)") }
    }
    foreach ($ch in $meta.ClassHits) {
        $out.Add("class package: $ch  <-- FLAGGED (cheat client classes, name cannot hide this)")
    }
    if ($meta.Agent) {
        $out.Add("Java agent: $($meta.Agent)  <-- FLAGGED (injected with -javaagent, not a normal mod)")
    }
    return $out
}

# ======================================================================
# Resource Pack Analysis (-DeepJars)
# ======================================================================
function Get-PngAlphaShare($stream) {
    try {
        if (-not ('System.Drawing.Bitmap' -as [type])) { Add-Type -AssemblyName System.Drawing -ErrorAction SilentlyContinue }
        $ms = New-Object IO.MemoryStream
        try {
            $stream.CopyTo($ms)
            $ms.Position = 0
            $bmp = New-Object System.Drawing.Bitmap($ms)
            try {
                $w = $bmp.Width; $h = $bmp.Height
                if ($w -le 0 -or $h -le 0) { return $null }
                $sw = [Math]::Min(64, $w); $sh = [Math]::Min(64, $h)
                $b32 = [System.Drawing.Bitmap]::new($sw, $sh, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
                try {
                    $g = [System.Drawing.Graphics]::FromImage($b32)
                    try {
                        $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::NearestNeighbor
                        $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::Half
                        $g.DrawImage($bmp, (New-Object System.Drawing.Rectangle(0, 0, $sw, $sh)))
                    } finally { $g.Dispose() }
                    $rect = New-Object System.Drawing.Rectangle(0, 0, $sw, $sh)
                    $data = $b32.LockBits($rect, [System.Drawing.Imaging.ImageLockMode]::ReadOnly, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
                    try {
                        $stride = $data.Stride
                        $bytes = New-Object byte[] ($stride * $sh)
                        [System.Runtime.InteropServices.Marshal]::Copy($data.Scan0, $bytes, 0, $bytes.Length)
                    } finally { $b32.UnlockBits($data) }
                    $total = 0; $clear = 0
                    for ($y = 0; $y -lt $sh; $y++) {
                        $row = $y * $stride
                        for ($x = 0; $x -lt $sw; $x++) {
                            $total++
                            if ($bytes[$row + $x * 4 + 3] -lt 16) { $clear++ }
                        }
                    }
                } finally { $b32.Dispose() }
                if ($total -eq 0) { return $null }
                return [pscustomobject]@{ Width = $w; Height = $h; Pct = [int][Math]::Round(100 * $clear / $total) }
            } finally { $bmp.Dispose() }
        } finally { $ms.Dispose() }
    } catch { return $null }
}

function Get-PackDesc([string] $txt) {
    if (-not $txt) { return '' }
    $m = [regex]::Match($txt, '(?i)"description"\s*:\s*"([^"]{1,120})"')
    if ($m.Success) { return $m.Groups[1].Value }
    $m = [regex]::Match($txt, '(?i)"text"\s*:\s*"([^"]{1,120})"')
    if ($m.Success) { return $m.Groups[1].Value }
    return ''
}

function Get-PackReport([string] $path, [bool] $isDir) {
    $res = [PackReport]::new(([IO.Path]::GetFileName($path)))
    $limit = 8MB
    $seeThroughKeys = Get-SeeThroughKeys
    try {
        if (-not ('System.IO.Compression.ZipArchive' -as [type])) {
            Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
            Add-Type -AssemblyName System.IO.Compression -ErrorAction SilentlyContinue
        }
        if ($isDir) {
            $bd = Join-Path $path 'assets\minecraft\textures\block'
            if (Test-Path -LiteralPath $bd) {
                $pngs = @(Get-ChildItem -LiteralPath $bd -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)^\.png$' })
                $res.BlockTextureCount = $pngs.Count
                foreach ($k in $seeThroughKeys) {
                    $f = $pngs | Where-Object { $_.BaseName -ieq $k } | Select-Object -First 1
                    if (-not $f -or $f.Length -gt $limit) { continue }
                    $fs = [IO.File]::OpenRead($f.FullName)
                    try { $a = Get-PngAlphaShare $fs } finally { $fs.Dispose() }
                    if ($a -and $a.Pct -ge 80) { $res.SeeThroughBlocks.Add("$k.png  $($a.Pct)% transparent") }
                }
                foreach ($k in $seeThroughKeys) {
                    $mf = Join-Path $path ("assets\minecraft\models\block\{0}.json" -f $k)
                    if (Test-Path -LiteralPath $mf) {
                        $t = Get-Content -LiteralPath $mf -Raw -ErrorAction SilentlyContinue
                        if ($t -and $t -match '"elements"\s*:\s*\[\s*\]') { $res.HiddenBlocks.Add("$k.json has an empty elements list (block hidden)") }
                    }
                }
            }
            $mc = Join-Path $path 'pack.mcmeta'
            if (Test-Path -LiteralPath $mc) {
                $res.IsPack = $true
                $res.Description = Get-PackDesc ((Get-Content -LiteralPath $mc -Raw -ErrorAction SilentlyContinue))
            }
        } else {
            $z = [IO.Compression.ZipFile]::OpenRead($path)
            try {
                $entries = @($z.Entries)
                $res.BlockTextureCount = @($entries | Where-Object { $_.FullName -match '(?i)^assets/minecraft/textures/block/.+\.png$' }).Count
                foreach ($k in $seeThroughKeys) {
                    $e = $entries | Where-Object { $_.FullName -imatch ('^assets/minecraft/textures/block/' + [regex]::Escape($k) + '\.png$') } | Select-Object -First 1
                    if (-not $e -or $e.Length -gt $limit) { continue }
                    $s = $e.Open()
                    try { $a = Get-PngAlphaShare $s } finally { $s.Dispose() }
                    if ($a -and $a.Pct -ge 80) { $res.SeeThroughBlocks.Add("$k.png  $($a.Pct)% transparent") }
                }
                foreach ($k in $seeThroughKeys) {
                    $e = $entries | Where-Object { $_.FullName -ieq ("assets/minecraft/models/block/{0}.json" -f $k) } | Select-Object -First 1
                    if (-not $e -or $e.Length -gt 256KB) { continue }
                    $sr = New-Object IO.StreamReader($e.Open())
                    try { $t = $sr.ReadToEnd() } finally { $sr.Dispose() }
                    if ($t -match '"elements"\s*:\s*\[\s*\]') { $res.HiddenBlocks.Add("$k.json has an empty elements list (block hidden)") }
                }
                $e = $entries | Where-Object { $_.FullName -ieq 'pack.mcmeta' } | Select-Object -First 1
                if ($e -and $e.Length -le 64KB) {
                    $res.IsPack = $true
                    $sr = New-Object IO.StreamReader($e.Open())
                    try { $res.Description = Get-PackDesc ($sr.ReadToEnd()) } finally { $sr.Dispose() }
                }
            } finally { $z.Dispose() }
        }
    } catch { $res.Error = $_.Exception.Message }
    return $res
}

function Collect-ResourcePacks([ScanContext] $ctx, [string[]] $instanceDirs) {
    $secPacks = New-Object System.Collections.Generic.List[string]
    $packsChecked = 0; $packFindings = 0
    $seenPacks = @{}; $packErrs = @()

    if (-not $ctx.DeepJars) { return @{ Section = $secPacks; Checked = 0; Findings = 0 } }

    foreach ($base in $instanceDirs) {
        foreach ($pn in @('resourcepacks','server-resource-packs')) {
            $pdir = Join-Path $base $pn
            if (-not (Test-Path -LiteralPath $pdir) -or $seenPacks[$pdir]) { continue }
            $seenPacks[$pdir] = $true
            $secPacks.Add("  -- $pdir")
            $items = @(Get-ChildItem -LiteralPath $pdir -Force -ErrorAction SilentlyContinue -ErrorVariable +packErrs | Where-Object { Test-Since $ctx $_ } | Sort-Object LastWriteTime -Descending)
            foreach ($it in $items) {
                if ($packsChecked -ge 60) { $secPacks.Add('  ... more packs not checked (cap 60)'); break }
                $isDir = [bool]$it.PSIsContainer
                if (-not $isDir -and $it.Extension -notmatch '(?i)^\.zip$') { continue }
                $pkey = if ($isDir) { "dir|$($it.FullName)" } else { "zip|$($it.Name)|$($it.Length)" }
                if ($ctx.PackSeen.ContainsKey($pkey)) {
                    $secPacks.Add("     $($it.Name)  (same pack already inspected above)")
                    continue
                }
                $packsChecked++
                $rp = Get-PackReport $it.FullName $isDir
                if (-not $rp.IsPack) { $packsChecked--; continue }
                $ctx.PackSeen[$pkey] = $true
                $line = "     $($it.Name)"
                if ($rp.Description) { $line += "  (pack: `"$($rp.Description)`")" }
                $line += "  [$($rp.BlockTextureCount) block texture(s)]"
                $secPacks.Add($line)
                if ($rp.Error) { $secPacks.Add("       could not be read: $($rp.Error)") }
                foreach ($f in $rp.SeeThroughBlocks) {
                    $packFindings++
                    $secPacks.Add("       $f  <-- POSSIBLE XRAY (block made see-through)")
                }
                foreach ($h in $rp.HiddenBlocks) {
                    $packFindings++
                    $secPacks.Add("       $h  <-- POSSIBLE XRAY")
                }
            }
        }
    }
    Add-ReadErrors $packErrs 'resource pack listing' $ctx.ReadErrors $ctx.ReadErrorCount $ctx.ReadErrSeen
    if ($secPacks.Count -eq 0) { $secPacks.Add('  no resource pack folders found') }
    elseif ($packsChecked -eq 0) { $secPacks.Add('  no packs installed') }
    if ($packFindings -eq 0 -and $packsChecked -gt 0) {
        $secPacks.Add('  (no block was made transparent or hidden; fullbright and glowing-ore packs are allowed)')
    }
    return @{ Section = $secPacks; Checked = $packsChecked; Findings = $packFindings }
}

# ======================================================================
# Crash Reports
# ======================================================================
function Collect-CrashReports([ScanContext] $ctx, [string[]] $instanceDirs, [string] $crashOut) {
    $secCrash = New-Object System.Collections.Generic.List[string]
    $crashHits = 0; $crashFiles = 0; $crashCopied = 0
    $rxJar = [regex]'(?i)([A-Za-z0-9_.+\-]{1,80}\.jar)'

    foreach ($inst in $instanceDirs) {
        $cr = Join-Path $inst 'crash-reports'
        if (-not (Test-Path -LiteralPath $cr)) { continue }
        $files = @(Get-ChildItem -LiteralPath $cr -File -Force -Filter *.txt -ErrorAction SilentlyContinue -ErrorVariable +crashErrs |
            Where-Object { Test-Since $ctx $_ } |
            Sort-Object LastWriteTime -Descending | Select-Object -First 15)
        if ($files.Count -eq 0) { continue }
        $crashFiles += $files.Count
        $secCrash.Add("  -- $cr  ($($files.Count) newest report(s) read)")
        $modJars = New-Object System.Collections.Generic.List[string]
        $idx = 0
        foreach ($f in $files) {
            $idx++
            if ($f.Length -gt 4MB) { continue }
            Add-Timeline $f.LastWriteTime 'crash report' $f.FullName $f.FullName $ctx.Timeline
            $text = ''
            try { $text = [IO.File]::ReadAllText($f.FullName) } catch { continue }
            if (-not $text) { continue }
            foreach ($m in $rxJar.Matches($text)) {
                $jarName = $m.Groups[1].Value
                if (-not $modJars.Contains($jarName)) { $modJars.Add($jarName) }
            }
            $present = Get-PresentAnchors $text.ToLowerInvariant()
            if ($present.Count -eq 0) { continue }
            $lines = $text -split "`r?`n"
            $shown = 0; $fileHitCount = 0
            foreach ($line in $lines) {
                $maybe = $false
                foreach ($a in $present) {
                    if ($line.IndexOf($a, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $maybe = $true; break }
                }
                if (-not $maybe) { continue }
                $k = Test-Hit $line
                if ($k) {
                    $crashHits++; $fileHitCount++
                    if ($shown -lt 12) {
                        $shown++
                        $txt = $line.Trim(); if ($txt.Length -gt 220) { $txt = $txt.Substring(0, 220) + '...' }
                        $secCrash.Add("     $($f.Name): (match: $k)  $txt")
                    }
                }
            }
            if ($fileHitCount -gt $shown) { $secCrash.Add("     ... $($fileHitCount - $shown) more hits in $($f.Name)") }
            if ($idx -le 5 -and -not $ctx.WhatIf) {
                try {
                    if (-not (Test-Path -LiteralPath $crashOut)) { New-Item -ItemType Directory -Force -Path $crashOut | Out-Null }
                    $cname = ('{0}-{1}' -f (Get-InstLabel $inst), $f.Name) -replace '[\\/:*?"<>|]', '_'
                    if ($cname.Length -gt 100) { $cname = $cname.Substring(0, 100) }
                    Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $crashOut $cname) -Force -ErrorAction Stop
                    $crashCopied++
                } catch {}
            }
        }
        if ($modJars.Count -gt 0) {
            $secCrash.Add("     mod jars named in these reports: $($modJars.Count)")
            foreach ($j in $modJars) {
                $jk = Test-HitFast $j
                if ($jk) { $secCrash.Add("       $j  <-- FLAGGED ($jk)") }
            }
        }
    }
    Add-ReadErrors $crashErrs 'crash-reports listing' $ctx.ReadErrors $ctx.ReadErrorCount $ctx.ReadErrSeen
    if ($secCrash.Count -eq 0) { $secCrash.Add('  no crash reports found') }
    return @{ Section = $secCrash; Hits = $crashHits; Files = $crashFiles; Copied = $crashCopied }
}

# ======================================================================
# Instance Name Scans
# ======================================================================
function Collect-InstanceNames([ScanContext] $ctx, [string[]] $instanceDirs) {
    $secInst = New-Object System.Collections.Generic.List[string]
    $instNameHits = 0
    $scanSubs = @('config','.vape','.config','.meteor','.wurst','screenshots','saves','schematics','resourcepacks','shaderpacks')
    $ambiguousNames = Get-AmbiguousNames

    foreach ($inst in $instanceDirs) {
        $found = New-Object System.Collections.Generic.List[string]
        foreach ($sub in $scanSubs) {
            $p = Join-Path $inst $sub
            if (-not (Test-Path -LiteralPath $p)) { continue }
            $depth = if ($sub -in @('saves','screenshots','resourcepacks','shaderpacks')) { 1 } else { 3 }
            $items = @(Get-ChildItem -LiteralPath $p -Force -Recurse -Depth $depth -ErrorAction SilentlyContinue -Attributes !ReparsePoint -ErrorVariable +instScanErrs)
            foreach ($it in $items) {
                $k = Test-HitFast $it.Name
                if (-not $k -and $it.PSIsContainer -and ($ambiguousNames -contains $it.Name.ToLower())) { $k = "folder named '$($it.Name)'" }
                if ($k) {
                    $instNameHits++
                    $rel = $it.FullName.Substring($inst.Length).TrimStart('\')
                    $found.Add("     $rel  (match: $k)")
                }
            }
        }
        foreach ($it in (Get-ChildItem -LiteralPath $inst -Force -ErrorAction SilentlyContinue -ErrorVariable +instScanErrs)) {
            $k = Test-HitFast $it.Name
            if ($k) { $instNameHits++; $found.Add("     $($it.Name)  (match: $k)") }
        }
        if ($found.Count -gt 0) {
            $secInst.Add("  -- $inst")
            foreach ($l in ($found | Select-Object -First 60)) { $secInst.Add($l) }
            if ($found.Count -gt 60) { $secInst.Add("     ... $($found.Count - 60) more") }
        }
    }
    Add-ReadErrors $instScanErrs 'instance name scan' $ctx.ReadErrors $ctx.ReadErrorCount $ctx.ReadErrSeen
    if ($secInst.Count -eq 0) { $secInst.Add('  none found') }
    return @{ Section = $secInst; Hits = $instNameHits }
}

# ======================================================================
# Client Config Folders Outside Instances
# ======================================================================
function Collect-ClientConfigs([ScanContext] $ctx, [object[]] $userHomes) {
    $secCfg = New-Object System.Collections.Generic.List[string]
    $cfgHits = 0
    $clientConfigNames = Get-ClientConfigNames

    foreach ($u in $userHomes) {
        foreach ($root in @($u.AppData, $u.LocalAppData, $u.Home)) {
            if (-not $root) { continue }
            foreach ($cn in $clientConfigNames) {
                $cp = Join-Path $root $cn
                if (-not [IO.Directory]::Exists($cp)) { continue }
                $when = $null
                try { $when = [IO.Directory]::GetLastWriteTime($cp) } catch {}
                if (-not (Test-Since $ctx $when)) { continue }
                $cfgHits++
                $secCfg.Add("  $cp  (client config folder, last changed $when)")
                Add-Timeline $when 'config folder' "$cp last changed" $cp $ctx.Timeline
            }
        }
    }
    if ($cfgHits -eq 0) { $secCfg.Add('  no known client config folders in AppData / user folder') }
    return @{ Section = $secCfg; Hits = $cfgHits }
}

# ======================================================================
# UserAssist
# ======================================================================
function ConvertFrom-Rot13([string] $s) {
    $chars = $s.ToCharArray()
    for ($i = 0; $i -lt $chars.Length; $i++) {
        $c = [int]$chars[$i]
        if ($c -ge 65 -and $c -le 90) { $chars[$i] = [char]((($c - 65 + 13) % 26) + 65) }
        elseif ($c -ge 97 -and $c -le 122) { $chars[$i] = [char]((($c - 97 + 13) % 26) + 97) }
    }
    return (-join $chars)
}

function Collect-UserAssist([ScanContext] $ctx, [string[]] $hkuBases) {
    $secUA = New-Object System.Collections.Generic.List[string]
    $uaHits = 0; $uaChecked = 0
    $uaSeen = @{}
    $uaRoots = @($hkuBases | ForEach-Object { "${_}\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist" })
    foreach ($uar in ($uaRoots | Sort-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $uar)) { continue }
        foreach ($guid in (Get-ChildItem -LiteralPath $uar -ErrorAction SilentlyContinue -ErrorVariable +uaErrs)) {
            $countKey = "Registry::$($guid.Name)\Count"
            if (-not (Test-Path -LiteralPath $countKey)) { continue }
            $key = Get-Item -LiteralPath $countKey -ErrorAction SilentlyContinue
            if (-not $key) { continue }
            foreach ($vn in $key.GetValueNames()) {
                if (-not $vn) { continue }
                $uaChecked++
                $path = ConvertFrom-Rot13 $vn
                $k = Test-HitFast $path
                if (-not $k) { continue }
                if ($uaSeen.ContainsKey($path)) { continue }
                $uaSeen[$path] = $true
                $data = $key.GetValue($vn)
                $runs = $null; $last = $null
                if ($data -is [byte[]]) {
                    if ($data.Length -ge 8) { $runs = [BitConverter]::ToInt32($data, 4) }
                    if ($data.Length -ge 68) {
                        $ticks = [BitConverter]::ToInt64($data, 60)
                        if ($ticks -gt 0) { try { $last = [DateTime]::FromFileTime($ticks) } catch {} }
                    }
                }
                $gone = ''
                if ($path -match '^[A-Za-z]:\\' -and -not (Test-Path -LiteralPath $path -ErrorAction SilentlyContinue)) {
                    $gone = '  [path no longer exists]'
                }
                $uaHits++
                if ($secUA.Count -lt 200) {
                    $lastTxt = if ($last) { $last } else { 'unknown' }
                    $secUA.Add("  $path  (match: $k, runs: $runs, last: $lastTxt$gone)")
                }
                Add-Timeline $last 'userassist' $path $path $ctx.Timeline
            }
        }
    }
    Add-ReadErrors $uaErrs 'UserAssist registry' $ctx.ReadErrors $ctx.ReadErrorCount $ctx.ReadErrSeen
    if ($uaHits -eq 0) { $secUA.Add("  no known cheat names found ($uaChecked entries checked)") }
    if ($uaHits -gt $secUA.Count) { $secUA.Add("  ... $($uaHits - $secUA.Count) more hits not shown (list capped)") }
    return @{ Section = $secUA; Hits = $uaHits; Checked = $uaChecked }
}

# ======================================================================
# Run Dialog & Typed Paths
# ======================================================================
function Collect-RunDialog([ScanContext] $ctx, [string[]] $hkuBases) {
    $secRun = New-Object System.Collections.Generic.List[string]
    $runHits = 0; $runChecked = 0
    $runSeen = @{}
    $explorerKeys = @(
        @{ Key = 'RunMRU';     What = 'Run dialog' },
        @{ Key = 'TypedPaths'; What = 'Explorer address bar' }
    )
    foreach ($base in $hkuBases) {
        foreach ($ek in $explorerKeys) {
            $rk = "$base\Software\Microsoft\Windows\CurrentVersion\Explorer\$($ek.Key)"
            if (-not (Test-Path -LiteralPath $rk)) { continue }
            $rkey = Get-Item -LiteralPath $rk -ErrorAction SilentlyContinue
            if (-not $rkey) { continue }
            foreach ($vn in $rkey.GetValueNames()) {
                if ($vn -eq 'MRUList') { continue }
                $val = [string]$rkey.GetValue($vn)
                if (-not $val) { continue }
                $runChecked++
                $val = $val -replace '\\1$', ''
                if ($runSeen.ContainsKey($val)) { continue }
                $runSeen[$val] = $true
                $jargs = Get-JavaArgFindings $val
                $k = Test-Hit $val
                if (-not $k -and $jargs.Count -gt 0) { $k = 'java launch argument' }
                if (-not $k) { continue }
                $runHits++
                if ($secRun.Count -lt 100) {
                    $secRun.Add("  [$($ek.What)] $val  (match: $k)")
                    foreach ($ja in $jargs) { $secRun.Add("       $ja  <-- FLAGGED") }
                }
            }
        }
    }
    if ($runHits -eq 0) { $secRun.Add("  no cheat names or java agents typed ($runChecked value(s) checked)") }
    return @{ Section = $secRun; Hits = $runHits; Checked = $runChecked }
}

# ======================================================================
# Jump Lists
# ======================================================================
function Collect-JumpLists([ScanContext] $ctx, [object[]] $userHomes) {
    $secJump = New-Object System.Collections.Generic.List[string]
    $jumpHits = 0; $jumpChecked = 0
    foreach ($u in $userHomes) {
        foreach ($sub in 'AutomaticDestinations','CustomDestinations') {
            $jd = Join-Path $u.AppData "Microsoft\Windows\Recent\$sub"
            if (-not (Test-Path -LiteralPath $jd)) { continue }
            foreach ($f in (Get-ChildItem -LiteralPath $jd -File -Force -ErrorAction SilentlyContinue -ErrorVariable +jumpErrs)) {
                $jumpChecked++
                try {
                    $bytes = [IO.File]::ReadAllBytes($f.FullName)
                    $text  = [Text.Encoding]::Unicode.GetString($bytes)
                    $found = New-Object System.Collections.Generic.List[string]
                    foreach ($m in [regex]::Matches($text, '(?i)[A-Za-z]:\\[^\x00-\x1F"<>|*?]{2,259}')) { $found.Add($m.Value.Trim()) }
                    if ($found.Count -eq 0) {
                        $atext = [Text.Encoding]::ASCII.GetString($bytes)
                        foreach ($m in [regex]::Matches($atext, '(?i)[A-Za-z]:\\[^\x00-\x1F"<>|*?]{2,259}')) { $found.Add($m.Value.Trim()) }
                    }
                    $seenJ = @{}
                    foreach ($p in $found) {
                        if ($seenJ[$p]) { continue }
                        $seenJ[$p] = $true
                        $k = Test-HitFast $p
                        if ($k) {
                            $jumpHits++
                            if ($secJump.Count -lt 200) {
                                $secJump.Add("  $p  (match: $k, in $($f.Name), last written $($f.LastWriteTime))")
                            }
                            Add-Timeline $f.LastWriteTime 'jump list' $p $p $ctx.Timeline
                        }
                    }
                } catch {}
            }
        }
    }
    Add-ReadErrors $jumpErrs 'jump lists' $ctx.ReadErrors $ctx.ReadErrorCount $ctx.ReadErrSeen
    if ($jumpHits -eq 0) { $secJump.Add("  no known cheat names found ($jumpChecked jump list file(s) checked)") }
    if ($jumpHits -gt $secJump.Count) { $secJump.Add("  ... $($jumpHits - $secJump.Count) more hits not shown (list capped)") }
    return @{ Section = $secJump; Hits = $jumpHits; Checked = $jumpChecked }
}

# ======================================================================
# Browser History
# ======================================================================
function Get-UrlCandidates([string] $text) {
    $out = New-Object System.Collections.Generic.List[string]
    if (-not $text) { return $out }
    $rxUrl = [regex]'https?://[^\x00-\x20"''<>\\]{4,300}'
    $i = 0
    while ($i -lt $text.Length) {
        $m = $rxUrl.Match($text, $i)
        if (-not $m.Success) { break }
        $u = $m.Value
        $nx = $u.IndexOf('http', 4)
        if ($nx -gt 0) {
            $u = $u.Substring(0, $nx)
            $i = $m.Index + $nx
        } else {
            $i = $m.Index + $m.Length
        }
        $u = $u.TrimEnd('.', ',', ')', ']', '}', ';')
        if ($u.Length -gt 8) { $out.Add($u) }
    }
    return $out
}

function Collect-BrowserHistory([ScanContext] $ctx, [object[]] $userHomes) {
    $secBrowser = New-Object System.Collections.Generic.List[string]
    $browserHits = 0; $browserFiles = 0
    $browserPaths = New-Object System.Collections.Generic.List[string]
    foreach ($u in $userHomes) {
        foreach ($rel in @(
            'Google\Chrome\User Data\Default\History',
            'Google\Chrome\User Data\Profile 1\History',
            'Microsoft\Edge\User Data\Default\History',
            'Microsoft\Edge\User Data\Profile 1\History',
            'BraveSoftware\Brave-Browser\User Data\Default\History'
        )) {
            $bp = Join-Path $u.LocalAppData $rel
            if ([IO.File]::Exists($bp)) { $browserPaths.Add($bp) }
        }
        $ff = Join-Path $u.AppData 'Mozilla\Firefox\Profiles'
        if ([IO.Directory]::Exists($ff)) {
            foreach ($prof in [IO.Directory]::GetDirectories($ff)) {
                $bp = Join-Path $prof 'places.sqlite'
                if ([IO.File]::Exists($bp)) { $browserPaths.Add($bp) }
            }
        }
    }
    foreach ($bp in ($browserPaths | Sort-Object -Unique)) {
        $browserFiles++
        $bytes = $null
        try {
            $fs = [IO.File]::Open($bp, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
            try {
                $len = [int][Math]::Min([int64]$fs.Length, [int64]67108864)
                $bytes = New-Object byte[] $len
                [void]$fs.Read($bytes, 0, $len)
            } finally { $fs.Dispose() }
        } catch { Add-ReadError $bp 'browser history' $ctx.ReadErrors $ctx.ReadErrorCount $ctx.ReadErrSeen; continue }
        if (-not $bytes -or $bytes.Length -eq 0) { continue }
        $text = [Text.Encoding]::ASCII.GetString($bytes)
        $seenUrl = @{}
        foreach ($url in (Get-UrlCandidates $text)) {
            if ($seenUrl.ContainsKey($url)) { continue }
            $seenUrl[$url] = $true
            $k = Test-HitFast $url
            if (-not $k) { continue }
            $browserHits++
            if ($secBrowser.Count -lt 100) { $secBrowser.Add("  $url  (match: $k)") }
        }
    }
    if ($browserHits -eq 0) { $secBrowser.Add("  no cheat-related URLs found ($browserFiles history file(s) read)") }
    if ($browserHits -gt $secBrowser.Count) { $secBrowser.Add("  ... $($browserHits - $secBrowser.Count) more URLs not shown (list capped)") }
    return @{ Section = $secBrowser; Hits = $browserHits; Files = $browserFiles }
}

# ======================================================================
# NTFS USN Journal (-Forensics)
# ======================================================================
function Collect-UsnJournal([ScanContext] $ctx, [bool] $isAdmin) {
    $secUsn = New-Object System.Collections.Generic.List[string]
    $usnHits = 0; $usnRecords = 0; $usnListed = 0
    if (-not $ctx.Forensics) { return @{ Section = $secUsn; Hits = 0; Records = 0 } }
    if (-not $isAdmin) {
        $secUsn.Add('  skipped: -Forensics needs administrator (use RunSS-Forensics.bat).')
        return @{ Section = $secUsn; Hits = 0; Records = 0 }
    }
    Write-Host 'Reading the NTFS change journal (this can take a minute)...'
    foreach ($drive in [IO.DriveInfo]::GetDrives()) {
        if (-not $drive.IsReady -or $drive.DriveType -ne 'Fixed') { continue }
        $dl = $drive.Name.Substring(0, 2)
        $secUsn.Add("  -- $dl journal")
        try {
            $patterns = @('.jar','.exe','.dll','.zip','.bat','.cmd','.ps1','vape','wurst','meteor','liquidbounce','cheat','hack')
            $flt = (($patterns | ForEach-Object { '/c:"' + $_ + '"' }) -join ' ')
            $cmdline = "fsutil usn readjournal $dl csv 2>nul | findstr /i $flt"
            $matched = New-Object System.Collections.Generic.List[string]
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = 'cmd.exe'
            $psi.Arguments = '/c ' + $cmdline
            $psi.UseShellExecute = $false
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true
            $psi.CreateNoWindow = $true
            $proc = New-Object System.Diagnostics.Process
            $proc.StartInfo = $psi
            try {
                [void]$proc.Start()
                while ($matched.Count -lt 500 -and -not $proc.StandardOutput.EndOfStream) {
                    $ln = $proc.StandardOutput.ReadLine()
                    if ($ln) { $matched.Add($ln) }
                }
            } catch {} finally {
                try { if (-not $proc.HasExited) { & taskkill /T /F /PID $proc.Id 2>$null | Out-Null } } catch {}
                try { $proc.Dispose() } catch {}
            }
            $usnRecords += $matched.Count
            $driveHits = 0
            foreach ($line in $matched) {
                $k = Test-Hit $line
                if (-not $k) { continue }
                $usnHits++; $driveHits++
                $reason = ''
                if ($line -match '(?i)File delete') { $reason = ' [delete]' }
                elseif ($line -match '(?i)File create') { $reason = ' [create]' }
                elseif ($line -match '(?i)rename') { $reason = ' [rename]' }
                if ($secUsn.Count -lt 400) {
                    $t = $line.Trim(); if ($t.Length -gt 240) { $t = $t.Substring(0, 240) + '...' }
                    $secUsn.Add("     (match: $k)$reason  $t")
                    $usnListed++
                }
            }
            if ($driveHits -eq 0) { $secUsn.Add('     no keyword matches in related records (capped at 500)') }
        } catch { $secUsn.Add('     journal not readable (USN may be disabled on this drive).') }
    }
    if ($usnHits -gt $usnListed) { $secUsn.Add("  ... $($usnHits - $usnListed) more journal hits not shown (list capped)") }
    return @{ Section = $secUsn; Hits = $usnHits; Records = $usnRecords }
}

# ======================================================================
# Cheat-looking Files/Folders (Name Scan)
# ======================================================================
function Collect-NameScan([ScanContext] $ctx, [string[]] $roots, [object[]] $userHomes) {
    $nameHits = New-Object System.Collections.Generic.List[string]
    $ambiguousNames = Get-AmbiguousNames

    function Add-NameHits($items) {
        foreach ($it in $items) {
            if (-not (Test-Since $ctx $it)) { continue }
            $k = Test-HitFast $it.Name
            if ($k) { $nameHits.Add("  $($it.FullName)  (match: $k, modified $($it.LastWriteTime))") }
        }
    }

    foreach ($u in $userHomes) {
        foreach ($p in @($u.AppData, $u.LocalAppData, $u.Home)) {
            if ($p) { Add-NameHits (Get-ChildItem -LiteralPath $p -Force -ErrorAction SilentlyContinue -ErrorVariable +nameErrs) }
        }
        $tmp = Join-Path $u.LocalAppData 'Temp'
        if ($tmp -and (Test-Path -LiteralPath $tmp)) {
            Add-NameHits (Get-ChildItem -LiteralPath $tmp -Force -ErrorAction SilentlyContinue -ErrorVariable +nameErrs)
        }
    }
    foreach ($r in $roots) {
        foreach ($it in (Get-ChildItem -LiteralPath $r -Force -ErrorAction SilentlyContinue -ErrorVariable +nameErrs)) {
            if (-not (Test-Since $ctx $it)) { continue }
            $k = Test-HitFast $it.Name
            if (-not $k -and $it.PSIsContainer -and ($ambiguousNames -contains $it.Name)) { $k = "folder named '$($it.Name)'" }
            if ($k) { $nameHits.Add("  $($it.FullName)  (match: $k, modified $($it.LastWriteTime))") }
        }
    }
    $places = @()
    foreach ($u in $userHomes) {
        foreach ($sub in 'Desktop','Downloads','Documents') { $places += (Join-Path $u.Home $sub) }
        $od = Join-Path $u.Home 'OneDrive'
        if (Test-Path -LiteralPath $od) { foreach ($sub in 'Desktop','Downloads','Documents') { $places += (Join-Path $od $sub) } }
    }
    if ($env:OneDrive) { foreach ($sub in 'Desktop','Downloads','Documents') { $places += (Join-Path $env:OneDrive $sub) } }
    foreach ($p in ($places | Sort-Object -Unique)) {
        if (Test-Path -LiteralPath $p) { Add-NameHits (Get-ChildItem -LiteralPath $p -Force -Recurse -Depth 2 -ErrorAction SilentlyContinue -ErrorVariable +nameErrs) }
    }
    Add-ReadErrors $nameErrs 'cheat-name scan' $ctx.ReadErrors $ctx.ReadErrorCount $ctx.ReadErrSeen
    $nameHitList = @($nameHits | Sort-Object -Unique)
    return @{ List = $nameHitList }
}

# ======================================================================
# Recent Files (Windows Recent)
# ======================================================================
function Collect-RecentFiles([ScanContext] $ctx, [object[]] $userHomes) {
    $secRecent = New-Object System.Collections.Generic.List[string]
    foreach ($u in $userHomes) {
        $recentDir = Join-Path $u.AppData 'Microsoft\Windows\Recent'
        Get-ChildItem -LiteralPath $recentDir -Filter *.lnk -Force -ErrorAction SilentlyContinue -ErrorVariable +recentErrs | ForEach-Object {
            if (-not (Test-Since $ctx $_)) { return }
            $k = Test-HitFast $_.Name
            $how = 'name'
            if (-not $k) {
                try {
                    $bytes = [IO.File]::ReadAllBytes($_.FullName)
                    $k = Test-Hit ([Text.Encoding]::Unicode.GetString($bytes))
                    if (-not $k) { $k = Test-Hit ([Text.Encoding]::ASCII.GetString($bytes)) }
                    if ($k) { $how = 'target' }
                } catch {}
            }
            if ($k) {
                $secRecent.Add("  $($_.Name)  (match: $k in $how, last used $($_.LastWriteTime))")
                Add-Timeline $_.LastWriteTime 'recent' $_.Name $_.FullName $ctx.Timeline
            }
        }
    }
    Add-ReadErrors $recentErrs 'Recent shortcuts' $ctx.ReadErrors $ctx.ReadErrorCount $ctx.ReadErrSeen
    if ($secRecent.Count -eq 0) { $secRecent.Add('  none found') }
    return @{ Section = $secRecent }
}

# ======================================================================
# Prefetch
# ======================================================================
function Collect-Prefetch([ScanContext] $ctx) {
    $secPre = New-Object System.Collections.Generic.List[string]
    $pfDir = if ($env:SystemRoot) { Join-Path $env:SystemRoot 'Prefetch' } else { $null }
    if ($pfDir -and (Test-Path -LiteralPath $pfDir)) {
        try {
            $pf = @(Get-ChildItem -LiteralPath $pfDir -Filter *.pf -Force -ErrorAction Stop)
            foreach ($f in $pf) {
                $k = Test-HitFast $f.Name
                if ($k) {
                    $secPre.Add("  $($f.Name)  (match: $k, last run $($f.LastWriteTime))")
                    Add-Timeline $f.LastWriteTime 'prefetch' $f.Name $f.FullName $ctx.Timeline
                }
            }
            if ($secPre.Count -eq 0) { $secPre.Add("  none found ($($pf.Count) entries checked)") }
        } catch { Add-ReadError $pfDir 'prefetch folder' $ctx.ReadErrors $ctx.ReadErrorCount $ctx.ReadErrSeen; $secPre.Add('  not readable. Run RunSS.bat as administrator to include Prefetch.') }
    } else {
        $secPre.Add('  Prefetch folder not found or not readable.')
    }
    return @{ Section = $secPre }
}

# ======================================================================
# Running Java Processes
# ======================================================================
function Collect-JavaProcesses([ScanContext] $ctx) {
    $secProc = New-Object System.Collections.Generic.List[string]
    $procChecked = 0; $procHits = 0
    try {
        $javaProcs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop |
            Where-Object { $_.Name -match '^(?i:java|javaw)\.exe$' })
    } catch { Add-ReadError 'Win32_Process' 'process list' $ctx.ReadErrors $ctx.ReadErrorCount $ctx.ReadErrSeen; $javaProcs = @() }
    if ($javaProcs.Count -eq 0) {
        $secProc.Add('  no java/javaw process was running at scan time')
    } else {
        foreach ($p in $javaProcs) {
            $procChecked++
            $line = "  PID $($p.ProcessId)  $($p.Name)"
            if ($p.ExecutablePath) { $line += "  $($p.ExecutablePath)" }
            $secProc.Add($line)
            $cmd = [string]$p.CommandLine
            if (-not $cmd) {
                $secProc.Add('     command line not readable (owned by another user; run as administrator to see it)')
                continue
            }
            $short = $cmd; if ($short.Length -gt 500) { $short = $short.Substring(0, 500) + '...' }
            $secProc.Add("     cmd: $short")
            $k = Test-Hit $cmd
            if ($k) { $procHits++; $secProc.Add("     <-- FLAGGED ($k)") }
            foreach ($ja in (Get-JavaArgFindings $cmd)) { $procHits++; $secProc.Add("     $ja  <-- FLAGGED") }
        }
    }
    return @{ Section = $secProc; Checked = $procChecked; Hits = $procHits }
}

# ======================================================================
# Launcher Profiles
# ======================================================================
function Collect-LauncherProfiles([ScanContext] $ctx, [object[]] $userHomes) {
    $secProf = New-Object System.Collections.Generic.List[string]
    $profChecked = 0; $profHits = 0
    foreach ($u in $userHomes) {
        $lpPath = Join-Path $u.AppData '.minecraft\launcher_profiles.json'
        if (-not (Test-Path -LiteralPath $lpPath)) { continue }
        $profChecked++
        try {
            $lp = Get-Content -LiteralPath $lpPath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        } catch {
            Add-ReadError $lpPath 'launcher profiles' $ctx.ReadErrors $ctx.ReadErrorCount $ctx.ReadErrSeen
            $secProf.Add("  $lpPath  (could not be parsed)")
            continue
        }
        $secProf.Add("  -- $lpPath")
        if ($lp.selectedProfile) { $secProf.Add("     selectedProfile: $($lp.selectedProfile)") }
        if ($lp.profiles) {
            foreach ($pr in $lp.profiles.PSObject.Properties) {
                $prof = $pr.Value
                $secProf.Add("     $($pr.Name): lastVersionId=$($prof.lastVersionId)  lastUsed=$($prof.lastUsed)  javaArgs=$($prof.javaArgs)")
                $k = Test-HitFast $pr.Name
                if (-not $k -and $prof.javaArgs) { $k = Test-Hit ([string]$prof.javaArgs) }
                if ($k) { $profHits++; $secProf.Add("       <-- FLAGGED ($k)") }
                if ($prof.javaArgs) {
                    foreach ($ja in (Get-JavaArgFindings ([string]$prof.javaArgs))) { $profHits++; $secProf.Add("       $ja  <-- FLAGGED") }
                }
                Add-Timeline $prof.lastUsed 'launcher profile' "$($pr.Name) last launched" $lpPath $ctx.Timeline
            }
        }
    }
    if ($secProf.Count -eq 0) { $secProf.Add('  no launcher_profiles.json found') }
    return @{ Section = $secProf; Checked = $profChecked; Hits = $profHits }
}

# ======================================================================
# Launcher Discovery
# ======================================================================
function Get-LauncherList($u) {
    $tag = if ($u.Other) { ' (logged-in user)' } else { '' }
    @(
        @("Vanilla / TLauncher / SKLauncher / most cracked launchers$tag", "$($u.AppData)\.minecraft"),
        @("TLauncher$tag",                    "$($u.AppData)\.tlauncher"),
        @("TLauncher (user folder)$tag",      "$($u.Home)\.tlauncher"),
        @("SKLauncher$tag",                   "$($u.AppData)\.sklauncher"),
        @("Lunar Client$tag",                 "$($u.Home)\.lunarclient"),
        @("Badlion Client$tag",               "$($u.AppData)\BadlionClient"),
        @("Feather Client$tag",               "$($u.AppData)\.feather"),
        @("Prism Launcher$tag",               "$($u.AppData)\PrismLauncher"),
        @("PolyMC$tag",                       "$($u.AppData)\PolyMC"),
        @("MultiMC$tag",                      "$($u.AppData)\MultiMC"),
        @("Modrinth App$tag",                 "$($u.AppData)\ModrinthApp\profiles"),
        @("Modrinth App (old)$tag",           "$($u.AppData)\com.modrinth.theseus\profiles"),
        @("CurseForge$tag",                   "$($u.Home)\curseforge\minecraft"),
        @("CurseForge (Documents)$tag",       "$($u.Home)\Documents\curseforge\minecraft"),
        @("GDLauncher$tag",                   "$($u.AppData)\gdlauncher_next"),
        @("GDLauncher (old)$tag",             "$($u.AppData)\gdlauncher"),
        @("ATLauncher$tag",                   "$($u.AppData)\ATLauncher"),
        @("ATLauncher (user folder)$tag",     "$($u.Home)\ATLauncher"),
        @("Technic Launcher$tag",             "$($u.AppData)\.technic"),
        @("FTB App$tag",                      "$($u.LocalAppData)\.ftba"),
        @("FTB App (user folder)$tag",        "$($u.Home)\.ftba"),
        @("Hello Minecraft! Launcher$tag",    "$($u.Home)\.hmcl")
    )
}

function Discover-Launchers([ScanContext] $ctx, [object[]] $userHomes, [string[]] $rootsAll, [bool] $quick, [string] $up, [string] $baseDir) {
    $launcherList = @()
    foreach ($u in $userHomes) { $launcherList += Get-LauncherList $u }
    $roots = @($launcherList | ForEach-Object { $_[1] })

    if (-not $baseDir) { $baseDir = Split-Path -Parent $PSScriptRoot }
    $extra = Join-Path $baseDir 'extra_roots.txt'
    if (Test-Path -LiteralPath $extra) {
        foreach ($line in Get-Content -LiteralPath $extra -ErrorAction SilentlyContinue) {
            $t = $line.Trim()
            $t = ($t -replace '\s+#.*$', '').Trim()
            $t = $t.Trim('"')
            if (-not $t -or $t.StartsWith('#')) { continue }
            if ($t -eq '~') { $t = $up } elseif ($t.StartsWith('~\')) { $t = Join-Path $up $t.Substring(2) }
            $roots += [Environment]::ExpandEnvironmentVariables($t)
        }
    }

    $discovered = @()
    if (-not $quick) {
        Write-Host 'Searching for portable / custom launcher folders (use -Quick to skip)...'
        $searchStart = Get-Date
        $folderNames = @('.minecraft','instances','MultiMC','PolyMC','PrismLauncher','ATLauncher','GDLauncher','TLauncher','.tlauncher','HMCL','.hmcl','PCL')
        $bases = @()
        foreach ($u in $userHomes) {
            try {
                foreach ($sub in 'Desktop','Downloads','Documents','Games') { $bases += (Join-Path $u.Home $sub) }
                $od = Join-Path $u.Home 'OneDrive'
                if (Test-Path -LiteralPath $od) { foreach ($sub in 'Desktop','Downloads','Documents') { $bases += (Join-Path $od $sub) } }
            } catch { $err = $_.Exception.Message; Write-Host ("  base setup failed for {0}: {1}" -f $u.Home, $err) -ForegroundColor Yellow }
        }
        if ($env:OneDrive) { 
            try { foreach ($sub in 'Desktop','Downloads','Documents') { $bases += (Join-Path $env:OneDrive $sub) } } 
            catch { $err = $_.Exception.Message; Write-Host ("  OneDrive setup failed: {0}" -f $err) -ForegroundColor Yellow }
        }
        foreach ($b in ($bases | Sort-Object -Unique)) {
            if (Test-Path -LiteralPath $b) {
                Write-Host "  looking in $b"
                try { $discovered += Find-NamedDirs $b $folderNames 4 'launcher folder search' $ctx.ReadErrors $ctx.ReadErrorCount $ctx.ReadErrSeen } catch { $err = $_.Exception.Message; Write-Host ("  search failed on {0}: {1}" -f $b, $err) -ForegroundColor Yellow }
            }
        }
        foreach ($drive in [IO.DriveInfo]::GetDrives()) {
            try {
                if (($drive.DriveType -eq 'Fixed' -or $drive.DriveType -eq 'Removable') -and $drive.IsReady) {
                    $root = $drive.RootDirectory.FullName
                    if (-not $root) { continue }
                    Write-Host "  looking on $root"
                    try { $discovered += Find-NamedDirs $root $folderNames 4 'launcher folder search' $ctx.ReadErrors $ctx.ReadErrorCount $ctx.ReadErrSeen } catch { $err = $_.Exception.Message; Write-Host ("  search failed on {0}: {1}" -f $root, $err) -ForegroundColor Yellow }
                }
            } catch { $err = $_.Exception.Message; Write-Host ("  drive enumeration failed: {0}" -f $err) -ForegroundColor Yellow }
        }
        $discovered = @($discovered | Sort-Object -Unique)
        Write-Host "  search finished in $([int]((Get-Date) - $searchStart).TotalSeconds)s"
        $roots += $discovered
    }

    $rootsAll = @($roots | Where-Object { $_ } | ForEach-Object {
        $p = $_.Trim()
        if ($p.Length -gt 3) { $p = $p.TrimEnd('\') }
        $p
    } | Sort-Object -Unique)
    $roots = @($rootsAll | Where-Object { Test-Path -LiteralPath $_ })

    $instanceDirs = New-Object System.Collections.Generic.List[string]
    $seenInst = @{}
    function Add-Instance([string] $p) {
        if (-not $p) { return }
        $key = $p.TrimEnd('\')
        if ($seenInst.ContainsKey($key)) { return }
        $seenInst[$key] = $true
        $instanceDirs.Add($key)
    }
    foreach ($r in $roots) {
        Add-Instance $r
        $queue = New-Object System.Collections.Generic.Queue[object]
        $queue.Enqueue(@($r, 0))
        while ($queue.Count -gt 0) {
            $cur = $queue.Dequeue()
            $dir = $cur[0]; $depth = $cur[1]
            if ($depth -ge 3) { continue }
            foreach ($c in (Get-SubDirs $dir 'instance folder listing' $ctx.ReadErrors $ctx.ReadErrorCount $ctx.ReadErrSeen)) {
                if (Test-InstanceFolder $c) { Add-Instance $c; continue }
                if ($script:walkPrune -notcontains [IO.Path]::GetFileName($c)) { $queue.Enqueue(@($c, $depth + 1)) }
            }
        }
    }
    return @{ Roots = $roots; RootsAll = $rootsAll; Discovered = $discovered; InstanceDirs = @($instanceDirs); LauncherList = $launcherList }
}

# ======================================================================
# Mods Folders & Versions
# ======================================================================
function Collect-ModJarsAndVersions([ScanContext] $ctx, [string[]] $instanceDirs) {
    $secJars = New-Object System.Collections.Generic.List[string]
    $secVers = New-Object System.Collections.Generic.List[string]
    $flaggedJars = 0; $flaggedVers = 0
    $jarsOpened = 0
    $jarCache = $ctx.JarCache
    $seenMods = @{}; $seenVers = @{}

    foreach ($base in $instanceDirs) {
        $modsDir = Join-Path $base 'mods'
        if ((Test-Path -LiteralPath $modsDir) -and -not $seenMods[$modsDir]) {
            $seenMods[$modsDir] = $true
            $secJars.Add("  -- $modsDir")
            Get-ChildItem -LiteralPath $modsDir -File -Force -ErrorAction SilentlyContinue -ErrorVariable +modErrs | Where-Object { Test-Since $ctx $_ } | ForEach-Object {
                $k = Test-HitFast $_.Name
                if ($k) { $flaggedJars++; $secJars.Add("     $($_.Name)  ($($_.LastWriteTime))  <-- FLAGGED ($k)") }
                else    { $secJars.Add("     $($_.Name)  ($($_.LastWriteTime))") }
                if ($ctx.DeepJars -and $_.Name -match '(?i)\.jar(\.disabled)?$') {
                    $jkey = "$($_.FullName)|$($_.Length)|$($_.LastWriteTimeUtc.Ticks)"
                    if ($jarCache.ContainsKey($jkey)) { $meta = $jarCache[$jkey] }
                    else { $jarsOpened++; $meta = Get-JarMeta $_.FullName; $jarCache[$jkey] = $meta }
                    foreach ($fnd in (Get-JarFindings $meta $_.Name)) {
                        $flaggedJars++
                        $secJars.Add("       $fnd")
                    }
                    if ($meta.HasClasses -and -not $meta.HasMeta) {
                        $secJars.Add('       no mod metadata (plain library, or code injected without a mod loader)')
                    }
                }
            }
        }
        $verDir = Join-Path $base 'versions'
        if ((Test-Path -LiteralPath $verDir) -and -not $seenVers[$verDir]) {
            $seenVers[$verDir] = $true
            $secVers.Add("  -- $verDir")
            Get-ChildItem -LiteralPath $verDir -Directory -Force -ErrorAction SilentlyContinue -ErrorVariable +verErrs | Where-Object { Test-Since $ctx $_ } | ForEach-Object {
                $k = Test-HitFast $_.Name
                if ($k) { $flaggedVers++; $secVers.Add("     $($_.Name)  <-- FLAGGED ($k)") } else { $secVers.Add("     $($_.Name)") }
            }
        }
    }
    Add-ReadErrors $modErrs 'mods folder listing' $ctx.ReadErrors $ctx.ReadErrorCount $ctx.ReadErrSeen
    Add-ReadErrors $verErrs 'versions folder listing' $ctx.ReadErrors $ctx.ReadErrorCount $ctx.ReadErrSeen
    if ($secJars.Count -eq 0) { $secJars.Add('  no mods folders found') }
    if ($secVers.Count -eq 0) { $secVers.Add('  no versions folders found') }
    return @{ Jars = $secJars; Versions = $secVers; FlaggedJars = $flaggedJars; FlaggedVers = $flaggedVers; JarsOpened = $jarsOpened }
}

# ======================================================================
# Log Scanning (Keyword Hits + Mod Lists)
# ======================================================================
function Scan-Logs([ScanContext] $ctx, [CollectedFile[]] $copied, [int] $maxLogLines) {
    $kwCounts = @{}
    $logHits = 0; $chatHits = 0
    $secHits = New-Object System.Collections.Generic.List[string]
    $secMods = New-Object System.Collections.Generic.List[string]
    $flaggedMods = 0
    $scanIndex = 0
    $scanSkipped = 0
    $forgeRx = Get-ForgeRx

    foreach ($c in $copied) {
        $scanIndex++
        if ($copied.Count -gt 10 -and ($scanIndex % 5 -eq 0)) { Write-Host "  scanned $scanIndex/$($copied.Count)" }
        $raw = Get-LogText $c.Path $c.Extension
        $lines = @()
        $capped = $false
        if ($raw) {
            $raw = $raw.Replace("`r`n", "`n")
            $lines = $raw.Split("`n")
            if ($maxLogLines -gt 0 -and $lines.Count -gt $maxLogLines) {
                $lines = $lines[0..($maxLogLines - 1)]
                $capped = $true
            }
        }
        $shown = 0; $fileHits = 0
        $mods = New-Object System.Collections.Generic.List[string]
        $forgeMods = New-Object System.Collections.Generic.List[string]
        $forgeHint = [bool]($raw -and $forgeRx.IsMatch($raw))

        if ($c.Extension -eq '.log' -and $raw) {
            foreach ($m in [regex]::Matches($raw, '(?m)^\t- ([^\n]+)$')) { $mods.Add($m.Groups[1].Value.Trim()) }
            foreach ($m in [regex]::Matches($raw, '(?i)Found mod file (?:.+[\\/])?([^\\/]+\.jar)')) {
                $jn = $m.Groups[1].Value
                if (-not $forgeMods.Contains($jn)) { $forgeMods.Add($jn) }
            }
        }

        $present = @()
        if ($raw) { $present = @(Get-PresentAnchors $raw.ToLowerInvariant()) }
        if ($present.Count -eq 0) {
            $scanSkipped++
        } else {
            for ($li = 0; $li -lt $lines.Count; $li++) {
                $line = $lines[$li]
                if (-not $line) { continue }
                $ll = $line.ToLowerInvariant()
                $maybe = $false
                foreach ($a in $present) { if ($ll.IndexOf($a, [StringComparison]::Ordinal) -ge 0) { $maybe = $true; break } }
                if (-not $maybe) { continue }
                $m = Test-Hit $line
                if (-not $m) { continue }
                $fileHits++
                $isChat = Test-ChatLine $line
                if ($isChat) { $chatHits++ } else { $logHits++ }
                $key = $m.ToLower()
                if ($kwCounts.ContainsKey($key)) { $kwCounts[$key]++ } else { $kwCounts[$key] = 1 }
                if ($shown -lt 50) {
                    $shown++
                    $tag = if ($isChat) { 'CHAT' } else { 'LOG ' }
                    $txt = $line.Trim(); if ($txt.Length -gt 220) { $txt = $txt.Substring(0, 220) + '...' }
                    $secHits.Add("  [$tag] $($c.Name):$($li + 1)  (match: $m)  $txt")
                }
            }
        }
        if ($fileHits -gt $shown) { $secHits.Add("  ... $($fileHits - $shown) more hits in $($c.Name) not shown") }
        if ($capped) { $secHits.Add("  ... scan stopped after $maxLogLines lines for $($c.Name); the log is larger, so later lines were not checked") }

        if ($c.Extension -eq '.log') {
            if ($mods.Count -gt 0) {
                $secMods.Add("  -- $($c.Name) ($($mods.Count) mods)")
                foreach ($m in $mods) {
                    $k = Test-HitFast $m
                    if ($k) { $flaggedMods++; $secMods.Add("     $m  <-- FLAGGED ($k)") } else { $secMods.Add("     $m") }
                }
            }
            if ($forgeMods.Count -gt 0) {
                $secMods.Add("  -- $($c.Name) ($($forgeMods.Count) mod jars named in a Forge/NeoForge log)")
                foreach ($m in $forgeMods) {
                    $k = Test-HitFast $m
                    if ($k) { $flaggedMods++; $secMods.Add("     $m  <-- FLAGGED ($k)") } else { $secMods.Add("     $m") }
                }
            }
            if ($mods.Count -eq 0 -and $forgeMods.Count -eq 0 -and $forgeHint) {
                $secMods.Add("  -- $($c.Name): Forge/NeoForge log with no mod list. Check the mods folder section.")
            }
        }
    }
    if ($secHits.Count -eq 0) { $secHits.Add('  none found') }
    if ($secMods.Count -eq 0) { $secMods.Add('  no mod lists found in the copied logs') }
    return @{ Hits = $secHits; Mods = $secMods; LogHits = $logHits; ChatHits = $chatHits; FlaggedMods = $flaggedMods; ScanSkipped = $scanSkipped; KeywordCounts = $kwCounts }
}

Export-ModuleMember -Function *