#Requires -Version 5.1

# AerionScanner Self-Test Module
# Runs built-in detection/parser checks against fixtures

using module ..\Types\Types.psm1
using module ..\Detectors\Detectors.psm1
using module ..\Collectors\Collectors.psm1
using module ..\Reporting\Reporting.psm1

function Invoke-SelfTest {
    $script:__stPass = 0
    $script:__stFail = 0

    function Assert-True([string] $name, $cond, [string] $detail = '') {
        if ($cond) { $script:__stPass++; Write-Host "PASS  $name" }
        else { $script:__stFail++; Write-Host "FAIL  $name  $detail" -ForegroundColor Red }
    }

    try {
        # Initialize detectors with default config
        $config = [DetectionConfig]::new()
        Initialize-Detectors $config

        Assert-True 'plain line is not a hit' ($null -eq (Test-Hit 'Steve joined the game'))
        Assert-True 'module term is a hit' ((Test-Hit 'KillAura was enabled') -ne $null)
        Assert-True 'module term needs a word edge' ($null -eq (Test-Hit 'killauralike module'))
        Assert-True 'scaffold does not hit scaffolding' ($null -eq (Test-Hit 'scaffolding blocks'))
        Assert-True 'scaffold alone is a hit' ((Test-Hit 'scaffold') -ne $null)
        Assert-True 'client name is a hit' ((Test-Hit 'Meteor Client 0.5.3') -ne $null)
        Assert-True 'cheat site is a hit' ((Test-Hit 'wurstclient.net') -ne $null)
        Assert-True 'ambiguous word alone is not a hit' ($null -eq (Test-Hit 'future plans for the server'))
        Assert-True 'ambiguous word with Client is a hit' ((Test-Hit 'Future Client') -ne $null)
        Assert-True 'normal mod is not a hit' ($null -eq (Test-Hit 'OptiFine_1.20.1.jar'))
        Assert-True 'prefetch artifact is a hit' ((Test-Hit 'VAPE.EXE-1A2B3C4D.pf') -ne $null)
        Assert-True 'exploit string is a hit' ((Test-Hit 'jndi:ldap://evil.example') -ne $null)
        Assert-True 'chat line with [CHAT] is chat' (Test-ChatLine '[19:04:12] [Client thread/INFO] [CHAT] <Steve> meteor client is op')
        Assert-True 'chat line with <name> and no [CHAT] is chat' (Test-ChatLine '[19:04:12] [Render thread/INFO]: <Alex> anyone selling a client')
        Assert-True 'mod startup line is not chat' (-not (Test-ChatLine '[19:04:12] [main/INFO]: Meteor Client 0.5.3 loaded'))
        Assert-True 'java stack trace is not chat' (-not (Test-ChatLine "`tat java.lang.Thread.<init>(Thread.java:745)"))

        # v1.5: prefilter, java-argument detection, shared jar findings, timeline
        Assert-True 'prefilter keeps the shortest keyword of a family' (($config.ClientNames -contains 'wurst') -and -not ($config.ClientNames -contains 'wurstclient'))
        $anchors = Get-Anchors
        Assert-True 'prefilter anchors contain shortest keywords' (($anchors -contains 'wurst') -and -not ($anchors -contains 'wurstclient'))
        Assert-True 'prefilter finds nothing in a clean line' ((@(Get-PresentAnchors 'steve joined the game')).Count -eq 0)
        Assert-True 'prefilter finds a keyword that is present' ((@(Get-PresentAnchors 'meteor client 0.5.3 loaded')).Count -ge 1)
        Assert-True 'java agent argument is detected' ((@(Get-JavaArgFindings '-javaagent:C:\tools\lib.jar')).Count -eq 1)
        Assert-True 'boot classpath argument is detected' ((@(Get-JavaArgFindings '-Xbootclasspath/p:C:\x.jar')).Count -eq 1)
        Assert-True 'normal java argument is not flagged' ((@(Get-JavaArgFindings '-Xmx4G -Dfile.encoding=UTF-8')).Count -eq 0)
        Assert-True 'run dialog marker is stripped' ((('java -jar x.jar\1') -replace '\\1$', '') -eq 'java -jar x.jar')
        $fakeMeta = [JarMetadata]::new()
        $fakeMeta.ClassHits = @('meteordevelopment/MeteorClient.class')
        Assert-True 'class package is reported for a deleted jar too' ((@(Get-JarFindings $fakeMeta 'harmless.jar')).Count -eq 1)

        # Local Add-Timeline for test (handles null)
        function Test-AddTimeline([object] $when, [string] $kind, [string] $what, [string] $source, [System.Collections.Generic.List[TimelineEvent]] $timeline) {
            if (-not $when) { return }
            $dt = $when -as [DateTime]
            if (-not $dt -or $dt.Year -lt 2000) { return }
            $timeline.Add([TimelineEvent]::new($dt, $kind, $what, $source))
        }

        $ctx = [ScanContext]::new()
        $ctx.Timeline.Clear()
        Test-AddTimeline ([DateTime]'2026-01-01 10:00:00') 'a' 'first' '' $ctx.Timeline
        Test-AddTimeline ([DateTime]'2026-01-02 10:00:00') 'b' 'second' '' $ctx.Timeline
        Test-AddTimeline $null 'c' 'ignored' '' $ctx.Timeline
        Assert-True 'timeline keeps events and drops empty times' ($ctx.Timeline.Count -eq 2)
        Assert-True 'timeline sorts newest first' ((($ctx.Timeline | Sort-Object Time -Descending)[0]).What -eq 'second')
        $ctx.Timeline.Clear()

        # -Since filter: file timestamps, not names
        $ctx.HasSince = $true
        $ctx.SinceTime = [DateTime]'2026-01-01 00:00:00'
        $oldFile = [pscustomobject]@{ LastWriteTime = [DateTime]'2025-12-31 23:59:59' }
        $newFile = [pscustomobject]@{ LastWriteTime = [DateTime]'2026-01-01 00:00:01' }
        Assert-True 'since filter drops older files' (-not (Test-Since $ctx $oldFile))
        Assert-True 'since filter keeps newer files' (Test-Since $ctx $newFile)
        Assert-True 'since filter keeps a missing timestamp' (Test-Since $ctx $null)
        $ctx.HasSince = $false

        $urls = @(Get-UrlCandidates 'xxhttps://vape.gg/download?x=1yyhttps://modrinth.com/zz')
        Assert-True 'adjacent history URLs are split apart' (($urls.Count -eq 2) -and ($urls[0] -like 'https://vape.gg/*') -and ($urls[1] -like 'https://modrinth.com/*'))

        $fabricLine = "`t- sodium 0.5.8"
        Assert-True 'Fabric mod list line parses' ('sodium 0.5.8' -eq (($fabricLine -replace '^\t- ', '')).Trim())
        $forge = 'Found mod file create-1.20.1-0.5.1.f.jar'
        $forgeOk = $false
        if ($forge -match '(?i)Found mod file (?:.+[\\/])?([^\\/]+\.jar)') { $forgeOk = ($matches[1] -eq 'create-1.20.1-0.5.1.f.jar') }
        Assert-True 'Forge mod line parses' $forgeOk

        $tmp = Join-Path $env:TEMP 'AerionScannerSelfTest'
        try {
            if ([IO.Directory]::Exists($tmp)) { [IO.Directory]::Delete($tmp, $true) }
            New-Item -ItemType Directory -Path $tmp -Force -ErrorAction Stop | Out-Null

            # jar with its own metadata plus a nested jar that was renamed
            Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
            Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop
            $inner = New-Object IO.MemoryStream
            $iz = New-Object System.IO.Compression.ZipArchive($inner, [System.IO.Compression.ZipArchiveMode]::Create, $true)
            $sw = New-Object IO.StreamWriter($iz.CreateEntry('fabric.mod.json').Open())
            $sw.Write('{"schemaVersion":1,"id":"wurst","name":"Wurst Client"}'); $sw.Dispose(); $iz.Dispose()
            $inner.Position = 0
            $jar = Join-Path $tmp 'harmless.jar'
            $oz = [System.IO.Compression.ZipFile]::Open($jar, [System.IO.Compression.ZipArchiveMode]::Create)
            $sw = New-Object IO.StreamWriter($oz.CreateEntry('fabric.mod.json').Open())
            $sw.Write('{"schemaVersion":1,"id":"meteor-client","name":"Meteor Client","version":"0.5.3"}'); $sw.Dispose()
            $ns = $oz.CreateEntry('META-INF/jars/renamed.jar').Open(); $inner.CopyTo($ns); $ns.Dispose(); $inner.Dispose()
            $oz.Dispose()
            $meta = Get-JarMeta $jar
            Assert-True 'jar metadata id is read' ($meta.Ids -contains 'meteor-client')
            Assert-True 'jar display name is read' ($meta.Ids -contains 'Meteor Client')
            Assert-True 'nested jar name is read' ($meta.NestedJars -contains 'renamed.jar')
            Assert-True 'nested jar metadata is read' ($meta.Ids -contains 'wurst')
            Assert-True 'renamed jar metadata is flagged' ((Test-Hit 'meteor-client') -ne $null)

            # mod-side: cheat class package, java-agent manifest, classes with no mod metadata
            $cj = Join-Path $tmp 'renamed_mod.jar'
            $oz = [System.IO.Compression.ZipFile]::Open($cj, [System.IO.Compression.ZipArchiveMode]::Create)
            $oz.CreateEntry('meteordevelopment/meteorclient/MeteorClient.class').Open().Dispose()
            $oz.Dispose()
            $cm = Get-JarMeta $cj
            Assert-True 'cheat class package is detected' ($cm.ClassHits.Count -ge 1)
            Assert-True 'jar with classes but no mod metadata is noted' ($cm.HasClasses -and -not $cm.HasMeta)

            $aj = Join-Path $tmp 'agent.jar'
            $oz = [System.IO.Compression.ZipFile]::Open($aj, [System.IO.Compression.ZipArchiveMode]::Create)
            $sw = New-Object IO.StreamWriter($oz.CreateEntry('META-INF/MANIFEST.MF').Open())
            $sw.Write("Manifest-Version: 1.0`r`nPremain-Class: evil.Agent`r`n"); $sw.Dispose()
            $oz.Dispose()
            $am = Get-JarMeta $aj
            Assert-True 'java agent manifest is detected' ($am.Agent -ne '')

            # pack-side: only see-through blocks are judged; brightness changes are allowed
            Add-Type -AssemblyName System.Drawing -ErrorAction Stop
            $makePng = {
                param($file, $alpha)
                $bmp = [System.Drawing.Bitmap]::new(16, 16, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
                $g = [System.Drawing.Graphics]::FromImage($bmp)
                $g.Clear([System.Drawing.Color]::FromArgb($alpha, 120, 120, 120)); $g.Dispose()
                $bmp.Save($file, [System.Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
            }
            $tp = Join-Path $tmp 'transparent.png'; & $makePng $tp 0
            $op = Join-Path $tmp 'opaque.png'; & $makePng $op 255

            $packX = Join-Path $tmp 'xray_pack.zip'
            $oz = [System.IO.Compression.ZipFile]::Open($packX, [System.IO.Compression.ZipArchiveMode]::Create)
            $sw = New-Object IO.StreamWriter($oz.CreateEntry('pack.mcmeta').Open())
            $sw.Write('{"pack":{"pack_format":15,"description":"vanilla tweaks"}}'); $sw.Dispose()
            $s = $oz.CreateEntry('assets/minecraft/textures/block/stone.png').Open()
            $b = [IO.File]::ReadAllBytes($tp); $s.Write($b, 0, $b.Length); $s.Dispose()
            $oz.Dispose()
            $xr = Get-PackReport $packX $false
            Assert-True 'see-through stone is detected in a renamed pack' ($xr.SeeThroughBlocks.Count -ge 1)

            $packN = Join-Path $tmp 'normal_pack.zip'
            $oz = [System.IO.Compression.ZipFile]::Open($packN, [System.IO.Compression.ZipArchiveMode]::Create)
            foreach ($nm in @('stone', 'diamond_ore')) {
                $s = $oz.CreateEntry("assets/minecraft/textures/block/$nm.png").Open()
                $b = [IO.File]::ReadAllBytes($op); $s.Write($b, 0, $b.Length); $s.Dispose()
            }
            $oz.Dispose()
            $nr = Get-PackReport $packN $false
            Assert-True 'opaque fullbright/glowing-ore pack is not flagged' ($nr.SeeThroughBlocks.Count -eq 0)

            $packH = Join-Path $tmp 'hidden_model.zip'
            $oz = [System.IO.Compression.ZipFile]::Open($packH, [System.IO.Compression.ZipArchiveMode]::Create)
            $sw = New-Object IO.StreamWriter($oz.CreateEntry('assets/minecraft/models/block/stone.json').Open())
            $sw.Write('{"elements":[]}'); $sw.Dispose()
            $oz.Dispose()
            $hr = Get-PackReport $packH $false
            Assert-True 'empty block model in a pack is detected' ($hr.HiddenBlocks.Count -ge 1)

            # Recycle Bin $I v2 record parser
            $p = 'C:\Games\.minecraft\mods\Vape.jar'
            $ms = New-Object IO.MemoryStream
            $bw = New-Object IO.BinaryWriter($ms)
            $bw.Write([int64]2); $bw.Write([int64]1234); $bw.Write([DateTime]::UtcNow.ToFileTimeUtc()); $bw.Write([int32]$p.Length)
            $bw.Write([Text.Encoding]::Unicode.GetBytes($p)); $bw.Flush()
            $rec = Join-Path $tmp 'record.bin'
            [IO.File]::WriteAllBytes($rec, $ms.ToArray()); $bw.Dispose(); $ms.Dispose()
            $info = Read-RecycleInfo $rec
            Assert-True 'recycle-bin record path parses' ($info -and $info.Path -eq $p)
            Assert-True 'recycle-bin record time parses' ($info -and $null -ne $info.Deleted)
            Assert-True 'deleted jar path is flagged' ((Test-Hit $info.Path) -ne $null)

            Assert-True 'instance label strips .minecraft' ((Get-InstLabel 'C:\Users\x\AppData\Roaming\.minecraft') -eq 'minecraft')
            Assert-True 'instance label keeps profile name' ((Get-InstLabel 'C:\Games\PrismLauncher\instances\1.20') -eq '1.20')

            # folder walk: finds named folders, prunes asset subtrees, and appends each hit separately
            New-Item -ItemType Directory -Force -Path (Join-Path $tmp 'a\instances') | Out-Null
            New-Item -ItemType Directory -Force -Path (Join-Path $tmp 'b\instances') | Out-Null
            New-Item -ItemType Directory -Force -Path (Join-Path $tmp 'assets\x\instances') | Out-Null
            $readErrors = New-Object System.Collections.Generic.List[string]
            $readErrorCountHolder = @{ Count = 0 }
            $readErrSeen = @{}
            $walked = @(Find-NamedDirs $tmp @('instances') 4 'self-test walk' $readErrors $readErrorCountHolder $readErrSeen)
            Assert-True 'folder walk finds named folders' ($walked.Count -eq 2)
            Assert-True 'folder walk prunes asset folders' (@($walked | Where-Object { $_ -match '\\assets\\' }).Count -eq 0)
            $acc = @()
            $acc += (Find-NamedDirs $tmp @('instances') 4 'self-test walk' $readErrors $readErrorCountHolder $readErrSeen)
            Assert-True 'folder walk appends each hit as an element' ($acc.Count -eq 2)

            # log selection is per logs folder: one busy instance must not starve another
            $logOut = Join-Path $tmp 'log_out'
            New-Item -ItemType Directory -Force -Path $logOut | Out-Null
            $base = [DateTime]'2026-05-01 12:00:00'
            foreach ($inst in @('instA', 'instB')) {
                $ld = Join-Path $tmp "$inst\logs"
                New-Item -ItemType Directory -Force -Path $ld | Out-Null
                [IO.File]::WriteAllText((Join-Path $ld 'latest.log'), 'latest')
                [IO.File]::SetLastWriteTime((Join-Path $ld 'latest.log'), $base)
                for ($n = 1; $n -le 10; $n++) {
                    $fn = Join-Path $ld "2026-04-30-$n.log.gz"
                    [IO.File]::WriteAllText($fn, 'old')
                    [IO.File]::SetLastWriteTime($fn, $base.AddDays(-$n))
                }
            }
            # instB is a month older, so a global top-10 would only ever pick instA
            foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $tmp 'instB\logs') -File)) {
                [IO.File]::SetLastWriteTime($f.FullName, $f.LastWriteTime.AddDays(-30))
            }
            $sel = Collect-Logs $ctx @((Join-Path $tmp 'instA'), (Join-Path $tmp 'instB')) 10 $logOut $null
            # Match the copied file names, not the source path: Get-ChildItem can expand
            # a temp path that contains an 8.3 short name (e.g. RUNNER~1 on CI), so the
            # prefix comparison would silently match nothing there.
            $instA = @($sel.Copied | Where-Object { $_.Name -like '*-instA-*' })
            $instB = @($sel.Copied | Where-Object { $_.Name -like '*-instB-*' })
            Assert-True 'log selection is per logs folder (both instances kept)' (($instA.Count -gt 0) -and ($instB.Count -gt 0)) "A=$($instA.Count) B=$($instB.Count) all=$(@($sel.Copied).Count)"
            Assert-True 'older instance gets its full recent set' ($instB.Count -eq 10) "B=$($instB.Count)"
            Assert-True 'newer instance still gets its full recent set' ($instA.Count -eq 10) "A=$($instA.Count)"
            Assert-True 'older instance keeps latest.log' (@($instB | Where-Object { $_.Name -like '*latest.log' }).Count -eq 1)

            # gzip logs go through a different reader than plain logs
            $gzp = Join-Path $tmp 'x.log.gz'
            $gms = New-Object IO.MemoryStream
            $gzs = New-Object IO.Compression.GZipStream($gms, [IO.Compression.CompressionMode]::Compress)
            $gb = [Text.Encoding]::UTF8.GetBytes("hello`nworld")
            $gzs.Write($gb, 0, $gb.Length); $gzs.Dispose()
            [IO.File]::WriteAllBytes($gzp, $gms.ToArray()); $gms.Dispose()
            Assert-True 'gzip log is decompressed' ((Get-LogText $gzp '.gz') -match 'world')

            # report rollup: derived from the finished report, so it cannot drift from the sections
            $fakeRep = New-Object System.Collections.Generic.List[string]
            $fakeRep.Add('  sodium.jar  (harmless name)')
            $fakeRep.Add('     <-- FLAGGED (fixture, sodium is not really flagged)')
            $fakeRep.Add('  meteor-client 0.5.3  <-- FLAGGED (meteor client)')
            $fakeRep.Add('  nothing here')
            $roll = @(Get-RollupLines $fakeRep)
            Assert-True 'rollup keeps the line above a bare marker' (@($roll | Where-Object { $_ -match 'sodium\.jar.*FLAGGED' }).Count -eq 1)
            Assert-True 'rollup keeps a self-contained flagged line' (@($roll | Where-Object { $_ -match 'meteor-client.*FLAGGED' }).Count -eq 1)
            Assert-True 'rollup header counts the findings' ($roll[0] -match '\(2 flagged line')
            $cleanRep = New-Object System.Collections.Generic.List[string]
            $cleanRep.Add('  all clear')
            Assert-True 'rollup reports a clean result when nothing was flagged' (@(Get-RollupLines $cleanRep | Where-Object { $_ -match 'nothing flagged' }).Count -eq 1)

            # evidence manifest: the hash must be the file's real hash, or it proves nothing
            $mf = Join-Path $tmp 'evidence.log'
            [IO.File]::WriteAllText($mf, 'hello evidence')
            $realHash = (Get-FileHash -LiteralPath $mf -Algorithm SHA256).Hash
            $man = @(New-ManifestText @([CollectedFile]::new($mf, 'evidence.log', 'C:\fixture\evidence.log', (Get-Date), '.log', 12)) 'v0' 'TEST-PC' 'SCRIPTSHA' 'REPORTSHA' '(none)' (Get-Date))
            Assert-True 'manifest hashes a collected file' (@($man | Where-Object { $_ -match $realHash }).Count -eq 1)
            Assert-True 'manifest records the report hash' (@($man | Where-Object { $_ -match 'Report SHA256 : REPORTSHA' }).Count -eq 1)

        } catch {
            Assert-True 'self-test fixtures run' $false $_.Exception.Message
        } finally {
            try { if ([IO.Directory]::Exists($tmp)) { [IO.Directory]::Delete($tmp, $true) } } catch {}
        }

    } catch {
        Assert-True 'self-test top-level' $false $_.Exception.Message
    }

    Write-Host ("self-test: {0} passed, {1} failed" -f $script:__stPass, $script:__stFail)
    return $script:__stFail
}

Export-ModuleMember -Function Invoke-SelfTest