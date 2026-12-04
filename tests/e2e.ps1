# End-to-end test: build a fake Windows profile, run the real script against it, and check the
# report and the evidence manifest. The unit tests in -SelfTest cover parsers; this covers the
# wiring between them, which is where the bugs actually were (a recovery block behind a list cap, a
# jar cache key that could collide, a URL that swallowed the next one).
#
# Run:  powershell -ExecutionPolicy Bypass -File tests\e2e.ps1

$ErrorActionPreference = 'Stop'
$repo   = Split-Path -Parent $PSScriptRoot
$tool   = Join-Path $repo 'AerionScanner.ps1'
if (-not (Test-Path -LiteralPath $tool)) { throw "AerionScanner.ps1 not found next to tests\" }

$fail = 0
function Check([string]$name, $cond, [string]$detail = '') {
  if ($cond) { Write-Host "PASS  $name" }
  else {
    $script:fail++
    Write-Host "FAIL  $name" -ForegroundColor Red
    if ($detail) { Write-Host "      $detail" -ForegroundColor DarkGray }
  }
}

$sandbox = Join-Path ([IO.Path]::GetTempPath()) ('aerion-e2e-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
$saved = @{
  USERPROFILE  = $env:USERPROFILE
  APPDATA      = $env:APPDATA
  LOCALAPPDATA = $env:LOCALAPPDATA
}

try {
  # ---------------------------------------------------------------- fixtures
  $mc    = Join-Path $sandbox 'AppData\Roaming\.minecraft'
  $logs  = Join-Path $mc 'logs'
  $mods  = Join-Path $mc 'mods'
  $crash = Join-Path $mc 'crash-reports'
  $cfg   = Join-Path $mc 'config'
  $rps   = Join-Path $mc 'resourcepacks'
  foreach ($d in @($logs, $mods, $crash, $cfg, $rps, (Join-Path $sandbox 'Desktop'))) {
    [void][IO.Directory]::CreateDirectory($d)
  }

  # a log with no keyword at all: the prefilter must skip it
  $clean = New-Object System.Text.StringBuilder
  for ($i = 0; $i -lt 5000; $i++) { [void]$clean.Append("[19:04:12] [Render thread/INFO]: preparing spawn area $i`n") }
  [IO.File]::WriteAllText((Join-Path $logs '2026-01-01-1.log'), $clean.ToString())

  # latest.log: mod list, a chat line, and a mod-file line
  $latest = @(
    '[19:00:00] [main/INFO]: Loading Minecraft 1.20.1',
    "`t- sodium 0.5.8",
    "`t- meteor-client 0.5.3",
    '[19:00:05] [Render thread/INFO]: [CHAT] <Alex> meteor client is op',
    '[19:00:09] [main/INFO]: Found mod file Vape.jar of type MOD',
    '[19:00:10] [Render thread/INFO]: joined the game'
  ) -join "`n"
  [IO.File]::WriteAllText((Join-Path $logs 'latest.log'), $latest)

  # gzip log: exercises the decompress path
  $gms = New-Object IO.MemoryStream
  $gzs = New-Object IO.Compression.GZipStream($gms, [IO.Compression.CompressionMode]::Compress)
  $gb  = [Text.Encoding]::UTF8.GetBytes("[19:01:00] [main/INFO]: killaura module enabled`n")
  $gzs.Write($gb, 0, $gb.Length); $gzs.Dispose()
  [IO.File]::WriteAllBytes((Join-Path $logs '2026-01-01-2.log.gz'), $gms.ToArray()); $gms.Dispose()

  # jars: one honest, one renamed cheat whose metadata still names it
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $z = [IO.Compression.ZipFile]::Open((Join-Path $mods 'sodium.jar'), 'Create')
  $w = New-Object IO.StreamWriter($z.CreateEntry('fabric.mod.json').Open())
  $w.Write('{"id":"sodium","name":"Sodium"}'); $w.Dispose(); $z.Dispose()
  $z = [IO.Compression.ZipFile]::Open((Join-Path $mods 'OptiFine_1.20.1.jar'), 'Create')
  $w = New-Object IO.StreamWriter($z.CreateEntry('fabric.mod.json').Open())
  $w.Write('{"id":"meteor-client","name":"Meteor Client"}'); $w.Dispose(); $z.Dispose()

  # crash report that names a jar
  [IO.File]::WriteAllText((Join-Path $crash 'crash-2026-01-01.txt'), "Mod List:`n`tVape.jar`nDescription: test")
  [IO.File]::WriteAllText((Join-Path $cfg 'settings.json'), '{}')

  # an xray resource pack: stone fully transparent
  Add-Type -AssemblyName System.Drawing
  $png = Join-Path $sandbox 'stone.png'
  $bmp = [System.Drawing.Bitmap]::new(16, 16, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
  $g   = [System.Drawing.Graphics]::FromImage($bmp)
  $g.Clear([System.Drawing.Color]::FromArgb(0, 120, 120, 120)); $g.Dispose()
  $bmp.Save($png, [System.Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
  $z = [IO.Compression.ZipFile]::Open((Join-Path $rps 'vanilla_tweaks.zip'), 'Create')
  $w = New-Object IO.StreamWriter($z.CreateEntry('pack.mcmeta').Open())
  $w.Write('{"pack":{"pack_format":15,"description":"vanilla tweaks"}}'); $w.Dispose()
  $entry = $z.CreateEntry('assets/minecraft/textures/block/stone.png').Open()
  $pb = [IO.File]::ReadAllBytes($png); $entry.Write($pb, 0, $pb.Length); $entry.Dispose(); $z.Dispose()

  # a client config folder outside any instance, and a browser URL
  [void][IO.Directory]::CreateDirectory((Join-Path $sandbox 'AppData\Roaming\.vape'))
  $histDir = Join-Path $sandbox 'AppData\Local\Google\Chrome\User Data\Default'
  [void][IO.Directory]::CreateDirectory($histDir)
  [IO.File]::WriteAllBytes((Join-Path $histDir 'History'),
    [Text.Encoding]::ASCII.GetBytes("http://example.com/`0https://vape.gg/download?x=1`0https://modrinth.com/mod/sodium`0"))

  # ---------------------------------------------------------------- run it
  $modulesSrc = Join-Path $repo 'Modules'
  function New-RunCopy([string] $dir) {
    [void][IO.Directory]::CreateDirectory($dir)
    Copy-Item -LiteralPath $tool -Destination (Join-Path $dir 'AerionScanner.ps1') -Force
    Copy-Item -LiteralPath $modulesSrc -Destination (Join-Path $dir 'Modules') -Recurse -Force
    return $dir
  }

  $runDir = New-RunCopy (Join-Path $sandbox 'run')
  $copy = Join-Path $runDir 'AerionScanner.ps1'

  $env:USERPROFILE  = $sandbox
  $env:APPDATA      = Join-Path $sandbox 'AppData\Roaming'
  $env:LOCALAPPDATA = Join-Path $sandbox 'AppData\Local'

  # -WhatIf must preview the scan without writing a single file.
  $whatifDir = New-RunCopy (Join-Path $sandbox 'whatif')
  $wout = & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $whatifDir 'AerionScanner.ps1') -WhatIf -Quick -DeepJars -NoZip -NoOpen 2>&1 | Out-String
  $wcode = $LASTEXITCODE
  Check 'WhatIf exits 0' ($wcode -eq 0) "exit code $wcode`n$wout"
  Check 'WhatIf writes no results folder' (-not [IO.Directory]::Exists((Join-Path $whatifDir 'AerionScanner_Results')))
  Check 'WhatIf writes no zip' (@(Get-ChildItem -LiteralPath $whatifDir -Filter '*.zip' -File -ErrorAction SilentlyContinue).Count -eq 0)
  Check 'WhatIf previews the logs it would collect' ($wout -match 'Scanning [1-9][0-9]* copied log file')

  # -Since must filter by file timestamp.
  $sinceDir = New-RunCopy (Join-Path $sandbox 'since')
  $sout = & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $sinceDir 'AerionScanner.ps1') -Since '2999-01-01T00:00:00' -Quick -DeepJars -NoZip -NoOpen 2>&1 | Out-String
  $scode = $LASTEXITCODE
  $srep = Join-Path $sinceDir 'AerionScanner_Results\report.txt'
  Check 'Since run exits 0' ($scode -eq 0) "exit code $scode`n$sout"
  Check 'Since run writes a report' ([IO.File]::Exists($srep))
  Check 'Since future cutoff collects no logs' ($sout -match 'Scanning 0 copied log file')
  Check 'Since future cutoff has no log hits' ([IO.File]::Exists($srep) -and -not ([IO.File]::ReadAllText($srep) -match 'killaura'))

  $sw = [Diagnostics.Stopwatch]::StartNew()
  $output = & powershell -NoProfile -ExecutionPolicy Bypass -File $copy -Quick -DeepJars -NoZip -NoOpen 2>&1 | Out-String
  $code = $LASTEXITCODE
  $sw.Stop()

  # Write full output for debugging
  [IO.File]::WriteAllText((Join-Path $sandbox 'e2e_output.txt'), $output)

  Check 'the tool exits 0' ($code -eq 0) "exit code $code`n$output"

  $results  = Join-Path $runDir 'AerionScanner_Results'
  $reportF  = Join-Path $results 'report.txt'
  $reportJson = Join-Path $results 'report.json'
  $manifest = Join-Path $results 'manifest.txt'
  Check 'report.txt is written' ([IO.File]::Exists($reportF))
  Check 'report.json is written' ([IO.File]::Exists($reportJson))
  Check 'manifest.txt is written' ([IO.File]::Exists($manifest))
  if (-not [IO.File]::Exists($reportF)) { throw 'no report to check' }

  $report = [IO.File]::ReadAllText($reportF)
  $reportJsonText = [IO.File]::ReadAllText($reportJson)
  $manifestText = if ([IO.File]::Exists($manifest)) { [IO.File]::ReadAllText($manifest) } else { '' }

  # ---------------------------------------------------------------- content
  Check 'finds the fake .minecraft'            ($report.Contains($mc))
  Check 'clean log was skipped by the prefilter' ($output -match '\(1 had no keyword')
  Check 'gz log hit is reported'               ($report -match 'killaura')
  Check 'chat hit is tagged, not counted as proof' ($report -match '\[CHAT\].*meteor client is op')
  Check 'renamed jar is caught by its metadata' ($report -match 'metadata: meteor-client.*FLAGGED')
  Check 'xray resource pack is flagged'        ($report -match 'POSSIBLE XRAY')
  Check 'client config folder outside an instance is listed' ($report.Contains('.vape'))
  Check 'browser URL is flagged'               ($report -match 'vape\.gg')
  Check 'findings rollup is at the top'        ($report -match 'FINDINGS AT A GLANCE')
  Check 'rollup repeats the jar finding'       ($report -match 'FINDINGS AT A GLANCE[\s\S]{0,4000}meteor-client')

  # ---------------------------------------------------------------- JSON report validation
  Check 'JSON report is valid' ($null -ne ($reportJsonText | ConvertFrom-Json -ErrorAction SilentlyContinue))
  $json = $reportJsonText | ConvertFrom-Json
  Check 'JSON has version field' ($json.version -eq 'v1.7.1')
  Check 'JSON has summary section' ($null -ne $json.summary)
  Check 'JSON summary has logHits' ($json.summary.logHits -ge 0)
  Check 'JSON summary has chatHits' ($json.summary.chatHits -ge 0)
  Check 'JSON has timeline array' ($json.timeline -is [array])

  # ---------------------------------------------------------------- manifest
  Check 'manifest records the report hash' ($manifestText -match 'Report SHA256 : ([0-9A-Fa-f]{64})')
  if ($manifestText -match 'Report SHA256 : ([0-9A-Fa-f]{64})') {
    $want = (Get-FileHash -LiteralPath $reportF -Algorithm SHA256).Hash
    Check 'manifest report hash is the real one' ($Matches[1] -eq $want) "manifest $($Matches[1]) vs actual $want"
  }

  $logsOut = Join-Path $results 'logs'
  $checked = 0; $bad = 0
  foreach ($line in ($manifestText -split "`r?`n")) {
    if ($line -notmatch '^([0-9A-Fa-f]{64})\s+\d+\s+(.+?)\s+<- ') { continue }
    $hash = $Matches[1]; $name = $Matches[2].Trim()
    $file = Join-Path $logsOut $name
    if (-not [IO.File]::Exists($file)) { $bad++; continue }
    $actual = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    if ($actual -ne $hash) { $bad++; Write-Host "      hash mismatch for $name" -ForegroundColor DarkGray }
    $checked++
  }
  Check 'manifest lists every collected log' ($checked -ge 3) "checked $checked file(s)"
  Check 'every manifest hash matches the file on disk' ($bad -eq 0) "$bad mismatch(es)"

  Write-Host ''
  Write-Host ("e2e: {0} check(s) verified, {1} failed, {2:N1}s" -f $checked, $fail, $sw.Elapsed.TotalSeconds)
  if ($fail -gt 0) { exit 1 }
  exit 0
} finally {
  $env:USERPROFILE  = $saved.USERPROFILE
  $env:APPDATA      = $saved.APPDATA
  $env:LOCALAPPDATA = $saved.LOCALAPPDATA
  if ($env:AERION_E2E_KEEP) {
    Write-Host "kept sandbox: $sandbox" -ForegroundColor Yellow
  } else {
    try { if ([IO.Directory]::Exists($sandbox)) { [IO.Directory]::Delete($sandbox, $true) } } catch {}
  }
}
