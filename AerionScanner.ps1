# AerionScanner - read-only Minecraft log collector + keyword scanner for screenshares.
# It only COPIES logs next to this script and writes a local report. Nothing is uploaded.

$ErrorActionPreference = 'SilentlyContinue'

$out     = Join-Path $PSScriptRoot 'AerionScanner_Results'
$logsOut = Join-Path $out 'logs'
New-Item -ItemType Directory -Force $logsOut | Out-Null

# ---- Where to look (add your own paths, one per line, in extra_roots.txt) ----
$roots = @(
  "$env:APPDATA\.minecraft",
  "$env:APPDATA\PrismLauncher",
  "$env:APPDATA\ModrinthApp\profiles",
  "$env:USERPROFILE\curseforge\minecraft",
  "$env:USERPROFILE\.lunarclient"
)
$extra = Join-Path $PSScriptRoot 'extra_roots.txt'
if (Test-Path $extra) { $roots += Get-Content $extra | Where-Object { $_.Trim() } }

# ---- Keywords to flag (a hit is a lead, NOT proof) ----
$keywords = @(
  'meteor client','meteorclient','wurst','aristois','liquidbounce','bleachhack','salhack',
  'thunderhack','rusherhack','novoline','killaura','kill aura','autoclick','autoclicker',
  'auto clicker','xray','x-ray','baritone','nodus','konas','phobos','doomsday','vape',
  'inertia client','tenacity','astolfo','exhibition','azura','aimbot','triggerbot',
  'scaffold','nofall','reach hack','fastclient','fast client','dreamclient','slinky'
)
$pattern = '(?i)(' + (($keywords | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')'

# ---- Find log folders ----
$logDirs = foreach ($r in $roots) {
  if (Test-Path $r) {
    Get-ChildItem $r -Directory -Recurse -Depth 6 -Filter logs -ErrorAction SilentlyContinue
  }
}
$logs = foreach ($d in $logDirs) {
  Get-ChildItem $d.FullName -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Extension -in '.log', '.gz' } |
    ForEach-Object { $_ | Add-Member -NotePropertyName Instance -NotePropertyValue (Split-Path $d.FullName -Parent | Split-Path -Leaf) -PassThru }
}

$recent = $logs | Sort-Object LastWriteTime -Descending | Select-Object -First 10
$latest = $logs | Where-Object { $_.Name -eq 'latest.log' }
$picked = @($recent) + @($latest) | Sort-Object FullName -Unique

# ---- Copy ----
$copied = @()
$i = 0
foreach ($f in $picked) {
  $i++
  $dest = Join-Path $logsOut ("{0}-{1}-{2}" -f $i, $f.Instance, $f.Name)
  Copy-Item $f.FullName $dest
  $copied += [pscustomobject]@{ Path = $dest; Name = (Split-Path $dest -Leaf); Source = $f.FullName; Time = $f.LastWriteTime; Ext = $f.Extension }
}

function Get-LogLines($path, $ext) {
  if ($ext -eq '.gz') {
    try {
      $fs = [IO.File]::OpenRead($path)
      $gz = New-Object IO.Compression.GZipStream($fs, [IO.Compression.CompressionMode]::Decompress)
      $sr = New-Object IO.StreamReader($gz)
      $text = $sr.ReadToEnd(); $sr.Close(); $fs.Close()
      return ($text -split "`r?`n")
    } catch { return @() }
  }
  return (Get-Content $path -Encoding UTF8 -ErrorAction SilentlyContinue)
}

# ---- Report ----
$rep = New-Object System.Collections.Generic.List[string]
$rep.Add("AerionScanner report - $(Get-Date -Format 'yyyy-MM-dd HH:mm')")
$rep.Add("A keyword hit is a LEAD, not proof. Chat lines are other people talking, check them by hand.")
$rep.Add("")
$rep.Add("== Files copied: $($copied.Count) ==")
foreach ($c in $copied) { $rep.Add("  $($c.Name)   (modified $($c.Time))") }
$rep.Add("")

$totalHits = 0
$rep.Add("== Keyword hits ==")
foreach ($c in $copied) {
  $lines = Get-LogLines $c.Path $c.Ext
  $n = 0; $shown = 0
  foreach ($line in $lines) {
    $n++
    if ($line -match $pattern) {
      $totalHits++
      if ($shown -lt 50) {
        $shown++
        $tag = if ($line -match '\[CHAT\]') { 'CHAT' } else { 'LOG ' }
        $txt = $line.Trim(); if ($txt.Length -gt 220) { $txt = $txt.Substring(0, 220) + '...' }
        $rep.Add("  [$tag] $($c.Name):$n  $txt")
      }
    }
  }
}
if ($totalHits -eq 0) { $rep.Add("  none found") }
$rep.Add("")

$rep.Add("== Loaded mods (from logs that list them) ==")
foreach ($c in $copied) {
  if ($c.Ext -ne '.log') { continue }
  $lines = Get-LogLines $c.Path $c.Ext
  $mods = $lines | Where-Object { $_ -match '^\t- (.+)$' } | ForEach-Object { ($_ -replace '^\t- ', '').Trim() }
  if ($mods) {
    $rep.Add("  -- $($c.Name) ($(@($mods).Count) mods)")
    foreach ($m in $mods) {
      $flag = if ($m -match $pattern) { '  <-- FLAGGED' } else { '' }
      $rep.Add("     $m$flag")
    }
  }
}
$rep.Add("")

$rep.Add("== Jar files in mods folders ==")
$seen = @{}
foreach ($d in $logDirs) {
  $modsDir = Join-Path (Split-Path $d.FullName -Parent) 'mods'
  if ((Test-Path $modsDir) -and -not $seen[$modsDir]) {
    $seen[$modsDir] = $true
    $rep.Add("  -- $modsDir")
    Get-ChildItem $modsDir -File -ErrorAction SilentlyContinue | ForEach-Object {
      $flag = if ($_.Name -match $pattern) { '  <-- FLAGGED' } else { '' }
      $rep.Add("     $($_.Name)  ($($_.LastWriteTime))$flag")
    }
  }
}

$rep | Set-Content (Join-Path $out 'report.txt') -Encoding UTF8
# ---- Zip the results so they are easy to send ----
$zip = Join-Path $PSScriptRoot 'AerionScanner_Results.zip'
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path "$out\*" -DestinationPath $zip -Force

Write-Host "Done. $($copied.Count) logs copied, $totalHits keyword hit(s)."
Write-Host "Send this file: $zip"
if (Test-Path $zip) { Start-Process explorer.exe "/select,`"$zip`"" } else { Invoke-Item $out }
