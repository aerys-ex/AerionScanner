# AerionScanner v1.2.1 - read-only Minecraft log collector + keyword scanner for screenshares.
# It only COPIES logs next to this script and writes a local report. Nothing is uploaded.
# Optional: run with -Quick to skip the slower search for portable/custom launcher folders.

param([switch]$Quick)

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference    = 'SilentlyContinue'

if (-not $PSScriptRoot) {
  Write-Host 'Run this script with: powershell -ExecutionPolicy Bypass -File AerionScanner.ps1'
  exit 1
}

$out     = Join-Path $PSScriptRoot 'AerionScanner_Results'
$logsOut = Join-Path $out 'logs'
$zip     = Join-Path $PSScriptRoot 'AerionScanner_Results.zip'

# If anything unexpected stops the script, say so instead of silently leaving half a result.
trap {
  Write-Host ''
  Write-Host "AerionScanner stopped early: $($_.Exception.Message)" -ForegroundColor Red
  Write-Host "Partial results may be in: $out"
  exit 1
}

# Start from a clean output folder so old copies can never end up in the new zip.
try {
  if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Recurse -Force -ErrorAction Stop }
  New-Item -ItemType Directory -Force -Path $logsOut -ErrorAction Stop | Out-Null
} catch {
  Write-Host "Cannot create $out." -ForegroundColor Red
  Write-Host 'Extract the tool to a normal folder you can write to (not inside the zip), then run it again.'
  exit 1
}

$ad = $env:APPDATA
$la = $env:LOCALAPPDATA
$up = $env:USERPROFILE
$recentCount = 10

if (-not $up) {
  Write-Host 'Cannot find your user profile (USERPROFILE is empty). Run this from a normal desktop session.' -ForegroundColor Red
  exit 1
}

# When the tool is started as a different administrator account, the game belongs to the user who
# is logged in, not to the admin account. Find that profile too and check it as well.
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

# ======================================================================
#  1. WHERE TO LOOK
# ======================================================================
# Launchers / clients we know about (name, folder). Folders that exist are listed in the
# report and scanned for logs. Paths can vary by version, missing ones are simply skipped.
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

$launcherList = @()
foreach ($u in $userHomes) { $launcherList += Get-LauncherList $u }

$roots = @($launcherList | ForEach-Object { $_[1] })

# extra_roots.txt: one path per line. Environment variables like %APPDATA% and ~ work.
# Lines starting with # are ignored, and a "  # comment" at the end of a line is removed.
$extra = Join-Path $PSScriptRoot 'extra_roots.txt'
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

# Search for portable / custom launcher folders (MultiMC, ATLauncher, HMCL, PCL, USB drives...)
$discovered = @()
if (-not $Quick) {
  Write-Host 'Searching for portable / custom launcher folders (use -Quick to skip)...'
  $searchStart = Get-Date
  $folderNames = @('.minecraft','instances','MultiMC','PolyMC','PrismLauncher','ATLauncher','GDLauncher','TLauncher','.tlauncher','HMCL','.hmcl','PCL')
  $skip = @(
    'Windows','$Recycle.Bin','System Volume Information','Program Files','Program Files (x86)','ProgramData','Users',
    'Recovery','PerfLogs','$WinREAgent','Windows.old','$SysReset','$Windows.~BT','$Windows.~WS','MSOCache','Config.Msi',
    'node_modules','.git'
  )
  $bases = @()
  foreach ($u in $userHomes) {
    foreach ($sub in 'Desktop','Downloads','Documents','Games') { $bases += (Join-Path $u.Home $sub) }
    $od = Join-Path $u.Home 'OneDrive'
    if (Test-Path -LiteralPath $od) { foreach ($sub in 'Desktop','Downloads','Documents') { $bases += (Join-Path $od $sub) } }
  }
  if ($env:OneDrive) { foreach ($sub in 'Desktop','Downloads','Documents') { $bases += (Join-Path $env:OneDrive $sub) } }
  foreach ($b in ($bases | Sort-Object -Unique)) {
    if (Test-Path -LiteralPath $b) {
      Write-Host "  looking in $b"
      # don't follow junctions/symlinks: they duplicate results and can loop
      $discovered += Get-ChildItem -LiteralPath $b -Directory -Recurse -Depth 4 -Attributes !ReparsePoint -ErrorAction SilentlyContinue |
        Where-Object { $folderNames -contains $_.Name } | ForEach-Object { $_.FullName }
    }
  }
  foreach ($drive in [IO.DriveInfo]::GetDrives()) {
    if (($drive.DriveType -eq 'Fixed' -or $drive.DriveType -eq 'Removable') -and $drive.IsReady) {
      $root = $drive.RootDirectory.FullName
      Write-Host "  looking on $root"
      $top = Get-ChildItem -LiteralPath $root -Directory -Force -Attributes !ReparsePoint -ErrorAction SilentlyContinue
      foreach ($t in $top) {
        if ($skip -contains $t.Name) { continue }
        if ($folderNames -contains $t.Name) { $discovered += $t.FullName }
        $discovered += Get-ChildItem -LiteralPath $t.FullName -Directory -Recurse -Depth 3 -Attributes !ReparsePoint -ErrorAction SilentlyContinue |
          Where-Object { $folderNames -contains $_.Name } | ForEach-Object { $_.FullName }
      }
    }
  }
  Write-Host "  search finished in $([int]((Get-Date) - $searchStart).TotalSeconds)s"
  $roots += $discovered
}

# Normalise. Keep drive roots like "D:\" intact (trimming them to "D:" would scan the wrong folder).
$roots = @($roots | Where-Object { $_ } | ForEach-Object {
  $p = $_.Trim()
  if ($p.Length -gt 3) { $p = $p.TrimEnd('\') }
  $p
} | Sort-Object -Unique | Where-Object { Test-Path -LiteralPath $_ })

# ======================================================================
#  2. WHAT TO FLAG (a hit is a lead, NOT proof)
# ======================================================================
# Distinctive client names. Matched anywhere a name starts (so "wurst" also hits "wurst-client-7.jar").
$clientNames = @(
  # open source / free clients
  'meteor client','meteorclient','meteor-client','meteor_client','wurst','liquidbounce','liquid bounce','fdpclient','fdp client',
  'bleachhack','bleach hack','salhack','sal hack','thunderhack','thunder hack','rusherhack','rusher hack','aristois','nodus',
  'konas','phobos','3arthh4ck','earthhack','gamesense','kamiblue','kami blue','forgehax','huzuni','seppuku','trollhack',
  'xulu','baritone','bananaplus','banana plus','skillclient','skill client','novoline','astolfo','doomsday',
  # paid / pvp / ghost clients
  'pandaware','dortware','ravenb','raven b+','slinky','fastclient','fast client','dreamclient',
  # russian-scene clients
  'nursultan','wexside','akrien','deadcode',
  # bedrock
  'horion','nitr0',
  # generic wording and cheat sites
  'ghost client','ghostclient','cheat client','cheatclient','hacked client','hackedclient','hack client','hackclient',
  'vape.gg','wurstclient.net','meteorclient.com','liquidbounce.net','rusherhack.org','unknowncheats','mpgh.net'
)
# Names that are also normal words: only flagged as "<name> client", "<name>-5.2.jar" or a file like
# "Vape.exe" / "VAPE.EXE-1A2B3C4D.pf". A plain word in chat does not hit them.
$ambiguousNames = @(
  'future','impact','rise','sigma','moon','drip','remix','flux','entropy','raven','intent','azura','exhibition','tenacity',
  'inertia','zeroday','whiteout','adjust','dream','opai','myau','hanabi','wolfram','ares','ethereal','jigsaw','augustus',
  'celestial','expensive','cosmos','pyro','orion','prestige','osiris','vape','nightx','zephyr','coffee','excellent'
)
$specialNames = @('vape[\s_\-]?v[0-9]','vape[\s_\-]?lite')
# Cheat module names. Must stand alone as a word, so "scaffold" will not hit "scaffolding".
$moduleTerms = @(
  'killaura','kill aura','aimbot','aim bot','aimassist','aim assist','triggerbot','trigger bot','autoclicker','auto clicker',
  'autoclick','auto click','crystalaura','crystal aura','autocrystal','auto crystal','anchoraura','anchor aura','autototem',
  'auto totem','nofall','no fall','noslow','no slow','antiknockback','anti knockback','antikb','anti kb','bhop','bunnyhop',
  'bunny hop','speedhack','speed hack','flyhack','fly hack','scaffold','scaffoldwalk','scaffold walk','cheststealer',
  'chest stealer','antibot','anti bot','autoarmor','auto armor','reach hack','reachhack','wallhack','wall hack',
  'xray','x-ray','freecam','cheat engine'
)
# Exploit indicators
$exploitTerms = @('jndi:','log4shell','crash exploit','crasher','bookban','nbt crash','packet exploit')

# "<name> client" / "<name>-5.2.jar" / "<name>.exe" / "<name> 4.0" style names for the ambiguous
# names. The third branch also matches artifacts such as "Vape.jar" and Prefetch's
# "VAPE.EXE-1A2B3C4D.pf", the fourth matches loaded-mod names and version folders like "Vape 4.0".
$cPart = (@($clientNames | ForEach-Object { [regex]::Escape($_) }) +
          @($ambiguousNames | ForEach-Object { [regex]::Escape($_) + '[\s_\-.]?client' }) +
          @($ambiguousNames | ForEach-Object { [regex]::Escape($_) + '[\s_\-]?v?[0-9][0-9.a-z_\-]*\.(?:jar|exe|zip|dll)' }) +
          @($ambiguousNames | ForEach-Object { [regex]::Escape($_) + '[^\\/\s]*\.(?:jar|exe|dll|pf|lnk|zip|bat)' }) +
          @($ambiguousNames | ForEach-Object { [regex]::Escape($_) + '[\s_\-]v?[0-9]+\.[0-9]' }) +
          $specialNames) -join '|'
$mPart = ($moduleTerms | ForEach-Object { [regex]::Escape($_) }) -join '|'
$ePart = ($exploitTerms | ForEach-Object { [regex]::Escape($_) }) -join '|'
$pattern = "(?i)((?<![a-z])(?:$cPart)|(?<![a-z])(?:$mPart)(?![a-z])|(?<![a-z])(?:$ePart))"
$rx = New-Object System.Text.RegularExpressions.Regex($pattern, 'Compiled')
$keywordTotal = (@($clientNames) + @($ambiguousNames) + @($specialNames) + @($moduleTerms) + @($exploitTerms) | Sort-Object -Unique).Count

function Test-Hit([string]$s) {
  if (-not $s) { return $null }
  $m = $rx.Match($s)
  if ($m.Success) { return $m.Groups[1].Value }
  return $null
}

# Player chat is usually tagged [CHAT], but some clients/mods log it as "<Player> message".
# The lookbehind keeps Java stack traces ("at pkg.Class.<init>(...)") out.
function Test-ChatLine([string]$line) {
  if ($line -match '\[CHAT\]') { return $true }
  return ($line -match '(?<![.\w])<[A-Za-z0-9_]{2,16}>\s+\S')
}

# ======================================================================
#  3. HELPERS
# ======================================================================
function Get-Label($logsDir) {
  $p = Split-Path $logsDir -Parent
  $leaf = Split-Path $p -Leaf
  if ($leaf -eq '.minecraft' -or $leaf -eq 'minecraft') {
    $pp = Split-Path (Split-Path $p -Parent) -Leaf
    if ($pp -and $pp -ne 'Roaming' -and $pp -ne $env:USERNAME) { $leaf = "$pp-$leaf" }
  }
  $leaf = $leaf.TrimStart('.')
  if (-not $leaf) { $leaf = 'minecraft' }
  return ($leaf -replace '[\\/:*?"<>|]', '_')
}

function Copy-Safe($src, $dest, $time) {
  try { Copy-Item -LiteralPath $src -Destination $dest -ErrorAction Stop; return $true } catch {}
  # file is probably open in the running game: read it with a shared lock instead
  $in = $null
  $o  = $null
  try {
    $in = New-Object IO.FileStream($src, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    $o  = [IO.File]::Create($dest)
    $in.CopyTo($o)
    $o.Close(); $o = $null
    (Get-Item -LiteralPath $dest).LastWriteTime = $time
    return $true
  } catch { return $false }
  finally {
    # never leave a locked handle behind, or zipping the results would fail
    if ($o)  { try { $o.Dispose() }  catch {} }
    if ($in) { try { $in.Dispose() } catch {} }
  }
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
  return (Get-Content -LiteralPath $path -Encoding UTF8 -ReadCount 0 -ErrorAction SilentlyContinue)
}

# ======================================================================
#  4. COLLECT LOGS
# ======================================================================
Write-Host 'Collecting logs...'
$logDirs = @(foreach ($r in $roots) {
  Get-ChildItem -LiteralPath $r -Directory -Recurse -Depth 6 -Filter logs -Force -ErrorAction SilentlyContinue
}) | Sort-Object FullName -Unique

$logs = @(foreach ($d in $logDirs) {
  $label = Get-Label $d.FullName
  # when a second user profile is scanned, keep the two users' logs apart in the report
  if ($otherHome -and $d.FullName.StartsWith($otherHome, [StringComparison]::OrdinalIgnoreCase)) {
    $label = "$(Split-Path $otherHome -Leaf)-$label"
  }
  Get-ChildItem -LiteralPath $d.FullName -File -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.Extension -eq '.log' -or $_.Extension -eq '.gz' } |
    ForEach-Object { $_ | Add-Member -NotePropertyName Instance -NotePropertyValue $label -PassThru }
}) | Sort-Object FullName -Unique

$recent = $logs | Sort-Object LastWriteTime -Descending | Select-Object -First $recentCount
$latest = $logs | Where-Object { $_.Name -eq 'latest.log' }
$picked = @(@($recent) + @($latest) | Sort-Object FullName -Unique)

Write-Host "Copying $($picked.Count) log file(s)..."
$copied = @()
$failed = @()
$i = 0
foreach ($f in $picked) {
  $i++
  $name = ('{0}-{1}-{2}' -f $i, $f.Instance, $f.Name) -replace '[\\/:*?"<>|]', '_'
  # keep the full destination path well below MAX_PATH; the index at the front keeps names unique
  if ($name.Length -gt 100) { $name = $name.Substring(0, 100) }
  $dest = Join-Path $logsOut $name
  if (Copy-Safe $f.FullName $dest $f.LastWriteTime) {
    # a copied hidden log stays hidden, which hides it from Explorer and from some zippers
    try { (Get-Item -LiteralPath $dest -Force).Attributes = [IO.FileAttributes]::Normal } catch {}
    $copied += [pscustomobject]@{ Path = $dest; Name = $name; Source = $f.FullName; Time = $f.LastWriteTime; Ext = $f.Extension }
  } else { $failed += $f.FullName }
}

# ======================================================================
#  5. SCAN (one pass per file: keyword hits and mod lists together)
# ======================================================================
Write-Host "Scanning $($copied.Count) copied log file(s)..."
$kwCounts = @{}
$logHits = 0; $chatHits = 0
$secHits = New-Object System.Collections.Generic.List[string]
$secMods = New-Object System.Collections.Generic.List[string]
$flaggedMods = 0
$scanIndex = 0
foreach ($c in $copied) {
  $scanIndex++
  if ($copied.Count -gt 10 -and ($scanIndex % 5 -eq 0)) { Write-Host "  scanned $scanIndex/$($copied.Count)" }
  $lines = Get-LogLines $c.Path $c.Ext
  $n = 0; $shown = 0; $fileHits = 0
  $mods = New-Object System.Collections.Generic.List[string]
  $forgeMods = New-Object System.Collections.Generic.List[string]
  $forgeHint = $false
  foreach ($line in $lines) {
    $n++
    if ($line -match 'ModLauncher running|Forge Mod Loader version|NeoForge') { $forgeHint = $true }
    # Fabric/Quilt print their loaded mods as "\t- modid version" lines
    if ($c.Ext -eq '.log' -and $line -match '^\t- (.+)$') {
      $mods.Add(($line -replace '^\t- ', '').Trim())
    }
    # Forge/NeoForge name each loaded jar on a "Found mod file ..." line
    if ($c.Ext -eq '.log' -and $line -match '(?i)Found mod file (?:.+[\\/])?([^\\/]+\.jar)') {
      if (-not $forgeMods.Contains($matches[1])) { $forgeMods.Add($matches[1]) }
    }
    $k = Test-Hit $line
    if ($k) {
      $fileHits++
      $isChat = Test-ChatLine $line
      if ($isChat) { $chatHits++ } else { $logHits++ }
      $key = $k.ToLower()
      if ($kwCounts.ContainsKey($key)) { $kwCounts[$key]++ } else { $kwCounts[$key] = 1 }
      if ($shown -lt 50) {
        $shown++
        $tag = if ($isChat) { 'CHAT' } else { 'LOG ' }
        $txt = $line.Trim(); if ($txt.Length -gt 220) { $txt = $txt.Substring(0, 220) + '...' }
        $secHits.Add("  [$tag] $($c.Name):$n  (match: $k)  $txt")
      }
    }
  }
  if ($fileHits -gt $shown) { $secHits.Add("  ... $($fileHits - $shown) more hits in $($c.Name) not shown") }

  if ($c.Ext -eq '.log') {
    if ($mods.Count -gt 0) {
      $secMods.Add("  -- $($c.Name) ($($mods.Count) mods)")
      foreach ($m in $mods) {
        $k = Test-Hit $m
        if ($k) { $flaggedMods++; $secMods.Add("     $m  <-- FLAGGED ($k)") } else { $secMods.Add("     $m") }
      }
    }
    if ($forgeMods.Count -gt 0) {
      $secMods.Add("  -- $($c.Name) ($($forgeMods.Count) mod jars named in a Forge/NeoForge log)")
      foreach ($m in $forgeMods) {
        $k = Test-Hit $m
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

# jar files in mods folders + installed versions
$secJars = New-Object System.Collections.Generic.List[string]
$secVers = New-Object System.Collections.Generic.List[string]
$flaggedJars = 0; $flaggedVers = 0
$seenMods = @{}; $seenVers = @{}
foreach ($d in $logDirs) {
  $base = Split-Path $d.FullName -Parent
  $modsDir = Join-Path $base 'mods'
  if ((Test-Path -LiteralPath $modsDir) -and -not $seenMods[$modsDir]) {
    $seenMods[$modsDir] = $true
    $secJars.Add("  -- $modsDir")
    Get-ChildItem -LiteralPath $modsDir -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
      $k = Test-Hit $_.Name
      if ($k) { $flaggedJars++; $secJars.Add("     $($_.Name)  ($($_.LastWriteTime))  <-- FLAGGED ($k)") }
      else    { $secJars.Add("     $($_.Name)  ($($_.LastWriteTime))") }
    }
  }
  $verDir = Join-Path $base 'versions'
  if ((Test-Path -LiteralPath $verDir) -and -not $seenVers[$verDir]) {
    $seenVers[$verDir] = $true
    $secVers.Add("  -- $verDir")
    Get-ChildItem -LiteralPath $verDir -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
      $k = Test-Hit $_.Name
      if ($k) { $flaggedVers++; $secVers.Add("     $($_.Name)  <-- FLAGGED ($k)") } else { $secVers.Add("     $($_.Name)") }
    }
  }
}
if ($secJars.Count -eq 0) { $secJars.Add('  no mods folders found') }
if ($secVers.Count -eq 0) { $secVers.Add('  no versions folders found') }

# cheat-looking files and folders on the PC (names only, nothing is opened or copied)
$nameHits = New-Object System.Collections.Generic.List[string]
function Add-NameHits($items) {
  foreach ($it in $items) {
    $k = Test-Hit $it.Name
    if ($k) { $nameHits.Add("  $($it.FullName)  (match: $k, modified $($it.LastWriteTime))") }
  }
}
foreach ($u in $userHomes) {
  foreach ($p in @($u.AppData, $u.LocalAppData, $u.Home)) {
    if ($p) { Add-NameHits (Get-ChildItem -LiteralPath $p -Force -ErrorAction SilentlyContinue) }
  }
}
foreach ($r in $roots) {
  foreach ($it in (Get-ChildItem -LiteralPath $r -Force -ErrorAction SilentlyContinue)) {
    $k = Test-Hit $it.Name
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
  if (Test-Path -LiteralPath $p) { Add-NameHits (Get-ChildItem -LiteralPath $p -Force -Recurse -Depth 2 -ErrorAction SilentlyContinue) }
}
$nameHitList = @($nameHits | Sort-Object -Unique)

# recently opened files (Recent). Shortcuts are tiny, so the target path inside is checked too.
$secRecent = New-Object System.Collections.Generic.List[string]
foreach ($u in $userHomes) {
  $recentDir = Join-Path $u.AppData 'Microsoft\Windows\Recent'
  Get-ChildItem -LiteralPath $recentDir -Filter *.lnk -Force -ErrorAction SilentlyContinue | ForEach-Object {
    $k = Test-Hit $_.Name
    $how = 'name'
    if (-not $k) {
      try {
        $bytes = [IO.File]::ReadAllBytes($_.FullName)
        $k = Test-Hit ([Text.Encoding]::Unicode.GetString($bytes))
        if (-not $k) { $k = Test-Hit ([Text.Encoding]::ASCII.GetString($bytes)) }
        if ($k) { $how = 'target' }
      } catch {}
    }
    if ($k) { $secRecent.Add("  $($_.Name)  (match: $k in $how, last used $($_.LastWriteTime))") }
  }
}
if ($secRecent.Count -eq 0) { $secRecent.Add('  none found') }

# Prefetch (Prefetch needs administrator)
$secPre = New-Object System.Collections.Generic.List[string]
$pfDir = if ($env:SystemRoot) { Join-Path $env:SystemRoot 'Prefetch' } else { $null }
if ($pfDir -and (Test-Path -LiteralPath $pfDir)) {
  try {
    $pf = @(Get-ChildItem -LiteralPath $pfDir -Filter *.pf -Force -ErrorAction Stop)
    foreach ($f in $pf) {
      $k = Test-Hit $f.Name
      if ($k) { $secPre.Add("  $($f.Name)  (match: $k, last run $($f.LastWriteTime))") }
    }
    if ($secPre.Count -eq 0) { $secPre.Add("  none found ($($pf.Count) entries checked)") }
  } catch { $secPre.Add('  not readable. Run RunSS.bat as administrator to include Prefetch.') }
} else {
  $secPre.Add('  Prefetch folder not found or not readable.')
}

# launchers found
$secLaunch = New-Object System.Collections.Generic.List[string]
foreach ($l in $launcherList) { if (Test-Path -LiteralPath $l[1]) { $secLaunch.Add("  $($l[0])   ->  $($l[1])") } }
foreach ($d in ($discovered | Sort-Object -Unique)) { $secLaunch.Add("  (found by search)   ->  $d") }
if ($secLaunch.Count -eq 0) { $secLaunch.Add('  none of the known launcher folders exist') }

# ======================================================================
#  6. REPORT
# ======================================================================
$rep = New-Object System.Collections.Generic.List[string]
$rep.Add("AerionScanner v1.2.1 report - $(Get-Date -Format 'yyyy-MM-dd HH:mm')")
$rep.Add("A keyword hit is a LEAD, not proof. Chat lines are other people talking, check them by hand.")
$rep.Add("Matches are by name only, so renamed cheats will not show. A clean report does not mean a clean player.")
$rep.Add("Paths in this report include your Windows username. Remove personal paths before posting it publicly.")
$rep.Add("")
if ($otherHome) {
  $rep.Add("NOTE: started as a different administrator account, so the logged-in user's profile was checked too: $otherHome")
  $rep.Add("")
}
$rep.Add("== SUMMARY (checked against $keywordTotal client/module/exploit names) ==")
$rep.Add("  Log hits from the game (most important): $logHits")
$rep.Add("  Chat hits (other players talking):       $chatHits")
$rep.Add("  Flagged loaded mods:                     $flaggedMods")
$rep.Add("  Flagged jars in mods folders:            $flaggedJars")
$rep.Add("  Flagged version folders:                 $flaggedVers")
$rep.Add("  Cheat-looking files/folders on PC:       $($nameHitList.Count)")
$rep.Add("  User profile(s) checked:                 $(($userHomes | ForEach-Object { $_.Home }) -join ', ')")
if ($kwCounts.Count -gt 0) {
  $top = ($kwCounts.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 15 | ForEach-Object { "$($_.Key) x$($_.Value)" }) -join ', '
  $rep.Add("  Most common matches: $top")
}
if ($failed.Count -gt 0) { $rep.Add("  Could not copy $($failed.Count) file(s), see the end of this report.") }
$rep.Add("")
$rep.Add("== Launchers / clients found on this PC ==")
foreach ($x in $secLaunch) { $rep.Add($x) }
$rep.Add("")
$rep.Add("== Cheat-looking files and folders (names only) ==")
if ($nameHitList.Count -eq 0) { $rep.Add('  none found') } else { foreach ($x in $nameHitList) { $rep.Add($x) } }
$rep.Add("")
$rep.Add("== Files copied: $($copied.Count) ==")
foreach ($c in $copied) { $rep.Add("  $($c.Name)   (modified $($c.Time))   from $($c.Source)") }
$rep.Add("")
$rep.Add("== Keyword hits in logs ==")
foreach ($x in $secHits) { $rep.Add($x) }
$rep.Add("")
$rep.Add("== Loaded mods (Fabric/Quilt lists and Forge/NeoForge log lines) ==")
foreach ($x in $secMods) { $rep.Add($x) }
$rep.Add("")
$rep.Add("== Jar files in mods folders (.disabled = not loaded, hidden files included) ==")
foreach ($x in $secJars) { $rep.Add($x) }
$rep.Add("")
$rep.Add("== Installed versions ==")
foreach ($x in $secVers) { $rep.Add($x) }
$rep.Add("")
$rep.Add("== Recent files (Windows Recent list, shortcut names and targets) ==")
foreach ($x in $secRecent) { $rep.Add($x) }
$rep.Add("")
$rep.Add("== Prefetch (programs that were run, even if deleted later) ==")
foreach ($x in $secPre) { $rep.Add($x) }
if ($failed.Count -gt 0) {
  $rep.Add("")
  $rep.Add("== Could not copy ==")
  foreach ($x in $failed) { $rep.Add("  $x") }
}

try {
  $rep | Set-Content -LiteralPath (Join-Path $out 'report.txt') -Encoding UTF8 -ErrorAction Stop
} catch {
  Write-Host "Could not write the report file: $($_.Exception.Message)" -ForegroundColor Red
  exit 1
}

# ---- Zip the results so they are easy to send ----
# Build a fresh zip and only then replace the old one, so a locked old zip can never mix old and
# new logs together.
$zipOk = $false
$zipTmp = Join-Path $PSScriptRoot 'AerionScanner_Results.new.zip'
$totalBytes = 0
try { $totalBytes = (Get-ChildItem -LiteralPath $out -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum } catch {}
if ($totalBytes -gt 1.8GB) {
  Write-Host 'Warning: the results are larger than 1.8 GB. Zipping may fail; the folder can be sent as-is.' -ForegroundColor Yellow
}
try {
  if (Test-Path -LiteralPath $zipTmp) { Remove-Item -LiteralPath $zipTmp -Force -ErrorAction Stop }
  # ZipFile includes hidden files (Compress-Archive does not) and handles the folder tree itself.
  Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
  [IO.Compression.ZipFile]::CreateFromDirectory($out, $zipTmp, [IO.Compression.CompressionLevel]::Optimal, $false)
  Move-Item -LiteralPath $zipTmp -Destination $zip -Force -ErrorAction Stop
  $zipOk = $true
} catch {
  Write-Host "Could not create $zip : $($_.Exception.Message)" -ForegroundColor Red
  Write-Host 'Close the old zip if it is open and run again, or send the results folder instead.'
  if (Test-Path -LiteralPath $zipTmp) { Remove-Item -LiteralPath $zipTmp -Force -ErrorAction SilentlyContinue }
}

Write-Host ''
Write-Host "Done. $($copied.Count) logs copied. Log hits: $logHits, chat hits: $chatHits, flagged mods: $flaggedMods, flagged jars: $flaggedJars, cheat-looking files: $($nameHitList.Count)."
if ($failed.Count -gt 0) { Write-Host "Warning: $($failed.Count) log file(s) could not be copied (listed at the end of the report)." -ForegroundColor Yellow }
if ($zipOk) {
  Write-Host "Send this file: $zip"
  Start-Process explorer.exe "/select,`"$zip`""
} else {
  Write-Host "Send this folder: $out"
  Start-Process explorer.exe "/select,`"$out`""
}
