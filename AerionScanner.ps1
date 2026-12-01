# AerionScanner v1.3.2 - read-only Minecraft log + deleted-evidence collector for screenshares.
# It only COPIES/READS files on this PC and writes a local report. Nothing is uploaded.
#
#   -Quick     skip the slow search for portable / custom launcher folders
#   -Forensics (admin) also read the NTFS change journal and old Volume Shadow Copies
#   -DeepJars  open jars and read mod metadata + nested jars to catch renamed cheats
#   -SelfTest  run the built-in detection/parser tests and exit (used by CI)
#
# Without switches it runs every normal (read-only, non-admin) check.

param(
  [switch]$Quick,
  [switch]$Forensics,
  [switch]$DeepJars,
  [switch]$SelfTest
)

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference    = 'SilentlyContinue'

$version    = 'v1.4.0'
$runStart   = Get-Date
$compName   = if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { 'unknown-pc' }
$scriptHash = 'unavailable'
try { $scriptHash = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256 -ErrorAction Stop).Hash } catch {}
$maxLogLines = 300000

# Every collector records what it could not read, so "nothing found" and "could not look" stay
# distinguishable in the report. A path that cannot be listed is evidence too.
$readErrors     = New-Object System.Collections.Generic.List[string]
$readErrorCount = 0
$readErrSeen    = @{}
function Add-ReadError([string]$path, [string]$what) {
  $key = "$what|$path"
  if ($script:readErrSeen.ContainsKey($key)) { return }
  $script:readErrSeen[$key] = $true
  $script:readErrorCount++
  if ($script:readErrors.Count -lt 50) { $script:readErrors.Add("  ${what}: $path") }
}
function Add-ReadErrors($errs, [string]$what) {
  foreach ($e in @($errs)) {
    if (-not $e) { continue }
    $t = $e.TargetObject
    if (-not $t) { $t = $e.CategoryInfo.TargetName }
    if (-not $t) { $t = $e.Exception.Message }
    Add-ReadError ([string]$t) $what
  }
}
function Assert-True([string]$name, $cond, [string]$detail = '') {
  if ($cond) { $script:__stPass++; Write-Host "PASS  $name" }
  else { $script:__stFail++; Write-Host "FAIL  $name  $detail" -ForegroundColor Red }
}

if (-not $PSScriptRoot) {
  Write-Host 'Run this script with: powershell -ExecutionPolicy Bypass -File AerionScanner.ps1'
  exit 1
}

$out     = Join-Path $PSScriptRoot 'AerionScanner_Results'
$logsOut = Join-Path $out 'logs'
# A per-PC, per-run name keeps several players' reports apart in a staff inbox.
$zip     = Join-Path $PSScriptRoot ("AerionScanner_Results_{0}_{1}.zip" -f $compName, (Get-Date -Format 'yyyyMMdd-HHmmss'))

# If anything unexpected stops the script, say so instead of silently leaving half a result.
trap {
  Write-Host ''
  Write-Host "AerionScanner stopped early: $($_.Exception.Message)" -ForegroundColor Red
  Write-Host "Partial results may be in: $out"
  exit 1
}

# Start from a clean output folder so old copies can never end up in the new zip.
# -SelfTest touches no user files, so it must not wipe an earlier run's results.
if (-not $SelfTest) {
  try {
    if (Test-Path -LiteralPath $out) { [IO.Directory]::Delete($out, $true) }
    New-Item -ItemType Directory -Force -Path $logsOut -ErrorAction Stop | Out-Null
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

# Some evidence (Prefetch, the USN journal, other users' Recycle Bin, Volume Shadow Copies) needs
# administrator. Everything else works for a normal user.
$isAdmin = $false
try {
  $winId = [Security.Principal.WindowsIdentity]::GetCurrent()
  $isAdmin = (New-Object Security.Principal.WindowsPrincipal($winId)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch {}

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
if (-not $Quick -and -not $SelfTest) {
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
      $discovered += Get-ChildItem -LiteralPath $b -Directory -Recurse -Depth 4 -Attributes !ReparsePoint -ErrorAction SilentlyContinue -ErrorVariable +searchErrs |
        Where-Object { $folderNames -contains $_.Name } | ForEach-Object { $_.FullName }
    }
  }
  foreach ($drive in [IO.DriveInfo]::GetDrives()) {
    if (($drive.DriveType -eq 'Fixed' -or $drive.DriveType -eq 'Removable') -and $drive.IsReady) {
      $root = $drive.RootDirectory.FullName
      Write-Host "  looking on $root"
      $top = Get-ChildItem -LiteralPath $root -Directory -Force -Attributes !ReparsePoint -ErrorAction SilentlyContinue -ErrorVariable +searchErrs
      foreach ($t in $top) {
        if ($skip -contains $t.Name) { continue }
        if ($folderNames -contains $t.Name) { $discovered += $t.FullName }
        $discovered += Get-ChildItem -LiteralPath $t.FullName -Directory -Recurse -Depth 3 -Attributes !ReparsePoint -ErrorAction SilentlyContinue -ErrorVariable +searchErrs |
          Where-Object { $folderNames -contains $_.Name } | ForEach-Object { $_.FullName }
      }
    }
  }
  Write-Host "  search finished in $([int]((Get-Date) - $searchStart).TotalSeconds)s"
  $roots += $discovered
}

# Normalise. Keep drive roots like "D:\" intact (trimming them to "D:" would scan the wrong folder).
$rootsAll = @($roots | Where-Object { $_ } | ForEach-Object {
  $p = $_.Trim()
  if ($p.Length -gt 3) { $p = $p.TrimEnd('\') }
  $p
} | Sort-Object -Unique)
# rootsAll keeps deleted paths: a shadow copy can still contain them even when Test-Path fails now.
$roots = @($rootsAll | Where-Object { Test-Path -LiteralPath $_ })

# Instances are folders that look like a .minecraft / launcher profile. They are found separately
# from the logs folder, because a player can delete logs\ while mods\, crash-reports\ and config\
# stay behind. Those leftovers are often enough to name the cheat.
$instanceDirs = New-Object System.Collections.Generic.List[string]
$seenInst = @{}
function Add-Instance([string]$p) {
  if (-not $p) { return }
  $key = $p.TrimEnd('\')
  if ($seenInst.ContainsKey($key)) { return }
  $seenInst[$key] = $true
  $instanceDirs.Add($key)
}
if (-not $SelfTest) {
  foreach ($r in $roots) {
    Add-Instance $r
    foreach ($c in (Get-ChildItem -LiteralPath $r -Directory -Recurse -Depth 3 -Force -Attributes !ReparsePoint -ErrorAction SilentlyContinue -ErrorVariable +instErrs)) {
      $full = $c.FullName
      if ((Test-Path -LiteralPath (Join-Path $full 'logs')) -or
          (Test-Path -LiteralPath (Join-Path $full 'mods')) -or
          (Test-Path -LiteralPath (Join-Path $full 'versions')) -or
          (Test-Path -LiteralPath (Join-Path $full 'crash-reports'))) {
        Add-Instance $full
      }
    }
  }
}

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
function Get-InstLabel($p) {
  $leaf = Split-Path $p -Leaf
  if ($leaf -eq '.minecraft' -or $leaf -eq 'minecraft') {
    $pp = Split-Path (Split-Path $p -Parent) -Leaf
    if ($pp -and $pp -ne 'Roaming' -and $pp -ne $env:USERNAME) { $leaf = "$pp-$leaf" }
  }
  $leaf = $leaf.TrimStart('.')
  if (-not $leaf) { $leaf = 'minecraft' }
  return ($leaf -replace '[\\/:*?"<>|]', '_')
}

function Get-Label($logsDir) {
  return (Get-InstLabel (Split-Path $logsDir -Parent))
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

function Get-LogLines($path, $ext, [int]$maxLines = 300000) {
  if ($ext -eq '.gz') {
    try {
      $fs = [IO.File]::OpenRead($path)
      $gz = New-Object IO.Compression.GZipStream($fs, [IO.Compression.CompressionMode]::Decompress)
      $sr = New-Object IO.StreamReader($gz)
      $lines = New-Object System.Collections.Generic.List[string]
      while (-not $sr.EndOfStream) {
        $lines.Add($sr.ReadLine())
        if ($maxLines -gt 0 -and $lines.Count -ge $maxLines) { break }
      }
      $sr.Close(); $fs.Close()
      return $lines.ToArray()
    } catch { return @() }
  }
  return (Get-Content -LiteralPath $path -Encoding UTF8 -ReadCount 0 -TotalCount $maxLines -ErrorAction SilentlyContinue)
}

# -DeepJars: read the metadata a mod declares about itself (mod id / display name) and the names
# of jars packed inside it. This catches a cheat jar that was renamed to look harmless, and
# jar-in-jar cheats that never appear in the mods folder. Only metadata entries are read.
# Class package names used by well-known cheat clients. Entry names survive a renamed file
# and even a stripped or edited mod metadata file, so they beat the filename as evidence.
$cheatPackages = '(?i)(?:^|/)(?:meteordevelopment|wurstclient|net/wurstclient|org/liquidbounce|liquidbounce|novoline|rusherhack|nursultan|horion)(?:/|$)'

function Get-JarMeta([string]$jar) {
  $ids    = New-Object System.Collections.Generic.List[string]
  $nested = New-Object System.Collections.Generic.List[string]
  $classHits = New-Object System.Collections.Generic.List[string]
  $agent = ''
  $hasClasses = $false
  $hasMeta = $false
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
      # Windows PowerShell 5.1 does not load this one transitively; without it nested-jar
      # metadata dies inside the catch below and is silently skipped.
      Add-Type -AssemblyName System.IO.Compression -ErrorAction SilentlyContinue
    }
    $z = [IO.Compression.ZipFile]::OpenRead($jar)
    try {
      $innerCount = 0
      foreach ($e in $z.Entries) {
        $n = $e.FullName
        if ($n -match '(?i)\.class$') { $hasClasses = $true }

        # A Java agent (Premain-Class) is launched with -javaagent, not loaded as a mod.
        # Legitimate Minecraft mods essentially never set this.
        if ($n -match '(?i)^META-INF[\\/]MANIFEST\.MF$' -and $e.Length -le 256KB) {
          $sr = New-Object IO.StreamReader($e.Open())
          try { $mtxt = $sr.ReadToEnd() } finally { $sr.Dispose() }
          $am = [regex]::Match($mtxt, '(?im)^\s*(Premain-Class|Agent-Class|Launcher-Agent-Class)\s*:\s*(\S+)')
          if ($am.Success) { $agent = "$($am.Groups[1].Value): $($am.Groups[2].Value)" }
        }
        if (($n -match $cheatPackages) -and $classHits.Count -lt 10) {
          $pm = [regex]::Match($n, $cheatPackages)
          $classHits.Add("$($pm.Groups[1].Value): $n")
        }
        if ($n -match '(?i)^META-INF[\\/]jars[\\/].+\.jar$') {
          $nested.Add([IO.Path]::GetFileName($n))
          # one level deeper: a nested jar can be renamed too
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
        # jar-in-jar outside META-INF/jars (Forge jarjar, cheat loaders): list the name only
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
  return [pscustomobject]@{
    Ids        = @($ids | Sort-Object -Unique)
    Nested     = @($nested | Sort-Object -Unique)
    ClassHits  = @($classHits | Sort-Object -Unique)
    Agent      = $agent
    HasClasses = $hasClasses
    HasMeta    = $hasMeta
  }
}

# Parse a Recycle Bin $I record. v2 stores a fixed header and the original path as UTF-16.
function Read-RecycleInfo([string]$path) {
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

# Blocks an xray pack has to make see-through. Fullbright and glowing-ore packs are allowed
# and are deliberately NOT judged: they change how a block looks, not whether it is opaque.
$seeThroughKeys = @('stone','deepslate','netherrack','dirt','andesite','diorite','granite','tuff','calcite','blackstone','basalt','end_stone','gravel','nether_gold_ore','nether_quartz_ore')

# Share of fully transparent pixels in a PNG. Returns $null when the image cannot be read.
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
        # Draw straight into a 64x64 32bpp bitmap: a 512px or 4096px texture costs the same
        # to sample, and GetPixel per point is far too slow.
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

function Get-PackDesc([string]$txt) {
  if (-not $txt) { return '' }
  $m = [regex]::Match($txt, '(?i)"description"\s*:\s*"([^"]{1,120})"')
  if ($m.Success) { return $m.Groups[1].Value }
  $m = [regex]::Match($txt, '(?i)"text"\s*:\s*"([^"]{1,120})"')
  if ($m.Success) { return $m.Groups[1].Value }
  return ''
}

# Read one resource pack (zip or folder). The name is never trusted; only contents are judged.
function Get-PackReport([string]$path, [bool]$isDir) {
  $res = [pscustomobject]@{
    Name        = [IO.Path]::GetFileName($path)
    Desc        = ''
    IsPack      = $false
    BlockTextures = 0
    SeeThrough  = New-Object System.Collections.Generic.List[string]
    Hidden      = New-Object System.Collections.Generic.List[string]
    Error       = ''
  }
  $limit = 8MB
  try {
    if (-not ('System.IO.Compression.ZipArchive' -as [type])) {
      Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
      Add-Type -AssemblyName System.IO.Compression -ErrorAction SilentlyContinue
    }
    if ($isDir) {
      $bd = Join-Path $path 'assets\minecraft\textures\block'
      if (Test-Path -LiteralPath $bd) {
        $pngs = @(Get-ChildItem -LiteralPath $bd -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)^\.png$' })
        $res.BlockTextures = $pngs.Count
        foreach ($k in $seeThroughKeys) {
          $f = $pngs | Where-Object { $_.BaseName -ieq $k } | Select-Object -First 1
          if (-not $f -or $f.Length -gt $limit) { continue }
          $fs = [IO.File]::OpenRead($f.FullName)
          try { $a = Get-PngAlphaShare $fs } finally { $fs.Dispose() }
          if ($a -and $a.Pct -ge 80) { $res.SeeThrough.Add("$k.png  $($a.Pct)% transparent") }
        }
        foreach ($k in $seeThroughKeys) {
          $mf = Join-Path $path ("assets\minecraft\models\block\{0}.json" -f $k)
          if (Test-Path -LiteralPath $mf) {
            $t = Get-Content -LiteralPath $mf -Raw -ErrorAction SilentlyContinue
            if ($t -and $t -match '"elements"\s*:\s*\[\s*\]') { $res.Hidden.Add("$k.json has an empty elements list (block hidden)") }
          }
        }
      }
      $mc = Join-Path $path 'pack.mcmeta'
      if (Test-Path -LiteralPath $mc) {
        $res.IsPack = $true
        $res.Desc = Get-PackDesc ((Get-Content -LiteralPath $mc -Raw -ErrorAction SilentlyContinue))
      }
    } else {
      $z = [IO.Compression.ZipFile]::OpenRead($path)
      try {
        $entries = @($z.Entries)
        $res.BlockTextures = @($entries | Where-Object { $_.FullName -match '(?i)^assets/minecraft/textures/block/.+\.png$' }).Count
        foreach ($k in $seeThroughKeys) {
          $e = $entries | Where-Object { $_.FullName -imatch ('^assets/minecraft/textures/block/' + [regex]::Escape($k) + '\.png$') } | Select-Object -First 1
          if (-not $e -or $e.Length -gt $limit) { continue }
          $s = $e.Open()
          try { $a = Get-PngAlphaShare $s } finally { $s.Dispose() }
          if ($a -and $a.Pct -ge 80) { $res.SeeThrough.Add("$k.png  $($a.Pct)% transparent") }
        }
        foreach ($k in $seeThroughKeys) {
          $e = $entries | Where-Object { $_.FullName -ieq ("assets/minecraft/models/block/{0}.json" -f $k) } | Select-Object -First 1
          if (-not $e -or $e.Length -gt 256KB) { continue }
          $sr = New-Object IO.StreamReader($e.Open())
          try { $t = $sr.ReadToEnd() } finally { $sr.Dispose() }
          if ($t -match '"elements"\s*:\s*\[\s*\]') { $res.Hidden.Add("$k.json has an empty elements list (block hidden)") }
        }
        $e = $entries | Where-Object { $_.FullName -ieq 'pack.mcmeta' } | Select-Object -First 1
        if ($e -and $e.Length -le 64KB) {
          $res.IsPack = $true
          $sr = New-Object IO.StreamReader($e.Open())
          try { $res.Desc = Get-PackDesc ($sr.ReadToEnd()) } finally { $sr.Dispose() }
        }
      } finally { $z.Dispose() }
    }
  } catch { $res.Error = $_.Exception.Message }
  return $res
}

# -SelfTest runs the detection and parsing code against built-in fixtures. No user files are read.
function Invoke-SelfTest {
  $script:__stPass = 0
  $script:__stFail = 0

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

  $fabricLine = "`t- sodium 0.5.8"
  Assert-True 'Fabric mod list line parses' ('sodium 0.5.8' -eq (($fabricLine -replace '^\t- ', '')).Trim())
  $forge = 'Found mod file create-1.20.1-0.5.1.f.jar of type MOD'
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
    Assert-True 'nested jar name is read' ($meta.Nested -contains 'renamed.jar')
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
    Assert-True 'see-through stone is detected in a renamed pack' ($xr.SeeThrough.Count -ge 1)

    $packN = Join-Path $tmp 'normal_pack.zip'
    $oz = [System.IO.Compression.ZipFile]::Open($packN, [System.IO.Compression.ZipArchiveMode]::Create)
    foreach ($nm in @('stone', 'diamond_ore')) {
      $s = $oz.CreateEntry("assets/minecraft/textures/block/$nm.png").Open()
      $b = [IO.File]::ReadAllBytes($op); $s.Write($b, 0, $b.Length); $s.Dispose()
    }
    $oz.Dispose()
    $nr = Get-PackReport $packN $false
    Assert-True 'opaque fullbright/glowing-ore pack is not flagged' ($nr.SeeThrough.Count -eq 0)

    $packH = Join-Path $tmp 'hidden_model.zip'
    $oz = [System.IO.Compression.ZipFile]::Open($packH, [System.IO.Compression.ZipArchiveMode]::Create)
    $sw = New-Object IO.StreamWriter($oz.CreateEntry('assets/minecraft/models/block/stone.json').Open())
    $sw.Write('{"elements":[]}'); $sw.Dispose()
    $oz.Dispose()
    $hr = Get-PackReport $packH $false
    Assert-True 'empty block model in a pack is detected' ($hr.Hidden.Count -ge 1)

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
  } catch {
    Assert-True 'self-test fixtures run' $false $_.Exception.Message
  } finally {
    try { if ([IO.Directory]::Exists($tmp)) { [IO.Directory]::Delete($tmp, $true) } } catch {}
  }

  Write-Host ("self-test: {0} passed, {1} failed" -f $script:__stPass, $script:__stFail)
  return $script:__stFail
}

if ($SelfTest) {
  Write-Host "AerionScanner $version self-test"
  $stFails = Invoke-SelfTest
  if ($stFails -gt 0) { exit 1 }
  exit 0
}

# ======================================================================
#  4. COLLECT LOGS
# ======================================================================
Write-Host 'Collecting logs...'
$logDirs = @(foreach ($r in $roots) {
  Get-ChildItem -LiteralPath $r -Directory -Recurse -Depth 6 -Filter logs -Force -ErrorAction SilentlyContinue -ErrorVariable +logDirErrs
}) | Sort-Object FullName -Unique

# a logs folder always means its parent is an instance, even if the marker check above missed it
foreach ($d in $logDirs) { Add-Instance (Split-Path $d.FullName -Parent) }

$logs = @(foreach ($d in $logDirs) {
  $label = Get-Label $d.FullName
  # when a second user profile is scanned, keep the two users' logs apart in the report
  if ($otherHome -and $d.FullName.StartsWith($otherHome, [StringComparison]::OrdinalIgnoreCase)) {
    $label = "$(Split-Path $otherHome -Leaf)-$label"
  }
  Get-ChildItem -LiteralPath $d.FullName -File -Force -ErrorAction SilentlyContinue -ErrorVariable +logFileErrs |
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
#  4b. VOLUME SHADOW COPIES (-Forensics, admin)
# ======================================================================
# System Restore / shadow copies keep read-only snapshots of the disk. If the player deleted
# logs\ or mods\, an older snapshot may still contain them. Only names and logs are read.
$secShadow = New-Object System.Collections.Generic.List[string]
$shadowCopies = @()
$shadowLogsRecovered = 0
if ($Forensics) {
  if (-not $isAdmin) {
    $secShadow.Add('  skipped: -Forensics needs administrator (use RunSS-Forensics.bat).')
  } else {
    Write-Host 'Checking Volume Shadow Copies for older copies of the logs...'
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
      $shadowRoots = @(@($launcherList | ForEach-Object { $_[1] }) + @($rootsAll) | Sort-Object -Unique)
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
                if (Copy-Safe $sf $dest $when) {
                  $copied += [pscustomobject]@{ Path = $dest; Name = $name; Source = $sf; Time = $when; Ext = [IO.Path]::GetExtension($leaf) }
                  $shadowLogsRecovered++
                  $foundInCopy++
                  $secShadow.Add("     recovered $leaf  (from $sroot\logs)")
                }
              }
            }
            $smods = Join-Path $sroot 'mods'
            if ([IO.Directory]::Exists($smods)) {
              $jars = @([IO.Directory]::GetFiles($smods) | Where-Object { $_ -match '(?i)\.jar(\.disabled)?$' })
              if ($jars.Count -gt 0) {
                $foundInCopy++
                $secShadow.Add("     mods folder with $($jars.Count) jar(s): $smods")
                foreach ($j in $jars) {
                  $jn = Split-Path $j -Leaf
                  $jk = Test-Hit $jn
                  if ($jk) { $secShadow.Add("       $jn  <-- FLAGGED ($jk)") }
                }
              }
            }
          } catch {}
        }
        if ($foundInCopy -eq 0) { $secShadow.Add('     no readable Minecraft logs or mods in this copy') }
      }
    }
  }
}

# ======================================================================
#  4c. RECYCLE BIN (original path + deletion time of deleted files)
# ======================================================================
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
      $k = Test-Hit $info.Path
      if ($k) {
        $binHits++
        if ($secBin.Count -lt 200) {
          $secBin.Add("  $($info.Path)  (deleted $($info.Deleted), match: $k, $([math]::Round($info.Bytes / 1KB, 1)) KB)")
        }
      }
      # deleted logs or a whole Minecraft folder: direct proof things were removed
      $isLogItem = ($info.Path -match '(?i)[\\/]logs[\\/][^\\/]*\.log(\.gz)?$' -or $info.Path -match '(?i)[\\/]logs$')
      $isMcItem  = ($info.Path -match '(?i)[\\/](\.minecraft|minecraft|mods|crash-reports|config)$')
      if ($isLogItem -or $isMcItem) {
        $binLogHits++
        if ($secBinLogs.Count -lt 100) {
          $secBinLogs.Add("  $($info.Path)  (deleted $($info.Deleted))")
        # if the deleted item is still in the bin as $R..., recover logs and list jar names
        $rpath = Join-Path (Split-Path $it.FullName -Parent) ('$R' + $it.Name.Substring(2))
        $recovered = @()
        if (Test-Path -LiteralPath $rpath -PathType Leaf) {
          if ($isLogItem) { $recovered += Get-Item -LiteralPath $rpath -Force }
        } elseif (Test-Path -LiteralPath $rpath -PathType Container) {
          $recovered += Get-ChildItem -LiteralPath $rpath -File -Recurse -Depth 3 -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Extension -eq '.log' -or $_.Extension -eq '.gz' } |
            Sort-Object LastWriteTime -Descending | Select-Object -First 15
          foreach ($rj in (Get-ChildItem -LiteralPath $rpath -File -Recurse -Depth 3 -Force -ErrorAction SilentlyContinue |
              Where-Object { $_.Name -match '(?i)\.jar(\.disabled)?$' } | Select-Object -First 50)) {
            $jn = $rj.Name
            $jk = Test-Hit $jn
            if ($jk) {
              $binModHits++
              if ($secBinMods.Count -lt 50) {
                $secBinMods.Add("  $($info.Path) -> $jn  (deleted $($info.Deleted), match: $jk)")
              }
            }
            if ($DeepJars) {
              $meta = Get-JarMeta $rj.FullName
              foreach ($id in $meta.Ids) {
                $mk = Test-Hit $id
                if (-not $mk -and ($ambiguousNames -contains $id.ToLower())) { $mk = "mod id '$id'" }
                if ($mk) {
                  $binMetaHits++
                  if ($secBinMeta.Count -lt 50) {
                    $secBinMeta.Add("  $($info.Path) -> $jn metadata: $id  <-- FLAGGED ($mk)")
                  }
                }
              }
            }
          }
        }
        foreach ($rf in $recovered) {
          if ($rf.Extension -ne '.log' -and $rf.Extension -ne '.gz') { continue }
          $rname = ('recycle-{0}-{1}' -f ($copied.Count + 1), $rf.Name) -replace '[\\/:*?"<>|]', '_'
          if ($rname.Length -gt 100) { $rname = $rname.Substring(0, 100) }
          $rdest = Join-Path $logsOut $rname
          if (Copy-Safe $rf.FullName $rdest $info.Deleted) {
            try { (Get-Item -LiteralPath $rdest -Force).Attributes = [IO.FileAttributes]::Normal } catch {}
            $copied += [pscustomobject]@{ Path = $rdest; Name = $rname; Source = "$($rf.FullName) (deleted from $($info.Path))"; Time = $info.Deleted; Ext = $rf.Extension }
            $binLogsRecovered++
          }
        }
        }
      }
      if (-not $k -and $info.Path -match '(?i)[\\/]mods[\\/]([^\\/]+\.jar)$') {
        $binModHits++
        if ($secBinMods.Count -lt 50) {
          $secBinMods.Add("  $($info.Path)  (deleted $($info.Deleted), renamed cheats cannot be name-matched)")
        }
      }
      # -DeepJars: the deleted file is still in the bin as $R..., so read its metadata too
      if ($DeepJars -and $info.Path -match '(?i)\.jar(\.disabled)?$') {
        $rpath = Join-Path (Split-Path $it.FullName -Parent) ('$R' + $it.Name.Substring(2))
        if (Test-Path -LiteralPath $rpath) {
          $meta = Get-JarMeta $rpath
          foreach ($id in $meta.Ids) {
            $mk = Test-Hit $id
            if (-not $mk -and ($ambiguousNames -contains $id.ToLower())) { $mk = "mod id '$id'" }
            if ($mk) {
              $binMetaHits++
              if ($secBinMeta.Count -lt 50) {
                $secBinMeta.Add("  $($info.Path)  -> metadata: $id  <-- FLAGGED ($mk)")
              }
            }
          }
          foreach ($ch in $meta.ClassHits) {
            $binMetaHits++
            if ($secBinMeta.Count -lt 50) { $secBinMeta.Add("  $($info.Path)  -> class package: $ch  <-- FLAGGED") }
          }
          if ($meta.Agent) {
            $binMetaHits++
            if ($secBinMeta.Count -lt 50) { $secBinMeta.Add("  $($info.Path)  -> Java agent: $($meta.Agent)  <-- FLAGGED") }
          }
        }
      }
    }
  }
}
if ($binHits -eq 0) { $secBin.Add("  no known cheat names found ($binChecked deleted-file entries checked)") }
if ($binHits -gt $secBin.Count) { $secBin.Add("  ... $($binHits - $secBin.Count) more name hits not shown (list capped)") }
if ($binModHits -gt $secBinMods.Count) { $secBinMods.Add("  ... $($binModHits - $secBinMods.Count) more deleted jars not shown (list capped)") }
if ($binLogHits -gt $secBinLogs.Count) { $secBinLogs.Add("  ... $($binLogHits - $secBinLogs.Count) more deleted logs/folders not shown (list capped)") }
if ($binMetaHits -gt $secBinMeta.Count) { $secBinMeta.Add("  ... $($binMetaHits - $secBinMeta.Count) more metadata hits not shown (list capped)") }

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
  $lines = Get-LogLines $c.Path $c.Ext $maxLogLines
  $capped = ($maxLogLines -gt 0 -and @($lines).Count -ge $maxLogLines)
  $n = 0; $shown = 0; $fileHits = 0
  $mods = New-Object System.Collections.Generic.List[string]
  $forgeMods = New-Object System.Collections.Generic.List[string]
  $forgeHint = $false
  foreach ($line in @($lines)) {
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
  if ($capped) { $secHits.Add("  ... scan stopped after $maxLogLines lines for $($c.Name); the log is larger, so later lines were not checked") }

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
$jarsOpened = 0
$jarCache = @{}
$seenMods = @{}; $seenVers = @{}
foreach ($base in $instanceDirs) {
  $modsDir = Join-Path $base 'mods'
  if ((Test-Path -LiteralPath $modsDir) -and -not $seenMods[$modsDir]) {
    $seenMods[$modsDir] = $true
    $secJars.Add("  -- $modsDir")
    Get-ChildItem -LiteralPath $modsDir -File -Force -ErrorAction SilentlyContinue -ErrorVariable +modErrs | ForEach-Object {
      $k = Test-Hit $_.Name
      if ($k) { $flaggedJars++; $secJars.Add("     $($_.Name)  ($($_.LastWriteTime))  <-- FLAGGED ($k)") }
      else    { $secJars.Add("     $($_.Name)  ($($_.LastWriteTime))") }
      if ($DeepJars -and $_.Name -match '(?i)\.jar(\.disabled)?$') {
        # Identical jars are common across launcher profiles; read each one once per run.
        $jkey = "$($_.Name)|$($_.Length)"
        if ($jarCache.ContainsKey($jkey)) { $meta = $jarCache[$jkey] }
        else { $jarsOpened++; $meta = Get-JarMeta $_.FullName; $jarCache[$jkey] = $meta }
        foreach ($id in $meta.Ids) {
          $mk = Test-Hit $id
          if (-not $mk -and ($ambiguousNames -contains $id.ToLower())) { $mk = "mod id '$id'" }
          if ($mk) {
            $flaggedJars++
            $renamed = ''
            if ($_.Name -notmatch [regex]::Escape($id)) { $renamed = '  [renamed jar]' }
            $secJars.Add("       metadata: $id  <-- FLAGGED ($mk)$renamed")
          }
        }
        foreach ($nj in $meta.Nested) {
          $nk = Test-Hit $nj
          if ($nk) { $flaggedJars++; $secJars.Add("       nested jar: $nj  <-- FLAGGED ($nk)") }
        }
        foreach ($ch in $meta.ClassHits) {
          $flaggedJars++
          $secJars.Add("       class package: $ch  <-- FLAGGED (cheat client classes, name cannot hide this)")
        }
        if ($meta.Agent) {
          $flaggedJars++
          $secJars.Add("       Java agent: $($meta.Agent)  <-- FLAGGED (injected with -javaagent, not a normal mod)")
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
    Get-ChildItem -LiteralPath $verDir -Directory -Force -ErrorAction SilentlyContinue -ErrorVariable +verErrs | ForEach-Object {
      $k = Test-Hit $_.Name
      if ($k) { $flaggedVers++; $secVers.Add("     $($_.Name)  <-- FLAGGED ($k)") } else { $secVers.Add("     $($_.Name)") }
    }
  }
}
if ($secJars.Count -eq 0) { $secJars.Add('  no mods folders found') }
if ($secVers.Count -eq 0) { $secVers.Add('  no versions folders found') }

# ======================================================================
#  5a2. RESOURCE PACKS (a zip can be renamed, so the contents are checked)
# ======================================================================
# An xray pack works by making solid blocks see-through. Fullbright and glowing-ore packs are
# allowed and are NOT flagged: only transparency (or an emptied block model) is reported.
$secPacks = New-Object System.Collections.Generic.List[string]
$packsChecked = 0; $packFindings = 0
$seenPacks = @{}; $packErrs = @(); $packSeen = @{}
if ($DeepJars) {
  foreach ($base in $instanceDirs) {
    foreach ($pn in @('resourcepacks','server-resource-packs')) {
      $pdir = Join-Path $base $pn
      if (-not (Test-Path -LiteralPath $pdir) -or $seenPacks[$pdir]) { continue }
      $seenPacks[$pdir] = $true
      $secPacks.Add("  -- $pdir")
      $items = @(Get-ChildItem -LiteralPath $pdir -Force -ErrorAction SilentlyContinue -ErrorVariable +packErrs | Sort-Object LastWriteTime -Descending)
      foreach ($it in $items) {
        if ($packsChecked -ge 60) { $secPacks.Add('  ... more packs not checked (cap 60)'); break }
        $isDir = [bool]$it.PSIsContainer
        if (-not $isDir -and $it.Extension -notmatch '(?i)^\.zip$') { continue }
        # Profiles often share identical packs. Inspect each unique pack once, so a player
        # with eight profiles does not pay for the same 5-second texture scan eight times.
        $pkey = if ($isDir) { "dir|$($it.FullName)" } else { "zip|$($it.Name)|$($it.Length)" }
        if ($packSeen.ContainsKey($pkey)) {
          $secPacks.Add("     $($it.Name)  (same pack already inspected above)")
          continue
        }
        $packsChecked++
        $rp = Get-PackReport $it.FullName $isDir
        if (-not $rp.IsPack) { $packsChecked--; continue }
        $packSeen[$pkey] = $true
        $line = "     $($it.Name)"
        if ($rp.Desc) { $line += "  (pack: `"$($rp.Desc)`")" }
        $line += "  [$($rp.BlockTextures) block texture(s)]"
        $secPacks.Add($line)
        if ($rp.Error) { $secPacks.Add("       could not be read: $($rp.Error)") }
        foreach ($f in $rp.SeeThrough) {
          $packFindings++
          $secPacks.Add("       $f  <-- POSSIBLE XRAY (block made see-through)")
        }
        foreach ($h in $rp.Hidden) {
          $packFindings++
          $secPacks.Add("       $h  <-- POSSIBLE XRAY")
        }
      }
    }
  }
}
if ($secPacks.Count -eq 0) { $secPacks.Add('  no resource pack folders found') }
elseif ($packsChecked -eq 0) { $secPacks.Add('  no packs installed') }
if ($packFindings -eq 0 -and $packsChecked -gt 0) {
  $secPacks.Add('  (no block was made transparent or hidden; fullbright and glowing-ore packs are allowed)')
}

# ======================================================================
#  5b. CRASH REPORTS (Forge/Fabric write the loaded mod list here too)
# ======================================================================
$secCrash = New-Object System.Collections.Generic.List[string]
$crashHits = 0; $crashFiles = 0; $crashCopied = 0
$crashOut = Join-Path $out 'crash-reports'
foreach ($inst in $instanceDirs) {
  $cr = Join-Path $inst 'crash-reports'
  if (-not (Test-Path -LiteralPath $cr)) { continue }
  $files = @(Get-ChildItem -LiteralPath $cr -File -Force -Filter *.txt -ErrorAction SilentlyContinue -ErrorVariable +crashErrs |
    Sort-Object LastWriteTime -Descending | Select-Object -First 15)
  if ($files.Count -eq 0) { continue }
  $crashFiles += $files.Count
  $secCrash.Add("  -- $cr  ($($files.Count) newest report(s) read)")
  $modJars = New-Object System.Collections.Generic.List[string]
  $idx = 0
  foreach ($f in $files) {
    $idx++
    if ($f.Length -gt 4MB) { continue }
    $lines = Get-Content -LiteralPath $f.FullName -Encoding UTF8 -ErrorAction SilentlyContinue
    $shown = 0; $fileHitCount = 0
    foreach ($line in $lines) {
      foreach ($m in [regex]::Matches($line, '(?i)([A-Za-z0-9_.+\-]{1,80}\.jar)')) {
        $jarName = $m.Groups[1].Value
        if (-not $modJars.Contains($jarName)) { $modJars.Add($jarName) }
      }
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
    if ($idx -le 5) {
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
      $jk = Test-Hit $j
      if ($jk) { $secCrash.Add("       $j  <-- FLAGGED ($jk)") }
    }
  }
}
if ($secCrash.Count -eq 0) { $secCrash.Add('  no crash reports found') }

# ======================================================================
#  5c. NAMES INSIDE INSTANCES (config folders and leftovers outside logs)
# ======================================================================
$secInst = New-Object System.Collections.Generic.List[string]
$instNameHits = 0
$scanSubs = @('config','.vape','.config','.meteor','.wurst','screenshots','saves','schematics','resourcepacks','shaderpacks')
foreach ($inst in $instanceDirs) {
  $found = New-Object System.Collections.Generic.List[string]
  foreach ($sub in $scanSubs) {
    $p = Join-Path $inst $sub
    if (-not (Test-Path -LiteralPath $p)) { continue }
    $depth = if ($sub -in @('saves','screenshots','resourcepacks','shaderpacks')) { 1 } else { 3 }
    $items = @(Get-ChildItem -LiteralPath $p -Force -Recurse -Depth $depth -ErrorAction SilentlyContinue -Attributes !ReparsePoint -ErrorVariable +instScanErrs)
    foreach ($it in $items) {
      $k = Test-Hit $it.Name
      if (-not $k -and $it.PSIsContainer -and ($ambiguousNames -contains $it.Name.ToLower())) { $k = "folder named '$($it.Name)'" }
      if ($k) {
        $instNameHits++
        $rel = $it.FullName.Substring($inst.Length).TrimStart('\')
        $found.Add("     $rel  (match: $k)")
      }
    }
  }
  foreach ($it in (Get-ChildItem -LiteralPath $inst -Force -ErrorAction SilentlyContinue -ErrorVariable +instScanErrs)) {
    $k = Test-Hit $it.Name
    if ($k) { $instNameHits++; $found.Add("     $($it.Name)  (match: $k)") }
  }
  if ($found.Count -gt 0) {
    $secInst.Add("  -- $inst")
    foreach ($l in ($found | Select-Object -First 60)) { $secInst.Add($l) }
    if ($found.Count -gt 60) { $secInst.Add("     ... $($found.Count - 60) more") }
  }
}
if ($secInst.Count -eq 0) { $secInst.Add('  none found') }

# ======================================================================
#  5d. USERASSIST (files/programs started from Explorer; survives deletion)
# ======================================================================
function ConvertFrom-Rot13([string]$s) {
  $chars = $s.ToCharArray()
  for ($i = 0; $i -lt $chars.Length; $i++) {
    $c = [int]$chars[$i]
    if ($c -ge 65 -and $c -le 90) { $chars[$i] = [char]((($c - 65 + 13) % 26) + 65) }
    elseif ($c -ge 97 -and $c -le 122) { $chars[$i] = [char]((($c - 97 + 13) % 26) + 97) }
  }
  return (-join $chars)
}

$secUA = New-Object System.Collections.Generic.List[string]
$uaHits = 0; $uaChecked = 0
$uaSeen = @{}
$uaRoots = New-Object System.Collections.Generic.List[string]
$uaRoots.Add('Registry::HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist')
try {
  foreach ($sku in (Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue -ErrorVariable +uaErrs)) {
    if ($sku.PSChildName -match '^S-1-5-21-') {
      $uaRoots.Add("Registry::HKEY_USERS\$($sku.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist")
    }
  }
} catch {}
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
      $k = Test-Hit $path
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
    }
  }
}
if ($uaHits -eq 0) { $secUA.Add("  no known cheat names found ($uaChecked entries checked)") }
if ($uaHits -gt $secUA.Count) { $secUA.Add("  ... $($uaHits - $secUA.Count) more hits not shown (list capped)") }

# ======================================================================
#  5e. JUMP LISTS (recently opened files; survives deleting the file)
# ======================================================================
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
          $k = Test-Hit $p
          if ($k) {
            $jumpHits++
            if ($secJump.Count -lt 200) {
              $secJump.Add("  $p  (match: $k, in $($f.Name), last written $($f.LastWriteTime))")
            }
          }
        }
      } catch {}
    }
  }
}
if ($jumpHits -eq 0) { $secJump.Add("  no known cheat names found ($jumpChecked jump list file(s) checked)") }
if ($jumpHits -gt $secJump.Count) { $secJump.Add("  ... $($jumpHits - $secJump.Count) more hits not shown (list capped)") }

# ======================================================================
#  5f. NTFS USN JOURNAL (-Forensics, admin): created/deleted/renamed names
# ======================================================================
$secUsn = New-Object System.Collections.Generic.List[string]
$usnHits = 0; $usnRecords = 0; $usnListed = 0
if ($Forensics) {
  if (-not $isAdmin) {
    $secUsn.Add('  skipped: -Forensics needs administrator (use RunSS-Forensics.bat).')
  } else {
    Write-Host 'Reading the NTFS change journal (this can take a minute)...'
    foreach ($drive in [IO.DriveInfo]::GetDrives()) {
      if (-not $drive.IsReady -or $drive.DriveType -ne 'Fixed') { continue }
      $dl = $drive.Name.Substring(0, 2)
      $secUsn.Add("  -- $dl journal")
      try {
        # findstr does the heavy filtering natively (fast); PowerShell only sees a small result set.
        $patterns = @('.jar','.exe','.dll','.zip','.bat','.cmd','.ps1','vape','wurst','meteor','liquidbounce','cheat','hack')
        $flt = (($patterns | ForEach-Object { '/c:"' + $_ + '"' }) -join ' ')
        $cmdline = "fsutil usn readjournal $dl csv 2>nul | findstr /i $flt"
        $matched = @(& cmd /c $cmdline | Select-Object -First 500)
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
  }
}
if ($usnHits -gt $usnListed) { $secUsn.Add("  ... $($usnHits - $usnListed) more journal hits not shown (list capped)") }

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
    if ($p) { Add-NameHits (Get-ChildItem -LiteralPath $p -Force -ErrorAction SilentlyContinue -ErrorVariable +nameErrs) }
  }
  # installers and unpacked clients often sit in Temp after the cheat folder was deleted
  $tmp = Join-Path $u.LocalAppData 'Temp'
  if ($tmp -and (Test-Path -LiteralPath $tmp)) {
    Add-NameHits (Get-ChildItem -LiteralPath $tmp -Force -ErrorAction SilentlyContinue -ErrorVariable +nameErrs)
  }
}
foreach ($r in $roots) {
  foreach ($it in (Get-ChildItem -LiteralPath $r -Force -ErrorAction SilentlyContinue -ErrorVariable +nameErrs)) {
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
  if (Test-Path -LiteralPath $p) { Add-NameHits (Get-ChildItem -LiteralPath $p -Force -Recurse -Depth 2 -ErrorAction SilentlyContinue -ErrorVariable +nameErrs) }
}
$nameHitList = @($nameHits | Sort-Object -Unique)

# recently opened files (Recent). Shortcuts are tiny, so the target path inside is checked too.
$secRecent = New-Object System.Collections.Generic.List[string]
foreach ($u in $userHomes) {
  $recentDir = Join-Path $u.AppData 'Microsoft\Windows\Recent'
  Get-ChildItem -LiteralPath $recentDir -Filter *.lnk -Force -ErrorAction SilentlyContinue -ErrorVariable +recentErrs | ForEach-Object {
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
  } catch { Add-ReadError $pfDir 'prefetch folder'; $secPre.Add('  not readable. Run RunSS.bat as administrator to include Prefetch.') }
} else {
  $secPre.Add('  Prefetch folder not found or not readable.')
}

# ======================================================================
#  5g. RUNNING JAVA PROCESSES + LAUNCHER PROFILES
# ======================================================================
# Names in logs can lie; a running javaw.exe command line shows -javaagent and mods paths
# that no log or deleted folder reveals. Only the user's own processes expose it without admin.
$secProc = New-Object System.Collections.Generic.List[string]
$procChecked = 0; $procHits = 0
try {
  $javaProcs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop |
    Where-Object { $_.Name -match '^(?i:java|javaw)\.exe$' })
} catch { Add-ReadError 'Win32_Process' 'process list'; $javaProcs = @() }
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
  }
}

# launcher_profiles.json records what the launcher started last and with which java arguments
$secProf = New-Object System.Collections.Generic.List[string]
$profChecked = 0; $profHits = 0
foreach ($u in $userHomes) {
  $lpPath = Join-Path $u.AppData '.minecraft\launcher_profiles.json'
  if (-not (Test-Path -LiteralPath $lpPath)) { continue }
  $profChecked++
  try {
    $lp = Get-Content -LiteralPath $lpPath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
  } catch {
    Add-ReadError $lpPath 'launcher profiles'
    $secProf.Add("  $lpPath  (could not be parsed)")
    continue
  }
  $secProf.Add("  -- $lpPath")
  if ($lp.selectedProfile) { $secProf.Add("     selectedProfile: $($lp.selectedProfile)") }
  if ($lp.profiles) {
    foreach ($pr in $lp.profiles.PSObject.Properties) {
      $prof = $pr.Value
      $secProf.Add("     $($pr.Name): lastVersionId=$($prof.lastVersionId)  lastUsed=$($prof.lastUsed)  javaArgs=$($prof.javaArgs)")
      $k = Test-Hit $pr.Name
      if (-not $k -and $prof.javaArgs) { $k = Test-Hit ([string]$prof.javaArgs) }
      if ($k) { $profHits++; $secProf.Add("       <-- FLAGGED ($k)") }
    }
  }
}
if ($secProf.Count -eq 0) { $secProf.Add('  no launcher_profiles.json found') }

# launchers found
$secLaunch = New-Object System.Collections.Generic.List[string]
foreach ($l in $launcherList) { if (Test-Path -LiteralPath $l[1]) { $secLaunch.Add("  $($l[0])   ->  $($l[1])") } }
foreach ($d in ($discovered | Sort-Object -Unique)) { $secLaunch.Add("  (found by search)   ->  $d") }
if ($secLaunch.Count -eq 0) { $secLaunch.Add('  none of the known launcher folders exist') }

# Fold every -ErrorVariable collection into the readable-paths accounting.
$errGroups = [ordered]@{
  'launcher folder search'  = $searchErrs
  'instance folder listing' = $instErrs
  'logs folder search'      = $logDirErrs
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
#  6. REPORT
# ======================================================================
$rep = New-Object System.Collections.Generic.List[string]
$rep.Add("AerionScanner $version report - $(Get-Date -Format 'yyyy-MM-dd HH:mm')")
$rep.Add("Computer: $compName   User: $env:USERNAME   Administrator: $isAdmin")
$rep.Add("Script SHA-256: $scriptHash")
$rep.Add("Run started: $($runStart.ToString('yyyy-MM-dd HH:mm:ss'))   finished: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
$rep.Add("Flags: Quick=$Quick  Forensics=$Forensics  DeepJars=$DeepJars")
$rep.Add("A keyword hit is a LEAD, not proof. Check every hit by hand.")
$rep.Add("Names catch most cheats; -DeepJars also reads jar metadata for renamed ones. A clean report does not mean a clean player.")
$rep.Add("Paths in this report include your Windows username. Remove personal paths before posting it publicly.")
$rep.Add("")
if ($otherHome) {
  $rep.Add("NOTE: started as a different administrator account, so the logged-in user's profile was checked too: $otherHome")
  $rep.Add("")
}
$rep.Add("== SUMMARY (checked against $keywordTotal client/module/exploit names) ==")
$rep.Add("  Log hits (game/system lines):            $logHits")
$rep.Add("  Chat hits (other players talking):       $chatHits")
$rep.Add("  Flagged loaded mods:                     $flaggedMods")
$rep.Add("  Flagged jars in mods folders:            $flaggedJars")
$rep.Add("  Flagged version folders:                 $flaggedVers")
$rep.Add("  Resource packs inspected:                $packsChecked")
$rep.Add("  See-through/hidden block findings:       $packFindings")
$rep.Add("  Cheat-looking files/folders on PC:       $($nameHitList.Count)")
$rep.Add("  Crash-report hits:                       $crashHits")
$rep.Add("  Crash reports read / copied:             $crashFiles / $crashCopied")
$rep.Add("  Config/instance name hits:               $instNameHits")
$rep.Add("  Recycle Bin deleted-name hits:           $binHits")
$rep.Add("  Deleted mod jars in Recycle Bin:         $binModHits")
$rep.Add("  Deleted logs/folders in Recycle Bin:    $binLogHits")
$rep.Add("  Deleted logs recovered & scanned:        $binLogsRecovered")
$rep.Add("  Deleted-jar metadata hits:               $binMetaHits")
$rep.Add("  UserAssist hits:                         $uaHits")
$rep.Add("  Jump list hits:                          $jumpHits")
$rep.Add("  Running Java processes:                  $procChecked")
$rep.Add("  Java command-line hits:                  $procHits")
$rep.Add("  Launcher profiles read:                  $profChecked")
$rep.Add("  Paths that could not be read:            $readErrorCount")
if ($Forensics) {
  $rep.Add("  Logs recovered from shadow copies:       $shadowLogsRecovered")
  $rep.Add("  USN journal hits:                        $usnHits")
}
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
$rep.Add("== Keyword hits in logs and chat ==")
$rep.Add("  [LOG ] = the game/mod itself wrote the line (startup, mod list, errors).")
$rep.Add("  [CHAT] = a player typed it. It is usually someone else talking, so it is not proof")
$rep.Add("          the scanned player cheated; use it as a lead about what was discussed.")
foreach ($x in $secHits) { $rep.Add($x) }
$rep.Add("")
$rep.Add("== Loaded mods (Fabric/Quilt lists and Forge/NeoForge log lines) ==")
foreach ($x in $secMods) { $rep.Add($x) }
$rep.Add("")
$rep.Add("== Jar files in mods folders (.disabled = not loaded, hidden files included) ==")
foreach ($x in $secJars) { $rep.Add($x) }
if ($DeepJars) {
  $rep.Add("  (metadata read from $jarsOpened jar(s); a metadata hit under a harmless filename is a renamed cheat.")
  $rep.Add("   Class package names and java-agent manifests are also checked, so editing the metadata does not hide them.)")
} else {
  $rep.Add("  (jar contents were not opened; run with -DeepJars to read mod metadata, class packages and nested jars)")
}
$rep.Add("")
$rep.Add("== Resource packs (a renamed zip is still read; only see-through blocks are judged) ==")
foreach ($x in $secPacks) { $rep.Add($x) }
$rep.Add("")
$rep.Add("== Installed versions ==")
foreach ($x in $secVers) { $rep.Add($x) }
$rep.Add("")
$rep.Add("== Crash reports (loaded mod lists that survive deleted logs) ==")
foreach ($x in $secCrash) { $rep.Add($x) }
$rep.Add("")
$rep.Add("== Names inside instances (config folders and other leftovers) ==")
foreach ($x in $secInst) { $rep.Add($x) }
$rep.Add("")
$rep.Add("== Recycle Bin (deleted files: original path + delete time) ==")
foreach ($x in $secBin) { $rep.Add($x) }
if ($secBinMods.Count -gt 0) {
  $rep.Add("  -- deleted mod jars (any name; a renamed cheat can hide here) --")
  foreach ($x in $secBinMods) { $rep.Add($x) }
}
if ($secBinLogs.Count -gt 0) {
  $rep.Add("  -- deleted logs / Minecraft folders (proof they were removed; $binLogsRecovered log(s) recovered and scanned) --")
  foreach ($x in $secBinLogs) { $rep.Add($x) }
}
if ($secBinMeta.Count -gt 0) {
  $rep.Add("  -- deleted jars whose own metadata names a cheat --")
  foreach ($x in $secBinMeta) { $rep.Add($x) }
}
$rep.Add("")
$rep.Add("== UserAssist (files/programs started from Explorer, survives deletion) ==")
foreach ($x in $secUA) { $rep.Add($x) }
$rep.Add("")
$rep.Add("== Jump lists (recently opened files, survives deletion) ==")
foreach ($x in $secJump) { $rep.Add($x) }
$rep.Add("")
$rep.Add("== Recent files (Windows Recent list, shortcut names and targets) ==")
foreach ($x in $secRecent) { $rep.Add($x) }
$rep.Add("")
$rep.Add("== Prefetch (programs that were run, even if deleted later) ==")
foreach ($x in $secPre) { $rep.Add($x) }
$rep.Add("")
$rep.Add("== Running java / javaw processes (command lines show -javaagent and mods paths) ==")
foreach ($x in $secProc) { $rep.Add($x) }
$rep.Add("")
$rep.Add("== Launcher profiles (launcher_profiles.json: last version and java args) ==")
foreach ($x in $secProf) { $rep.Add($x) }
$rep.Add("")
$rep.Add("== Volume Shadow Copies (old snapshots of the disk) ==")
if ($secShadow.Count -eq 0) { $rep.Add('  not checked (run with -Forensics as administrator)') } else { foreach ($x in $secShadow) { $rep.Add($x) } }
$rep.Add("")
$rep.Add("== NTFS change journal (created/deleted/renamed names) ==")
if ($secUsn.Count -eq 0) { $rep.Add('  not checked (run with -Forensics as administrator)') } else { foreach ($x in $secUsn) { $rep.Add($x) } }
$rep.Add("")
$rep.Add("== Paths that could not be read (access denied / locked / gone) ==")
if ($readErrorCount -eq 0) { $rep.Add('  none') } else {
  foreach ($x in $readErrors) { $rep.Add($x) }
  if ($readErrorCount -gt $readErrors.Count) { $rep.Add("  ... $($readErrorCount - $readErrors.Count) more not shown") }
}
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
$zipTmp = "$zip.tmp"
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
Write-Host "Done. $($copied.Count) logs copied. Log hits: $logHits, chat hits (other players): $chatHits, flagged mods: $flaggedMods, flagged jars: $flaggedJars, resource pack findings: $packFindings, crash hits: $crashHits, recycle-bin hits: $binHits, UserAssist hits: $uaHits, jump-list hits: $jumpHits, java process hits: $procHits, paths unreadable: $readErrorCount."
if ($failed.Count -gt 0) { Write-Host "Warning: $($failed.Count) log file(s) could not be copied (listed at the end of the report)." -ForegroundColor Yellow }
if ($zipOk) {
  Write-Host "Send this file: $zip"
  Start-Process explorer.exe "/select,`"$zip`""
} else {
  Write-Host "Send this folder: $out"
  Start-Process explorer.exe "/select,`"$out`""
}
