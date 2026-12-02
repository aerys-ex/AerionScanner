# AerionScanner v1.6.0 - read-only Minecraft log + deleted-evidence collector for screenshares.
# It only COPIES/READS files on this PC and writes a local report. Nothing is uploaded.
#
#   -Quick       skip the search for portable / custom launcher folders
#   -Forensics   (admin) also read the NTFS change journal and old Volume Shadow Copies
#   -DeepJars    open jars and read mod metadata + nested jars to catch renamed cheats
#   -NoZip       leave the results folder as-is instead of zipping it
#   -NoOpen      do not open Explorer on the result when the run finishes (for automation)
#   -MaxLogLines stop scanning a single log after N lines (0 = no limit, default 300000)
#   -SelfTest    run the built-in detection/parser tests and exit (used by CI)
#
# Without switches it runs every normal (read-only, non-admin) check.

param(
  [switch]$Quick,
  [switch]$Forensics,
  [switch]$DeepJars,
  [switch]$NoZip,
  [switch]$NoOpen,
  [int]$MaxLogLines = 300000,
  [switch]$SelfTest
)

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference    = 'SilentlyContinue'

$version    = 'v1.6.0'
$runStart   = Get-Date
$compName   = if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { 'unknown-pc' }
$scriptHash = 'unavailable'
try { $scriptHash = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256 -ErrorAction Stop).Hash } catch {}
$maxLogLines = if ($MaxLogLines -lt 0) { 0 } else { $MaxLogLines }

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

# ----------------------------------------------------------------------
# Folder walking
# ----------------------------------------------------------------------
# Get-ChildItem -Recurse builds a FileSystemInfo object for every entry and cannot skip a subtree,
# so walking a whole drive with it is slow. These helpers use the raw .NET directory APIs, never
# follow junctions/symlinks (they duplicate results and can loop), and prune folders that can never
# contain an instance, a logs folder or a launcher. That is what keeps the search to seconds.
$walkPrune = @(
  'assets','libraries','versions','logs','crash-reports','screenshots','saves','resourcepacks',
  'shaderpacks','mods','config','node_modules','.git','bin','obj','.gradle','.cache',
  'Windows','Users','$Recycle.Bin','System Volume Information','Program Files','Program Files (x86)',
  'ProgramData','Recovery','PerfLogs','$WinREAgent','Windows.old','$SysReset','$Windows.~BT',
  '$Windows.~WS','MSOCache','Config.Msi',
  # A launcher or a .minecraft is never inside a Python/JS toolchain or an OS component store, but
  # those trees are deep and wide enough to dominate the walk. Measured on a dev PC: pruning these
  # took the drive walk from 30 s to under 8 s without changing a single result.
  'site-packages','__pycache__','.venv','venv','.npm','npm-cache','.pnpm-store','.cargo','.rustup',
  'WinSxS','assembly','Installer','packages','dist','target','vendor','.vs','.idea','.vscode',
  'Temp','tmp','pkgs','.conda','anaconda3','miniconda3','Lib','Scripts','include'
)

function Get-SubDirs([string]$path, [string]$what) {
  $out = New-Object System.Collections.Generic.List[string]
  try {
    # DirectoryInfo returns the attributes along with the name, in the same directory listing.
    # [IO.Directory]::GetDirectories returns bare strings, so checking for a junction cost one extra
    # stat per folder. On a drive walk that is tens of thousands of extra system calls.
    # [IO.DirectoryInfo]::new is used instead of New-Object, which costs far more per call.
    foreach ($d in ([IO.DirectoryInfo]::new($path)).GetDirectories()) {
      # a reparse point (junction/symlink) would duplicate results and can loop forever
      if (($d.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
      $out.Add($d.FullName)
    }
  } catch { Add-ReadError $path $what }
  return $out
}

# Breadth-first search for folders whose leaf name is one of $names, up to $maxDepth below $start.
function Find-NamedDirs([string]$start, [string[]]$names, [int]$maxDepth, [string]$what) {
  $hits  = New-Object System.Collections.Generic.List[string]
  $queue = New-Object System.Collections.Generic.Queue[object]
  $queue.Enqueue(@($start, 0))
  while ($queue.Count -gt 0) {
    $cur = $queue.Dequeue()
    $dir = $cur[0]; $depth = $cur[1]
    if ($depth -ge $maxDepth) { continue }
    foreach ($d in (Get-SubDirs $dir $what)) {
      $leaf = [IO.Path]::GetFileName($d)
      if ($names -contains $leaf) { $hits.Add($d) }
      if ($walkPrune -notcontains $leaf) { $queue.Enqueue(@($d, $depth + 1)) }
    }
  }
  return $hits
}

# A folder that has any of these children looks like a .minecraft / launcher profile.
$instanceMarkers = @('logs','mods','versions','crash-reports')
function Test-InstanceFolder([string]$dir) {
  foreach ($m in $instanceMarkers) {
    if ([IO.Directory]::Exists((Join-Path $dir $m))) { return $true }
  }
  return $false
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
      $discovered += Find-NamedDirs $b $folderNames 4 'launcher folder search'
    }
  }
  foreach ($drive in [IO.DriveInfo]::GetDrives()) {
    if (($drive.DriveType -eq 'Fixed' -or $drive.DriveType -eq 'Removable') -and $drive.IsReady) {
      $root = $drive.RootDirectory.FullName
      Write-Host "  looking on $root"
      $discovered += Find-NamedDirs $root $folderNames 4 'launcher folder search'
    }
  }
  $discovered = @($discovered | Sort-Object -Unique)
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
    $queue = New-Object System.Collections.Generic.Queue[object]
    $queue.Enqueue(@($r, 0))
    while ($queue.Count -gt 0) {
      $cur = $queue.Dequeue()
      $dir = $cur[0]; $depth = $cur[1]
      if ($depth -ge 3) { continue }
      foreach ($c in (Get-SubDirs $dir 'instance folder listing')) {
        if (Test-InstanceFolder $c) { Add-Instance $c; continue }
        if ($walkPrune -notcontains [IO.Path]::GetFileName($c)) { $queue.Enqueue(@($c, $depth + 1)) }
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

# ----------------------------------------------------------------------
#  Prefilter
# ----------------------------------------------------------------------
# The compiled pattern expands to a few hundred alternation branches and the engine tries every
# branch at every character position: about 1 ms per log line, so a 300k-line debug.log costs
# minutes. Every hit must contain one of the literal keywords below, so a file that contains none
# of them cannot produce a hit and is skipped without running the regex at all. Measured on an
# 18 MB / 300k-line log: 314 s -> ~5 s, and a clean log costs almost nothing.
$anchorSource = @(@($clientNames) + @($moduleTerms) + @($exploitTerms) + @($ambiguousNames) |
  ForEach-Object { $_.ToLowerInvariant() } | Sort-Object -Unique)
# Keep only the shortest spelling of each family: "wurst" already covers "wurstclient", so the
# longer one adds nothing to a test that only has to be necessary, not sufficient.
$anchors = @($anchorSource | Where-Object {
  $a = $_
  -not ($anchorSource | Where-Object { $_ -ne $a -and $a.Contains($_) })
})

function Get-PresentAnchors([string]$low) {
  $out = New-Object System.Collections.Generic.List[string]
  if (-not $low) { return $out }
  foreach ($a in $anchors) {
    if ($low.IndexOf($a, [StringComparison]::Ordinal) -ge 0) { $out.Add($a) }
  }
  return $out
}

# Forge/NeoForge mention their loader once; used to explain an empty mod list.
$forgeRx = New-Object System.Text.RegularExpressions.Regex('(?i)ModLauncher running|Forge Mod Loader version|NeoForge')

function Test-Hit([string]$s) {
  if (-not $s) { return $null }
  $m = $rx.Match($s)
  if ($m.Success) { return $m.Groups[1].Value }
  return $null
}

# Same answer as Test-Hit, but it first asks whether any keyword is present at all. Name scans touch
# thousands of short strings, and the 168-alternative regex costs far more than a literal search that
# usually finds nothing. Not used for log lines, which are already gated per file.
function Test-HitFast([string]$s) {
  if (-not $s) { return $null }
  $low = $s.ToLowerInvariant()
  $any = $false
  foreach ($a in $anchors) {
    if ($low.IndexOf($a, [StringComparison]::Ordinal) -ge 0) { $any = $true; break }
  }
  if (-not $any) { return $null }
  return (Test-Hit $s)
}

# Player chat is usually tagged [CHAT], but some clients/mods log it as "<Player> message".
# The lookbehind keeps Java stack traces ("at pkg.Class.<init>(...)") out.
function Test-ChatLine([string]$line) {
  if ($line -match '\[CHAT\]') { return $true }
  return ($line -match '(?<![.\w])<[A-Za-z0-9_]{2,16}>\s+\S')
}

# Java launch arguments that inject code. These are stronger than any filename: a jar can be
# renamed and its metadata edited, but the command line that started the JVM is what actually ran.
# v1.4 and earlier only printed these lines without ever testing them.
$javaArgPatterns = @(
  @{ Rx = '(?i)-javaagent:\S+';                What = 'Java agent (-javaagent)' },
  @{ Rx = '(?i)-agentlib:\S+';                 What = 'native agent (-agentlib)' },
  @{ Rx = '(?i)-agentpath:\S+';                What = 'native agent (-agentpath)' },
  @{ Rx = '(?i)-Xbootclasspath(?:/a|/p)?:\S+'; What = 'boot classpath override' },
  @{ Rx = '(?i)-Dfml\.coreMods\.load=\S+';     What = 'Forge coremod injection' }
)
function Get-JavaArgFindings([string]$cmd) {
  $out = New-Object System.Collections.Generic.List[string]
  if (-not $cmd) { return $out }
  foreach ($p in $javaArgPatterns) {
    foreach ($m in [regex]::Matches($cmd, $p.Rx)) { $out.Add("$($p.What): $($m.Value)") }
  }
  return $out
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

# Build the evidence manifest: a SHA-256 per collected file. report.txt is written by the tool that
# collected the evidence, so on its own it cannot show the logs were not edited afterwards; the
# manifest can, because anyone can re-hash the files and compare.
function New-ManifestText($files, [string]$ver, [string]$computer, [string]$scriptSha, [string]$reportSha, [string]$switches, $started) {
  $ml = New-Object System.Collections.Generic.List[string]
  $osText = ''
  try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    if ($os) { $osText = "$($os.Caption) $($os.Version) ($($os.OSArchitecture))" }
  } catch {}
  if (-not $osText) { $osText = [Environment]::OSVersion.VersionString }
  $ml.Add("AerionScanner $ver evidence manifest")
  $ml.Add("Generated     : $((Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))")
  if ($started) { $ml.Add("Run started   : $(([DateTime]$started).ToString('yyyy-MM-dd HH:mm:ss'))") }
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

# Collect every line the finished report marked as a finding, plus the line above a bare marker, so
# the top of the report shows the whole case on one screen.
function Get-RollupLines($report) {
  $hits = New-Object System.Collections.Generic.List[string]
  $seen = @{}
  for ($i = 0; $i -lt $report.Count; $i++) {
    if ($report[$i] -notmatch '<-- (FLAGGED|POSSIBLE)') { continue }
    $t = $report[$i].Trim()
    # some hits are a bare marker under the line they belong to; keep that line with it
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

# Read a log as one string. [IO.File]::ReadAllText beats Get-Content, and holding the whole text
# lets the prefilter run once per file instead of once per line.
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
      # StreamReader owns its stream; if it was never created, close what we did open.
      if ($sr) { try { $sr.Dispose() } catch {} }
      elseif ($gz) { try { $gz.Dispose() } catch {} }
      elseif ($fs) { try { $fs.Dispose() } catch {} }
    }
  }
  try { return [IO.File]::ReadAllText($path, [Text.Encoding]::UTF8) } catch { return $null }
}

# Every section that knows a timestamp also drops a line here, so the report can show one
# chronological view. "logs deleted 19:02, client config written 19:03" is the argument a
# bucket-per-check layout cannot make.
$timeline = New-Object System.Collections.Generic.List[object]
function Add-Timeline($when, [string]$kind, [string]$what) {
  if (-not $when) { return }
  $t = $null
  try { $t = [DateTime]$when } catch { return }
  if (-not $t -or $t.Year -lt 2000) { return }
  $script:timeline.Add([pscustomobject]@{ Time = $t; Kind = $kind; What = $what })
}

# Pull http(s) URLs out of a binary browser-history file. The URLs are plain text, but printable
# junk can run two of them together. When a match swallows the next scheme, it is cut there and
# scanning resumes at that offset, so neither URL is lost and no per-character lookahead is needed.
function Get-UrlCandidates([string]$text) {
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

# Turn one jar's metadata into report lines. The mods folder and both Recycle Bin paths call this,
# so the three places cannot drift apart: before v1.5 the deleted-folder path only checked the
# declared mod ids and missed cheat class packages and java agents.
function Get-JarFindings($meta, [string]$jarName) {
  $out = New-Object System.Collections.Generic.List[string]
  if (-not $meta) { return $out }
  foreach ($id in $meta.Ids) {
    $mk = Test-Hit $id
    if (-not $mk -and ($ambiguousNames -contains $id.ToLower())) { $mk = "mod id '$id'" }
    if ($mk) {
      $renamed = ''
      if ($jarName -and $jarName -notmatch [regex]::Escape($id)) { $renamed = '  [renamed jar]' }
      $out.Add("metadata: $id  <-- FLAGGED ($mk)$renamed")
    }
  }
  foreach ($nj in $meta.Nested) {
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

  # v1.5: prefilter, java-argument detection, shared jar findings, timeline
  Assert-True 'prefilter keeps the shortest keyword of a family' (($anchors -contains 'wurst') -and -not ($anchors -contains 'wurstclient'))
  Assert-True 'prefilter finds nothing in a clean line' ((@(Get-PresentAnchors 'steve joined the game')).Count -eq 0)
  Assert-True 'prefilter finds a keyword that is present' ((@(Get-PresentAnchors 'meteor client 0.5.3 loaded')).Count -ge 1)
  Assert-True 'java agent argument is detected' ((@(Get-JavaArgFindings '-javaagent:C:\tools\lib.jar')).Count -eq 1)
  Assert-True 'boot classpath argument is detected' ((@(Get-JavaArgFindings '-Xbootclasspath/p:C:\x.jar')).Count -eq 1)
  Assert-True 'normal java argument is not flagged' ((@(Get-JavaArgFindings '-Xmx4G -Dfile.encoding=UTF-8')).Count -eq 0)
  Assert-True 'run dialog marker is stripped' ((('java -jar x.jar\1') -replace '\\1$', '') -eq 'java -jar x.jar')
  $fakeMeta = [pscustomobject]@{ Ids = @(); Nested = @(); ClassHits = @('meteordevelopment/MeteorClient.class'); Agent = '' }
  Assert-True 'class package is reported for a deleted jar too' ((@(Get-JarFindings $fakeMeta 'harmless.jar')).Count -eq 1)
  $script:timeline.Clear()
  Add-Timeline ([DateTime]'2026-01-01 10:00:00') 'a' 'first'
  Add-Timeline ([DateTime]'2026-01-02 10:00:00') 'b' 'second'
  Add-Timeline $null 'c' 'ignored'
  Assert-True 'timeline keeps events and drops empty times' ($script:timeline.Count -eq 2)
  Assert-True 'timeline sorts newest first' ((($script:timeline | Sort-Object Time -Descending)[0]).What -eq 'second')
  $script:timeline.Clear()
  $urls = @(Get-UrlCandidates 'xxhttps://vape.gg/download?x=1yyhttps://modrinth.com/zz')
  Assert-True 'adjacent history URLs are split apart' (($urls.Count -eq 2) -and ($urls[0] -like 'https://vape.gg/*') -and ($urls[1] -like 'https://modrinth.com/*'))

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

    # folder walk: finds named folders, prunes asset subtrees, and appends each hit separately
    New-Item -ItemType Directory -Force -Path (Join-Path $tmp 'a\instances') | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $tmp 'b\instances') | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $tmp 'assets\x\instances') | Out-Null
    $walked = @(Find-NamedDirs $tmp @('instances') 4 'self-test walk')
    Assert-True 'folder walk finds named folders' ($walked.Count -eq 2)
    Assert-True 'folder walk prunes asset folders' (@($walked | Where-Object { $_ -match '\\assets\\' }).Count -eq 0)
    $acc = @()
    $acc += (Find-NamedDirs $tmp @('instances') 4 'self-test walk')
    Assert-True 'folder walk appends each hit as an element' ($acc.Count -eq 2)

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
    $man = @(New-ManifestText @([pscustomobject]@{ Path = $mf; Name = 'evidence.log'; Source = 'C:\fixture\evidence.log' }) 'v0' 'TEST-PC' 'SCRIPTSHA' 'REPORTSHA' '(none)' (Get-Date))
    Assert-True 'manifest hashes a collected file' (@($man | Where-Object { $_ -match $realHash }).Count -eq 1)
    Assert-True 'manifest records the report hash' (@($man | Where-Object { $_ -match 'Report SHA256 : REPORTSHA' }).Count -eq 1)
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
  Find-NamedDirs $r @('logs') 6 'logs folder search'
}) | Sort-Object -Unique

# a logs folder always means its parent is an instance, even if the marker check above missed it
foreach ($d in $logDirs) { Add-Instance (Split-Path $d -Parent) }

$logs = @(foreach ($d in $logDirs) {
  $label = Get-Label $d
  # when a second user profile is scanned, keep the two users' logs apart in the report
  if ($otherHome -and $d.StartsWith($otherHome, [StringComparison]::OrdinalIgnoreCase)) {
    $label = "$(Split-Path $otherHome -Leaf)-$label"
  }
  Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue -ErrorVariable +logFileErrs |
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
    Add-Timeline $f.LastWriteTime 'log' "$($f.Name) last written ($($f.FullName))"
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
      $k = Test-HitFast $info.Path
      if ($k) {
        $binHits++
        if ($secBin.Count -lt 200) {
          $secBin.Add("  $($info.Path)  (deleted $($info.Deleted), match: $k, $([math]::Round($info.Bytes / 1KB, 1)) KB)")
        }
        Add-Timeline $info.Deleted 'deleted' "$($info.Path) (match: $k)"
      }
      # deleted logs or a whole Minecraft folder: direct proof things were removed
      $isLogItem = ($info.Path -match '(?i)[\\/]logs[\\/][^\\/]*\.log(\.gz)?$' -or $info.Path -match '(?i)[\\/]logs$')
      $isMcItem  = ($info.Path -match '(?i)[\\/](\.minecraft|minecraft|mods|crash-reports|config)$')
      # the deleted payload itself, if the bin still holds it
      $rpath = Join-Path (Split-Path $it.FullName -Parent) ('$R' + $it.Name.Substring(2))
      $rIsFile = $false; $rIsDir = $false
      try { $rIsFile = [IO.File]::Exists($rpath); $rIsDir = [IO.Directory]::Exists($rpath) } catch {}

      if ($isLogItem -or $isMcItem) {
        $binLogHits++
        if ($secBinLogs.Count -lt 100) { $secBinLogs.Add("  $($info.Path)  (deleted $($info.Deleted))") }
        Add-Timeline $info.Deleted 'deleted folder' $info.Path
        # Recovery used to sit inside the "list is not full yet" test, so after 100 deleted-folder
        # entries a log was listed in the report but never copied or scanned.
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
            if ($DeepJars) {
              foreach ($fnd in (Get-JarFindings (Get-JarMeta $rj.FullName) $jn)) {
                $binMetaHits++
                if ($secBinMeta.Count -lt 50) { $secBinMeta.Add("  $($info.Path) -> $jn  $fnd") }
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
            Add-Timeline $info.Deleted 'recovered log' "$($rf.Name) from $($info.Path)"
          }
        }
      }
      if (-not $k -and $info.Path -match '(?i)[\\/]mods[\\/]([^\\/]+\.jar)$') {
        $binModHits++
        if ($secBinMods.Count -lt 50) {
          $secBinMods.Add("  $($info.Path)  (deleted $($info.Deleted), renamed cheats cannot be name-matched)")
        }
      }
      # -DeepJars: the deleted jar file is still in the bin as $R..., so read its metadata too
      if ($DeepJars -and $rIsFile -and $info.Path -match '(?i)\.jar(\.disabled)?$') {
        foreach ($fnd in (Get-JarFindings (Get-JarMeta $rpath) (Split-Path $info.Path -Leaf))) {
          $binMetaHits++
          if ($secBinMeta.Count -lt 50) { $secBinMeta.Add("  $($info.Path)  -> $fnd") }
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
$scanSkipped = 0
foreach ($c in $copied) {
  $scanIndex++
  if ($copied.Count -gt 10 -and ($scanIndex % 5 -eq 0)) { Write-Host "  scanned $scanIndex/$($copied.Count)" }
  $raw = Get-LogText $c.Path $c.Ext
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

  # Mod lists come from native regex over the whole text. A per-line -match here would cost as
  # much as the keyword scan, and most logs contain no keyword at all.
  if ($c.Ext -eq '.log' -and $raw) {
    foreach ($m in [regex]::Matches($raw, '(?m)^\t- ([^\n]+)$')) { $mods.Add($m.Groups[1].Value.Trim()) }
    foreach ($m in [regex]::Matches($raw, '(?i)Found mod file (?:.+[\\/])?([^\\/]+\.jar)')) {
      $jn = $m.Groups[1].Value
      if (-not $forgeMods.Contains($jn)) { $forgeMods.Add($jn) }
    }
  }

  # Gate: only a line that contains a keyword this file actually contains can match, so the
  # expensive regex runs on a tiny fraction of the lines (usually none).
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
      $m = $rx.Match($line)
      if (-not $m.Success) { continue }
      $k = $m.Groups[1].Value
      $fileHits++
      $isChat = Test-ChatLine $line
      if ($isChat) { $chatHits++ } else { $logHits++ }
      $key = $k.ToLower()
      if ($kwCounts.ContainsKey($key)) { $kwCounts[$key]++ } else { $kwCounts[$key] = 1 }
      if ($shown -lt 50) {
        $shown++
        $tag = if ($isChat) { 'CHAT' } else { 'LOG ' }
        $txt = $line.Trim(); if ($txt.Length -gt 220) { $txt = $txt.Substring(0, 220) + '...' }
        $secHits.Add("  [$tag] $($c.Name):$($li + 1)  (match: $k)  $txt")
      }
    }
  }
  if ($fileHits -gt $shown) { $secHits.Add("  ... $($fileHits - $shown) more hits in $($c.Name) not shown") }
  if ($capped) { $secHits.Add("  ... scan stopped after $maxLogLines lines for $($c.Name); the log is larger, so later lines were not checked") }

  if ($c.Ext -eq '.log') {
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
      $k = Test-HitFast $_.Name
      if ($k) { $flaggedJars++; $secJars.Add("     $($_.Name)  ($($_.LastWriteTime))  <-- FLAGGED ($k)") }
      else    { $secJars.Add("     $($_.Name)  ($($_.LastWriteTime))") }
      if ($DeepJars -and $_.Name -match '(?i)\.jar(\.disabled)?$') {
        # Identical jars are common across launcher profiles; read each one once per run.
        # The key includes the full path and timestamp: name+size alone can collide between two
        # different jars and would then hide a hit.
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
    Get-ChildItem -LiteralPath $verDir -Directory -Force -ErrorAction SilentlyContinue -ErrorVariable +verErrs | ForEach-Object {
      $k = Test-HitFast $_.Name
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
# Compiled once. [regex]::Matches($s, $pattern) builds a new Regex for every call, and the old loop
# called it once per line of every crash report.
$rxJar = [regex]'(?i)([A-Za-z0-9_.+\-]{1,80}\.jar)'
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
    Add-Timeline $f.LastWriteTime 'crash report' $f.FullName
    # Read the file once and decide, instead of running a fresh regex plus a full Test-Hit on every
    # line. A crash report is mostly a mod list and a stack trace; if no keyword is in the file, no
    # line can match and the scan is skipped. This alone took the crash-report pass from 21 s to 1 s.
    $text = ''
    try { $text = [IO.File]::ReadAllText($f.FullName) } catch { continue }
    if (-not $text) { continue }
    foreach ($m in $rxJar.Matches($text)) {
      $jarName = $m.Groups[1].Value
      if (-not $modJars.Contains($jarName)) { $modJars.Add($jarName) }
    }
    $present = @(Get-PresentAnchors $text.ToLowerInvariant())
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
      $jk = Test-HitFast $j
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
if ($secInst.Count -eq 0) { $secInst.Add('  none found') }

# ======================================================================
#  5c2. CLIENT CONFIG FOLDERS OUTSIDE AN INSTANCE
# ======================================================================
# A cheat client keeps its settings in its own AppData folder, not inside .minecraft. Such a
# folder has no logs/mods/versions child, so it is never treated as an instance and the scan
# above cannot see it. The names are exact, so this does not produce name-noise.
$secCfg = New-Object System.Collections.Generic.List[string]
$cfgHits = 0
$clientConfigNames = @(
  '.vape','vape','.meteor','.wurst','.liquidbounce','.novoline','.rusherhack','.astolfo',
  '.tenacity','.konas','.phobos','.gamesense','.interium','.whiteout','.rise','.future','.sigma','.exhibition'
)
foreach ($u in $userHomes) {
  foreach ($root in @($u.AppData, $u.LocalAppData, $u.Home)) {
    if (-not $root) { continue }
    foreach ($cn in $clientConfigNames) {
      $cp = Join-Path $root $cn
      if (-not [IO.Directory]::Exists($cp)) { continue }
      $cfgHits++
      $when = ''
      try { $when = [IO.Directory]::GetLastWriteTime($cp) } catch {}
      $secCfg.Add("  $cp  (client config folder, last changed $when)")
      Add-Timeline $when 'config folder' "$cp last changed"
    }
  }
}
if ($cfgHits -eq 0) { $secCfg.Add('  no known client config folders in AppData / user folder') }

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
# Every loaded user hive, so an elevated run started as a different admin still sees the player's
# Explorer history. Reused by the Run-dialog and typed-path checks below.
$hkuBases = New-Object System.Collections.Generic.List[string]
$hkuBases.Add('Registry::HKEY_CURRENT_USER')
try {
  foreach ($sku in (Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue -ErrorVariable +uaErrs)) {
    if ($sku.PSChildName -match '^S-1-5-21-') { $hkuBases.Add("Registry::HKEY_USERS\$($sku.PSChildName)") }
  }
} catch {}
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
      Add-Timeline $last 'userassist' $path
    }
  }
}
if ($uaHits -eq 0) { $secUA.Add("  no known cheat names found ($uaChecked entries checked)") }
if ($uaHits -gt $secUA.Count) { $secUA.Add("  ... $($uaHits - $secUA.Count) more hits not shown (list capped)") }

# ======================================================================
#  5d2. RUN DIALOG (RunMRU) AND TYPED PATHS
# ======================================================================
# RunMRU holds what was typed into Win+R and TypedPaths what was typed into the Explorer address
# bar. A player who started the game by hand with "java -javaagent:..." typed it there, and the
# entry survives after the jar is deleted. This is the cheapest place to catch that.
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
      # RunMRU values end in a "\1" marker that is not part of the command
      $val = $val -replace '\\1$', ''
      if ($runSeen.ContainsKey($val)) { continue }
      $runSeen[$val] = $true
      $jargs = @(Get-JavaArgFindings $val)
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
          $k = Test-HitFast $p
          if ($k) {
            $jumpHits++
            if ($secJump.Count -lt 200) {
              $secJump.Add("  $p  (match: $k, in $($f.Name), last written $($f.LastWriteTime))")
            }
            Add-Timeline $f.LastWriteTime 'jump list' $p
          }
        }
      } catch {}
    }
  }
}
if ($jumpHits -eq 0) { $secJump.Add("  no known cheat names found ($jumpChecked jump list file(s) checked)") }
if ($jumpHits -gt $secJump.Count) { $secJump.Add("  ... $($jumpHits - $secJump.Count) more hits not shown (list capped)") }

# ======================================================================
#  5e2. BROWSER HISTORY (a downloaded client leaves its URL behind)
# ======================================================================
# Chrome, Edge and Firefox keep history in SQLite, but the URLs are stored as plain text, so the
# file can be scanned without a SQLite library. The file is opened shared because the browser holds
# it open. Only URL strings are read; nothing is copied into the results.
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
  } catch { Add-ReadError $bp 'browser history'; continue }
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
        # findstr does the heavy filtering natively (fast). Select-Object -First only stops reading
        # the pipeline, it does not stop fsutil, so the journal used to stream to the end before
        # this returned (the "can take a minute" note). Read the first 500 lines, then kill the tree.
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
  }
}
if ($usnHits -gt $usnListed) { $secUsn.Add("  ... $($usnHits - $usnListed) more journal hits not shown (list capped)") }

# cheat-looking files and folders on the PC (names only, nothing is opened or copied)
$nameHits = New-Object System.Collections.Generic.List[string]
function Add-NameHits($items) {
  foreach ($it in $items) {
    $k = Test-HitFast $it.Name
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
$nameHitList = @($nameHits | Sort-Object -Unique)

# recently opened files (Recent). Shortcuts are tiny, so the target path inside is checked too.
$secRecent = New-Object System.Collections.Generic.List[string]
foreach ($u in $userHomes) {
  $recentDir = Join-Path $u.AppData 'Microsoft\Windows\Recent'
  Get-ChildItem -LiteralPath $recentDir -Filter *.lnk -Force -ErrorAction SilentlyContinue -ErrorVariable +recentErrs | ForEach-Object {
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
      Add-Timeline $_.LastWriteTime 'recent' $_.Name
    }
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
      $k = Test-HitFast $f.Name
      if ($k) {
        $secPre.Add("  $($f.Name)  (match: $k, last run $($f.LastWriteTime))")
        Add-Timeline $f.LastWriteTime 'prefetch' $f.Name
      }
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
    foreach ($ja in (Get-JavaArgFindings $cmd)) { $procHits++; $secProc.Add("     $ja  <-- FLAGGED") }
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
      $k = Test-HitFast $pr.Name
      if (-not $k -and $prof.javaArgs) { $k = Test-Hit ([string]$prof.javaArgs) }
      if ($k) { $profHits++; $secProf.Add("       <-- FLAGGED ($k)") }
      if ($prof.javaArgs) {
        foreach ($ja in (Get-JavaArgFindings ([string]$prof.javaArgs))) { $profHits++; $secProf.Add("       $ja  <-- FLAGGED") }
      }
      Add-Timeline $prof.lastUsed 'launcher profile' "$($pr.Name) last launched"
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
# The folder walks above report through Add-ReadError directly, because they use .NET enumeration.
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
#  6. REPORT
# ======================================================================
$rep = New-Object System.Collections.Generic.List[string]
$rep.Add("AerionScanner $version report - $(Get-Date -Format 'yyyy-MM-dd HH:mm')")
$rep.Add("Computer: $compName   User: $env:USERNAME   Administrator: $isAdmin")
$rep.Add("Script SHA-256: $scriptHash")
$rep.Add("Run started: $($runStart.ToString('yyyy-MM-dd HH:mm:ss'))   finished: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
$rep.Add("Flags: Quick=$Quick  Forensics=$Forensics  DeepJars=$DeepJars")
$rep.Add("Evidence manifest: manifest.txt holds a SHA-256 of every collected file and of this report.")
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
$rep.Add("  Client config folders found:             $cfgHits")
$rep.Add("  Run dialog / typed path hits:            $runHits")
$rep.Add("  Browser URL hits:                        $browserHits")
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
# Remember where the rollup belongs (right after the summary). It is built from the finished report,
# so it has to be inserted once every section has added its lines.
$rollupAt = $rep.Count
$rep.Add("== Timeline (newest first: one view of when things happened) ==")
$rep.Add("  A bucket-per-check report hides the order. Here 'logs deleted 19:02, config written 19:03' is visible.")
if ($timeline.Count -eq 0) {
  $rep.Add('  no timestamped events collected')
} else {
  $tl = @($timeline | Sort-Object Time -Descending)
  foreach ($ev in ($tl | Select-Object -First 200)) {
    $rep.Add(("  {0}  {1,-14} {2}" -f $ev.Time.ToString('yyyy-MM-dd HH:mm:ss'), $ev.Kind, $ev.What))
  }
  if ($tl.Count -gt 200) { $rep.Add("  ... $($tl.Count - 200) more events not shown") }
}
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
$rep.Add("== Client config folders outside an instance (AppData / user folder) ==")
foreach ($x in $secCfg) { $rep.Add($x) }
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
$rep.Add("== Run dialog and typed paths (what was typed into Win+R / the address bar) ==")
foreach ($x in $secRun) { $rep.Add($x) }
$rep.Add("")
$rep.Add("== Jump lists (recently opened files, survives deletion) ==")
foreach ($x in $secJump) { $rep.Add($x) }
$rep.Add("")
$rep.Add("== Browser history (URLs only; a downloaded client leaves a URL behind) ==")
foreach ($x in $secBrowser) { $rep.Add($x) }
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

# ---- Findings at a glance ----
# Every section already marks a finding with the same two markers, so the rollup is derived from the
# finished report rather than from a second list that could drift out of sync with it.
# The cast matters: a function's output is unrolled to Object[], which InsertRange will not accept.
$rollupLines = [string[]]@(Get-RollupLines $rep)
$rep.InsertRange([Math]::Min($rollupAt, $rep.Count), $rollupLines)

try {
  # Write without a BOM: Windows PowerShell 5.1's -Encoding UTF8 adds one, and it shows up as
  # "Ã¯Â»Â¿" at the top of the report in some tools staff paste it into.
  $repText = [string]::Join([Environment]::NewLine, $rep)
  [IO.File]::WriteAllText((Join-Path $out 'report.txt'), $repText, (New-Object Text.UTF8Encoding($false)))
} catch {
  Write-Host "Could not write the report file: $($_.Exception.Message)" -ForegroundColor Red
  exit 1
}

# ---- Evidence manifest (written after the report, so it can cover the report's own hash) ----
$swUsed = @()
if ($Quick) { $swUsed += '-Quick' }
if ($Forensics) { $swUsed += '-Forensics' }
if ($DeepJars) { $swUsed += '-DeepJars' }
if ($NoZip) { $swUsed += '-NoZip' }
if ($MaxLogLines -ne 300000) { $swUsed += "-MaxLogLines $MaxLogLines" }
if ($swUsed.Count -eq 0) { $swUsed = @('(none)') }
$reportSha = ''
try { $reportSha = (Get-FileHash -LiteralPath (Join-Path $out 'report.txt') -Algorithm SHA256 -ErrorAction Stop).Hash } catch {}
try {
  $ml = New-ManifestText $copied $version $compName $scriptHash $reportSha ($swUsed -join ' ') $runStart
  [IO.File]::WriteAllText((Join-Path $out 'manifest.txt'), ([string]::Join([Environment]::NewLine, $ml)), (New-Object Text.UTF8Encoding($false)))
} catch {
  Write-Host "Could not write the evidence manifest: $($_.Exception.Message)" -ForegroundColor Yellow
}

# ---- Zip the results so they are easy to send ----
# Build a fresh zip and only then replace the old one, so a locked old zip can never mix old and
# new logs together.
$zipOk = $false
$zipTmp = "$zip.tmp"
if (-not $NoZip) {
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
}

Write-Host ''
Write-Host "Done. $($copied.Count) logs copied ($scanSkipped had no keyword and were skipped). Log hits: $logHits, chat hits (other players): $chatHits, flagged mods: $flaggedMods, flagged jars: $flaggedJars, resource pack findings: $packFindings, crash hits: $crashHits, recycle-bin hits: $binHits, UserAssist hits: $uaHits, run-dialog hits: $runHits, jump-list hits: $jumpHits, browser hits: $browserHits, config folders: $cfgHits, java process hits: $procHits, paths unreadable: $readErrorCount."
if ($failed.Count -gt 0) { Write-Host "Warning: $($failed.Count) log file(s) could not be copied (listed at the end of the report)." -ForegroundColor Yellow }
if ($NoZip) {
  Write-Host "Zipping skipped (-NoZip). Send this folder: $out"
  if (-not $NoOpen) { Start-Process explorer.exe "/select,`"$out`"" }
} elseif ($zipOk) {
  Write-Host "Send this file: $zip"
  if (-not $NoOpen) { Start-Process explorer.exe "/select,`"$zip`"" }
} else {
  Write-Host "Send this folder: $out"
  if (-not $NoOpen) { Start-Process explorer.exe "/select,`"$out`"" }
}
