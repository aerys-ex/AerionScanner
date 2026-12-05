# AerionScanner

A small, free, read-only Windows tool that helps chat cops and staff collect Minecraft logs during a screenshare (SS) and flag suspicious names.

It does not detect cheats by itself. It gathers evidence so you can review it faster.

![AerionScanner console output](screenshots/console.png)

## What it does

- Finds logs in `.minecraft` and 20+ launchers/clients (see list below), plus portable and custom folders it can discover
- Copies the 10 newest logs from **each** instance's `logs` folder plus every `latest.log` (`.gz` files included, hidden ones too), even if the game is still running. A single shared top-10 would let the busiest instance crowd out the others; picking per folder keeps every instance represented.
- Scans them for **100+ known hacked clients, cheat modules and exploit strings** (Meteor, Wurst, LiquidBounce, Vape, Rise, Sigma, Future, RusherHack, Novoline, Nursultan, Horion and many more)
- Tags every log hit as **`[LOG]`** (the game/mod wrote the line) or **`[CHAT]`** (a player typed it), and counts them separately. Chat is usually another player talking, so it is a lead about what was discussed, not proof that the scanned player cheated.
- Lists the mods each log loaded (Fabric/Quilt lists and Forge/NeoForge `Found mod file` lines), the jars in mods folders and the installed versions, including hidden files, and marks flagged names
- Inspects **resource packs** (zip or folder) by content instead of name: it measures whether normally solid blocks such as stone, deepslate, dirt or netherrack were made see-through, and whether a block model was emptied to hide it. Fullbright and glowing-ore packs change brightness, not opacity, so they are allowed and are not flagged.
- Lists cheat-looking files and folders on the PC (names only) from AppData, the user folder, Desktop, Downloads and Documents
- Checks Windows Recent shortcuts (their names and the target paths inside) and Prefetch (Prefetch needs administrator) for cheat names
- Checks the **running `java`/`javaw` command line** (`-javaagent`, custom mods paths) and `launcher_profiles.json` (last launched version + java args) - things no log or deleted folder can hide
- **Flags the Java launch arguments that inject code**: `-javaagent`, `-agentlib`, `-agentpath`, `-Xbootclasspath`, `-Dfml.coreMods.load`. They are tested in the running `java`/`javaw` command line, in `launcher_profiles.json` java args, and in what was typed into Win+R. A jar can be renamed and its metadata edited; the command line that started the JVM cannot.
- Reads the **Run dialog history (`RunMRU`) and typed Explorer paths**, which survive after the jar is deleted. This is where a player who started the game by hand typed `java -javaagent:...`.
- Lists **client config folders outside an instance** (`.vape`, `.meteor`, `.wurst`, `.liquidbounce`, `.novoline` and others) in AppData and the user folder. Such a folder has no `logs\` or `mods\`, so it is never treated as an instance and the instance scan cannot see it.
- Scans **browser history for URLs** (Chrome, Edge, Brave, Firefox) and flags cheat sites and download links, for example a `vape.gg` download. Only the URL text is read.
- Builds a **timeline** of everything that carries a timestamp (logs written, files deleted, crash reports, config folders, launcher profiles, Prefetch, UserAssist), newest first, so the order of events is visible instead of split across sections.
- **Puts the case on one screen:** a `FINDINGS AT A GLANCE` block at the top repeats every line the report marked as a finding, so a screenshare does not start with scrolling.
- Writes an **evidence manifest** (`manifest.txt`) with a SHA-256 of every collected file and of `report.txt` itself. The report alone cannot prove the logs were not edited after collection; the manifest can, because anyone can re-hash the files and compare.
- **Keeps looking after the player deletes things:**
  - `crash-reports\` - Forge/Fabric write the loaded mod list there, so a deleted `logs\` folder is often replaced by a crash report
  - `config\`, `.vape\`, screenshots and the rest of each instance - client config folders and leftovers are listed even when `logs\` is gone
  - **Recycle Bin** - reads the `$I*` records (original path + deletion time) for every drive; lists deleted logs and whole Minecraft folders (direct proof they were removed), recovers deleted logs that are still in the bin and scans them like normal logs, lists deleted mod jars by name, and with `-DeepJars` reads the metadata of deleted jars (including jars inside a deleted `mods` folder)
  - **UserAssist** - the Explorer launch history (ROT13 paths, run counts, last run), including entries whose file no longer exists
  - **Jump lists** - recently opened file paths, which survive deleting the file
  - Instances are found from `mods\`, `versions\` or `crash-reports\` too, not only from `logs\`, so deleting the logs does not hide the rest
- Writes everything to `report.txt` with a summary at the top plus the tool version, script SHA-256, computer name and run start/end time, so staff can tell which build produced it, and a `manifest.txt` beside it with a hash of every collected file. Results are zipped as `AerionScanner_Results_<PC>_<date>.zip` so several players' reports don't collide. If zipping fails (for example an old zip is still open), it says so and you can send the results folder instead.

### Maximum-evidence switches

- `-DeepJars` opens each jar in the mods folders and reads only its metadata (`fabric.mod.json`, `mods.toml`, `mcmod.info`), the **class package names** inside it, `META-INF/MANIFEST.MF` (a `Premain-Class`/`Agent-Class` means a Java agent), and the names of jars nested anywhere inside it. It also inspects **resource packs** by content. This catches a cheat renamed to `OptiFine_1.20.1.jar`, a cheat whose metadata was edited to look harmless, a jar injected with `-javaagent`, jar-in-jar cheats, and an xray resource pack that was renamed.
- `-Forensics` (administrator) additionally:
  - reads old **Volume Shadow Copies** and copies any older `logs\` it finds into the results, and lists their `mods\` jars
  - reads the **NTFS USN change journal** for file names that were created, deleted or renamed (names only; the journal does not store full paths)
- `RunSS-Forensics.bat` runs both of the above elevated, for the strongest collection.

## Usage

1. Download the zip from Releases and extract it to a normal folder (not inside the zip).
2. Double-click `RunSS.bat` for the normal checks (it also turns on `-DeepJars`). For Prefetch, double-click `RunSS-Admin.bat` (Windows will ask for permission) or right-click `RunSS.bat` and **Run as administrator**. For the deleted-file checks that need administrator, double-click `RunSS-Forensics.bat`. Run it from the player's own Windows account; if you elevate to a different admin account, the tool also checks the profile of the user who is logged in and the loaded `HKEY_USERS` history.
3. When it finishes, `AerionScanner_Results_<PC>_<date>.zip` appears next to the script. Send that file to the staff member. If the tool says the zip could not be created, send the `AerionScanner_Results` folder instead.

Inside the results zip:

- `report.txt` - findings at a glance, summary, timeline, launchers, `[LOG]`/`[CHAT]` hits, loaded mods, jars, resource packs, versions, crash reports, config names, client config folders, Recycle Bin, UserAssist, Run dialog, jump lists, browser history, Recent and Prefetch
- `report.json` - machine-readable JSON version of the report for programmatic ingestion by staff tools/dashboards
- `manifest.txt` - SHA-256 of every collected file and of `report.txt`, plus the machine, user, OS, PowerShell version and switches used. Re-hash a file with `Get-FileHash <path> -Algorithm SHA256` and compare.
- `logs\` - copies of the collected logs (including any recovered from the Recycle Bin or a shadow copy)
- `crash-reports\` - copies of the newest crash reports from each instance

Options and extra folders:

- **Faster run:** `powershell -ExecutionPolicy Bypass -File AerionScanner.ps1 -Quick` skips the search for portable/custom launcher folders. That search prunes system, asset, library and toolchain folders instead of walking into them, but on a drive full of unrelated deep folders it is still the slowest part of a run, so `-Quick` skips it completely.
- **No zip:** add `-NoZip` to leave the `AerionScanner_Results` folder as-is instead of creating a zip.
- **No Explorer window:** add `-NoOpen` when running it from a script or a scheduled task.
- **Line cap:** add `-MaxLogLines 50000` to stop scanning each log after that many lines (default 300000, `0` = no limit). A very large `debug.log` is the slowest part of a run.
- **Deep jar and pack inspection:** add `-DeepJars` (metadata, class packages, Java-agent manifests, nested jars and resource-pack transparency).
- **Admin forensics:** add `-Forensics` (or use `RunSS-Forensics.bat`).
- **Self-test:** `powershell -ExecutionPolicy Bypass -File AerionScanner.ps1 -SelfTest` runs the built-in detection/parser checks against fixtures and exits. It reads no user files and writes nothing; CI runs it on every push, together with `tests\e2e.ps1`, which builds a fake Windows profile, runs the real script against it and checks the report and manifest. CI also runs `tests\approved-verbs.ps1`, which fails on new functions that use a PowerShell verb outside `Get-Verb`; the existing intentional names (`Collect-*`, `Build-*`, `Scan-Logs`, `Discover-Launchers`) are grandfathered there.
- **Dry-run (preview):** add `-WhatIf` to scan in place and print the report summary without writing any files or copying anything. Useful for auditing the scan scope before a screenshare.
- **Time filter:** add `-Since 2026-01-01T12:00:00` to only collect files whose last-write time is after the given timestamp (ISO 8601 format). Applies to logs, jars, resource packs, crash reports, Recycle Bin entries, Recent shortcuts, name hits and client config folders; registry/browser history records keep their own timestamps. Useful for re-scans after a player "cleans up."
- **Custom detections:** add `-CustomDetections .\detections.json` to load server-specific cheat names, module terms, and Java argument patterns. See `detections.example.json` for the schema.
- **Extra folder:** create `extra_roots.txt` next to the script and put one path per line. Environment variables like `%APPDATA%` and `~` (your user folder) work, lines starting with `#` are ignored, and a `# comment` at the end of a line is fine. Example:
  ```
  # Scan a custom launcher profile folder
  %APPDATA%\MyCustomLauncher\profiles
  # Scan a USB drive mount point
  D:\Minecraft
  # Comment at end of line is fine
  ~\Games\Minecraft  # my portable instance
  ```

## Launchers and clients checked

Vanilla Launcher, TLauncher, SKLauncher, Lunar Client, Badlion Client, Feather Client, Prism Launcher, PolyMC, MultiMC, Modrinth App, CurseForge, GDLauncher, ATLauncher, Technic, FTB App and HMCL. Portable launchers (MultiMC, ATLauncher, HMCL, PCL and similar) and other drives are found by the folder search. Folder locations vary by version, so a missing one is skipped.

Lunar, Badlion and Feather are legit clients. Seeing one is not a sign of cheating.

If the tool is started as an administrator that is not the logged-in user, the logged-in user's profile is checked as well (and marked in the report).

## Reading the report

- Hits show the matched word, so you can see why a line was flagged.
- **Findings at a glance** at the top repeats every line the sections marked as a finding. It is built from those same markers, so it cannot disagree with the sections below it.
- `manifest.txt` proves integrity, not completeness: a matching hash means the file is exactly what was collected, not that nothing was missed. Re-hash with `Get-FileHash <path> -Algorithm SHA256`.
- `FLAGGED` mods, jars and versions are matched by name. Renamed cheats are caught with `-DeepJars`, which reads metadata, class package names and the Java-agent manifest.
- With `-DeepJars`, a line like `metadata: Meteor Client <-- FLAGGED ... [renamed jar]` means the file was called something harmless but its own metadata names a cheat.
- **Resource packs** are judged by content, never by name. `POSSIBLE XRAY ... (block made see-through)` means a normally solid block (stone, deepslate, dirt, netherrack, ...) is almost fully transparent in that pack. Fullbright and glowing-ore packs change brightness, not opacity, so they are not flagged.
- `class package: ...` and `Java agent: ...` are stronger than a filename: the first survives a renamed jar and edited metadata, the second means the code was launched with `-javaagent` rather than loaded as a normal mod.
- Generic words like "future" or "impact" are only flagged when written like `Future Client`, `Future-2.0.jar`, `Future 1.2`, `Vape.exe` or `VAPE.EXE-1A2B3C4D.pf`. A plain word in chat does not hit them.
- Hidden files and folders are included, so a hidden jar or log still shows up.
- Forge and NeoForge logs do not print a full list, but the jars named on their `Found mod file` lines are shown.
- Mods such as freecam or xray are flagged too. They are legit mods on some servers, so check your rules.
- Jars ending in `.disabled` were not loaded by the game.
- **Crash reports** contain a `Mod List` / `Suspected Mods` section even when `logs\` was deleted. Compare those names with the mods folder.
- **Recycle Bin** hits show the original full path and the deletion time. A deleted jar under `mods\` is listed even when its name is not a known cheat, because a renamed cheat can hide there. A deleted `logs\` folder, `latest.log` or whole `.minecraft` folder is listed under "deleted logs / Minecraft folders" - that is direct evidence things were removed. If the deleted log is still in the bin (`$R...`), it is copied and scanned normally.
- **UserAssist** shows files/programs opened from Explorer, with run count and last run. `[path no longer exists]` means the entry outlived the file. Run counts are often 0 on Windows 10/11; the timestamp is the useful part.
- **Jump lists** show recently opened file paths, including files that were later deleted.
- **Running java processes** shows the `java`/`javaw` command line. `-javaagent:`, `-agentlib:`, `-agentpath:`, `-Xbootclasspath:` or `-Dfml.coreMods.load` in that line is flagged outright; a `mods`/jar path outside `.minecraft` or a cheat name is also a lead. This is the only section that can catch injection that never touched a log. If it says the command line is not readable, the process belongs to another user - run as administrator.
- **Launcher profiles** shows `lastVersionId`, `lastUsed` and `javaArgs` for each profile in `launcher_profiles.json`, i.e. what the launcher itself started and with which arguments. The same java-argument checks are applied to `javaArgs`.
- **Timeline** is one chronological list, newest first. Use it to see order: a `logs` folder deleted at 19:02 and a client config written at 19:03 is a story; the same two facts in separate sections are not. It only contains events that carry a timestamp.
- **Run dialog and typed paths** shows what was typed into Win+R and the Explorer address bar. A `java -javaagent:...` line here proves the command was typed on this PC, even after the jar is gone.
- **Client config folders** are matched by exact name in AppData and the user folder. `.vape` or `.meteor` there is a strong lead, because those folders have no logs or mods that another section could find.
- **Browser history** shows URLs that match a cheat site or a download. A cleared history shows nothing; see Limits.
- **Paths that could not be read** is not noise. "no mods folders found" means the folder was missing; a path listed here means the tool was not allowed to look (access denied, locked, or another user's Recycle Bin without administrator). Treat it as unknown, not clean. Long lists and large logs are capped, and every capped list says how many entries it did not show.
- The report header identifies the run: computer name, user, tool version, script SHA-256, start/end time and flags. Staff can compare the hash with the release to confirm the script was not modified.
- **Shadow copies / USN journal** only appear with `-Forensics`. Shadow copies can give you the actual deleted `latest.log`; the USN journal gives file names and whether they were created, deleted or renamed, but not full paths or file contents.
- A clean report does not mean a clean player. Missing or freshly deleted logs are a red flag on their own.
- `report.txt` contains full file paths with your Windows username. Remove personal paths before posting it publicly.

## Limits (read this before accusing anyone)

- Detection is mostly by name. `-DeepJars` reads jar metadata, class packages, manifests and resource packs, but a cheat with a custom package name, a recompiled client, or a pack that brightens ores instead of clearing stone can still evade these checks.
- The resource-pack check looks at standard solid blocks and emptied `models/block` files only. A custom xray **shader** (`shaderpacks\`) or a pack that hides blocks another way is not detected. A PvP pack that clears stone or foliage is reported as a lead; check whether it is actually a PvP pack before calling it an xray.
- The Recycle Bin always keeps the original path and deletion time. The deleted file itself is only there until the bin is emptied, so a wiped bin leaves only the records (or nothing).
- UserAssist and jump lists only cover things opened through Explorer; mods loaded by a launcher normally never appear there.
- The process section only sees `java`/`javaw` that is **running at scan time**. A cheat injected after the scan, or a process started under another user, is not visible; the command line can also be hidden by a player who closes the game first.
- Paths under "could not be read" are unknown, not clean. Other users' Recycle Bins, Prefetch and the USN journal need administrator, and an installed tool cannot override a folder ACL the player set.
- Prefetch records executables, not jars. A jar cheat shows up as `JAVAW.EXE-*.pf`, which proves Java ran, not which jar ran.
- The USN journal stores file names only, is capped at 500 related records per drive, and can be disabled or overwritten on a busy disk.
- Shadow copies exist only if System Restore or a backup tool made them. If there are none, deleted logs cannot be recovered by this tool.
- Browser history only covers the known Chrome/Edge/Brave/Firefox profile folders, only the first 64 MB of each history file, and only URLs still in it. A cleared history, a different browser or a private window leaves nothing, and a URL can be cut short where binary data sits next to it.
- The Run dialog list only holds what was typed into Win+R or the address bar. Starting the game from a shortcut or a launcher does not appear there.
- Client config folders are matched by exact, known names. A renamed config folder is missed.
- The timeline only contains events that carry a timestamp. Names found by the name scan have no time and are not in it.
- `manifest.txt` covers the files this run collected. It cannot prove that a file elsewhere on the disk was not changed, and files above a 2 GB total are listed but not hashed.
- Nothing here recovers file contents from unallocated disk space. That needs a real forensic image and a tool such as Autopsy/FTK; do not claim this script does it.
- A clean report is not proof of innocence, and a hit is not proof of guilt.

## Privacy

- Everything stays on the PC it runs on. There are no network calls and nothing is uploaded.
- The script only reads and copies files. It never deletes, edits, or uploads game files, and it never writes to the registry.
- It never opens jar or pack contents unless `-DeepJars` is used; otherwise it only lists names. The other files it reads are: logs, Recent shortcuts (target path), jump-list databases (paths), Recycle Bin `$I`/`$R` records (path, time, and the deleted log itself if present), UserAssist (path + run count), Run dialog and typed-path values, browser history files (URLs only, opened shared and never copied), client config folder names, crash reports, `launcher_profiles.json` (profile names, last version, java args), the command line of running `java`/`javaw` processes, and Prefetch names. The `.bat` launchers turn on `-DeepJars`.
- `manifest.txt` contains the same paths the report already shows, plus their hashes. It is written locally and never uploaded.
- `-DeepJars` additionally opens jars (metadata, class entry names, `MANIFEST.MF`) and resource-pack zips (a small set of block textures, to measure transparency). It does not copy jar or pack contents into the results. Run the `.ps1` without `-DeepJars` if you want names-only collection.
- `-Forensics` additionally reads shadow copies and the USN journal. Both are read-only.
- Logs can contain usernames, IPs and file paths. `report.txt` contains full paths too. Only send the results zip to staff you trust, and never post real logs publicly.
- Read `AerionScanner.ps1` before running it. It is plain PowerShell.

## Good SS practice

- Get the player's consent, and keep their screen shared the whole time.
- Combine several checks (Everything, Recent files, Prefetch, process list). Never rely on one tool.
- Only call someone guilty when you have real proof.
- Run it on the player's own PC. Do not run scripts they send you.

## Notes

- Windows 10/11 with PowerShell 5.1 or newer (already included in Windows).
- Windows SmartScreen may warn about the `.bat` because it is unsigned. That is normal.

## Credits

Made by Agio12 (ex.aerys) and Nice_EX (nice_ex.)

## License

GNU Affero General Public License v3.0 (AGPL-3.0). See [LICENSE](LICENSE).
