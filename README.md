# AerionScanner

A small, free, read-only Windows tool that helps chat cops and staff collect Minecraft logs during a screenshare (SS) and flag suspicious names.

It does not detect cheats by itself. It gathers evidence so you can review it faster.

![AerionScanner console output](screenshots/console.png)

## What it does

- Finds logs in `.minecraft` and 20+ launchers/clients (see list below), plus portable and custom folders it can discover
- Copies the 10 newest logs plus every `latest.log` (`.gz` files included, hidden ones too), even if the game is still running
- Scans them for **100+ known hacked clients, cheat modules and exploit strings** (Meteor, Wurst, LiquidBounce, Vape, Rise, Sigma, Future, RusherHack, Novoline, Nursultan, Horion and many more)
- Lists the mods each log loaded (Fabric/Quilt lists and Forge/NeoForge `Found mod file` lines), the jars in mods folders and the installed versions, including hidden files, and marks flagged names
- Lists cheat-looking files and folders on the PC (names only) from AppData, the user folder, Desktop, Downloads and Documents
- Checks Windows Recent shortcuts (their names and the target paths inside) and Prefetch (Prefetch needs administrator) for cheat names
- Writes everything to `report.txt` with a summary at the top, and zips the results so they are easy to send. If zipping fails (for example the old zip is still open), it says so and you can send the results folder instead.

## Usage

1. Download the zip from Releases and extract it to a normal folder (not inside the zip).
2. Double-click `RunSS.bat`. For Prefetch, double-click `RunSS-Admin.bat` (Windows will ask for permission) or right-click `RunSS.bat` and **Run as administrator**. Run it from the player's own Windows account; if you elevate to a different admin account, the tool also checks the profile of the user who is logged in.
3. When it finishes, `AerionScanner_Results.zip` appears next to the script. Send that file to the staff member. If the tool says the zip could not be created, send the `AerionScanner_Results` folder instead.

Inside the results zip:

- `report.txt` - summary, launchers found, hits, loaded mods, jars, versions, Recent and Prefetch
- `logs\` - copies of the collected logs

Options and extra folders:

- **Faster run:** `powershell -ExecutionPolicy Bypass -File AerionScanner.ps1 -Quick` skips the search for portable/custom launcher folders. The search prints how long it took and can be slow on full drives.
- **Extra folder:** create `extra_roots.txt` next to the script and put one path per line. Environment variables like `%APPDATA%` and `~` (your user folder) work, lines starting with `#` are ignored, and a `# comment` at the end of a line is fine.

## Launchers and clients checked

Vanilla Launcher, TLauncher, SKLauncher, Lunar Client, Badlion Client, Feather Client, Prism Launcher, PolyMC, MultiMC, Modrinth App, CurseForge, GDLauncher, ATLauncher, Technic, FTB App and HMCL. Portable launchers (MultiMC, ATLauncher, HMCL, PCL and similar) and other drives are found by the folder search. Folder locations vary by version, so a missing one is skipped.

Lunar, Badlion and Feather are legit clients. Seeing one is not a sign of cheating.

If the tool is started as an administrator that is not the logged-in user, the logged-in user's profile is checked as well (and marked in the report).

## Reading the report

- `[CHAT]` hits are other players talking (for example someone saying a client's name). They are leads, not proof. Lines in the `<Player> message` form are counted as chat too, even if a client forgot the `[CHAT]` tag.
- `[LOG ]` hits come from the game itself and matter more, but still need checking.
- Hits show the matched word, so you can see why a line was flagged.
- `FLAGGED` mods, jars and versions are matched by name only. Renamed cheats will not match.
- Generic words like "future" or "impact" are only flagged when written like `Future Client`, `Future-2.0.jar`, `Future 1.2`, `Vape.exe` or `VAPE.EXE-1A2B3C4D.pf`. A plain word in chat does not hit them.
- Hidden files and folders are included, so a hidden jar or log still shows up.
- Forge and NeoForge logs do not print a full list, but the jars named on their `Found mod file` lines are shown.
- Mods such as freecam or xray are flagged too. They are legit mods on some servers, so check your rules.
- Jars ending in `.disabled` were not loaded by the game.
- A clean report does not mean a clean player. Missing or freshly deleted logs are a red flag on their own.
- `report.txt` contains full file paths with your Windows username. Remove personal paths before posting it publicly.

## Privacy

- Everything stays on the PC it runs on. There are no network calls and nothing is uploaded.
- The script only reads and copies files. It never deletes or edits your game files.
- Beyond logs, it only lists file and folder **names** in a few common places, and never opens or copies those files. The only files it reads inside are Recent shortcuts, to see which path they point to.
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

MIT. See [LICENSE](LICENSE).
