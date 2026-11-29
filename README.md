# AerionScanner

A small, free, **read-only** Windows tool that helps chat cops and staff collect Minecraft logs during a screenshare (SS) and flag suspicious keywords.

It does **not** detect cheats by itself. It gathers evidence so you can review it faster.

## What it does

- Finds logs in `.minecraft`, Prism Launcher, Modrinth App, CurseForge and Lunar folders
- Copies the 10 newest logs plus every `latest.log` (`.gz` files included)
- Scans them for known cheat client names
- Lists the mods each log loaded, and the jars in `mods` folders, and marks flagged names
- Writes everything to `report.txt` and zips the results so they are easy to send

## Usage

1. Download the zip from **Releases** and extract it to a normal folder (not inside the zip).
2. Double-click `RunSS.bat`.
3. When it finishes, `AerionScanner_Results.zip` appears next to the script. Send that file to the staff member.

Inside the results zip:

- `report.txt` - keyword hits, loaded mods and mod jars
- `logs\` - copies of the collected logs

Extra launcher folder? Create `extra_roots.txt` next to the script and put one path per line.

## Reading the report

- `[CHAT]` hits are other players talking (for example someone saying a client's name). They are leads, not proof.
- `[LOG ]` hits come from the game itself and matter more, but still need checking.
- `FLAGGED` mods and jars are matched by name only. Renamed cheats will not match.
- Jars ending in `.disabled` were not loaded by the game.
- A clean report does not mean a clean player. Missing or freshly deleted logs are a red flag on their own.

## Privacy

- Everything stays on the PC it runs on. There are no network calls and nothing is uploaded.
- The script only reads and copies files. It never deletes or edits your game files.
- Logs can contain usernames, IPs and file paths. Only send the results zip to staff you trust, and never post real logs publicly.
- Read `AerionScanner.ps1` before running it. It is short on purpose.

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

MIT. See `LICENSE`.
