@echo off
rem Maximum evidence: administrator + USN journal + Volume Shadow Copies + jar metadata.
rem Windows will ask for permission. If you cancel, nothing runs.
setlocal
set "SCRIPT=%~dp0AerionScanner.ps1"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$a = '-NoProfile -ExecutionPolicy Bypass -File ' + [char]34 + $env:SCRIPT + [char]34 + ' -Forensics -DeepJars'; Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $a"
if errorlevel 1 (
  echo.
  echo Could not start the elevated window. You can still right-click RunSS.bat and choose "Run as administrator".
  pause
)
