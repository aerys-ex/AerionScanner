@echo off
rem Normal run. -DeepJars also checks jar metadata so renamed cheats are caught.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0AerionScanner.ps1" -DeepJars
pause
