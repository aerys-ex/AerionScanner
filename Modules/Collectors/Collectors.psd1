@{
    ModuleVersion = '1.7.4'
    RootModule = 'Collectors.psm1'
    FunctionsToExport = @(
        'Get-WalkPrune'
        'Get-InstanceMarkers'
        'Get-SubDirs'
        'Find-NamedDirs'
        'Test-InstanceFolder'
        'Get-InstLabel'
        'Get-Label'
        'Add-ReadError'
        'Add-ReadErrors'
        'Add-Timeline'
        'Test-Since'
        'Copy-Safe'
        'Get-LogText'
        'Collect-Logs'
        'Collect-ShadowCopies'
        'Read-RecycleInfo'
        'Collect-RecycleBin'
        'Get-JarMeta'
        'Get-JarFindings'
        'Get-PngAlphaShare'
        'Get-PackDesc'
        'Get-PackReport'
        'Collect-ResourcePacks'
        'Collect-CrashReports'
        'Collect-InstanceNames'
        'Collect-ClientConfigs'
        'ConvertFrom-Rot13'
        'Collect-UserAssist'
        'Collect-RunDialog'
        'Collect-JumpLists'
        'Get-UrlCandidates'
        'Collect-BrowserHistory'
        'Collect-UsnJournal'
        'Collect-NameScan'
        'Collect-RecentFiles'
        'Collect-Prefetch'
        'Collect-JavaProcesses'
        'Collect-LauncherProfiles'
        'Get-LauncherList'
        'Discover-Launchers'
        'Collect-ModJarsAndVersions'
        'Scan-Logs'
    )
    CmdletsToExport = @()
    VariablesToExport = @()
    AliasesToExport = @()
    GUID = 'c3d4e5f6-a7b8-9012-cdef-345678901234'
    Author = 'Agio12 & Nice_EX'
    Description = 'File collection and scanning for AerionScanner'
    PowerShellVersion = '5.1'
    CompatiblePSEditions = @('Desktop')
    RequiredModules = @('Types', 'Detectors')
    Copyright = '(c) 2026 Agio12 & Nice_EX. AGPL-3.0 License.'
    PrivateData = @{
        PSData = @{
            Tags = @('Minecraft', 'Forensics', 'Scanner')
            LicenseUri = 'https://www.gnu.org/licenses/agpl-3.0.html'
            ProjectUri = 'https://github.com/aerys-ex/AerionScanner'
        }
    }
}