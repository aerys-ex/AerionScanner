@{
    ModuleVersion = '1.7.3'
    RootModule = 'AerionScanner.psm1'
    FunctionsToExport = @(
        'Invoke-AerionScanner'
    )
    CmdletsToExport = @()
    VariablesToExport = @()
    AliasesToExport = @()
    GUID = 'e5f6a7b8-c9d0-1234-efab-567890123456'
    Author = 'Agio12 & Nice_EX'
    Description = 'AerionScanner - Minecraft log + evidence collector for screenshares'
    PowerShellVersion = '5.1'
    CompatiblePSEditions = @('Desktop')
    NestedModules = @('Types\Types.psd1', 'Detectors\Detectors.psd1', 'Collectors\Collectors.psd1', 'Reporting\Reporting.psd1', 'Tests\Tests.psd1')
    Copyright = '(c) 2026 Agio12 & Nice_EX. AGPL-3.0 License.'
    PrivateData = @{
        PSData = @{
            Tags = @('Minecraft', 'Forensics', 'Scanner')
            LicenseUri = 'https://www.gnu.org/licenses/agpl-3.0.html'
            ProjectUri = 'https://github.com/aerys-ex/AerionScanner'
        }
    }
}