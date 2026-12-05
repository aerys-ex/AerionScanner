@{
    ModuleVersion = '1.7.4'
    RootModule = 'Reporting.psm1'
    FunctionsToExport = @(
        'Get-RollupLines'
        'New-ManifestText'
        'Build-TextReport'
        'Build-JsonReport'
        'Write-Reports'
    )
    CmdletsToExport = @()
    VariablesToExport = @()
    AliasesToExport = @()
    GUID = 'd4e5f6a7-b8c9-0123-defa-456789012345'
    Author = 'Agio12 & Nice_EX'
    Description = 'Report generation for AerionScanner'
    PowerShellVersion = '5.1'
    CompatiblePSEditions = @('Desktop')
    RequiredModules = @('Types', 'Detectors', 'Collectors')
    Copyright = '(c) 2026 Agio12 & Nice_EX. AGPL-3.0 License.'
    PrivateData = @{
        PSData = @{
            Tags = @('Minecraft', 'Forensics', 'Scanner')
            LicenseUri = 'https://www.gnu.org/licenses/agpl-3.0.html'
            ProjectUri = 'https://github.com/aerys-ex/AerionScanner'
        }
    }
}