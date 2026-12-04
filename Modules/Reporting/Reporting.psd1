@{
    ModuleVersion = '1.7.1'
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
    Copyright = '(c) 2026 Agio12 & Nice_EX. MIT License.'
    PrivateData = @{
        PSData = @{
            Tags = @('Minecraft', 'Forensics', 'Scanner')
            LicenseUri = 'https://opensource.org/licenses/MIT'
            ProjectUri = 'https://github.com/aerys-ex/AerionScanner'
        }
    }
}