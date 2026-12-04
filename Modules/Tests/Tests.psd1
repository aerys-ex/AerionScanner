@{
    ModuleVersion = '1.7.2'
    RootModule = 'SelfTest.psm1'
    FunctionsToExport = @(
        'Invoke-SelfTest'
    )
    CmdletsToExport = @()
    VariablesToExport = @()
    AliasesToExport = @()
    GUID = 'f6a7b8c9-d0e1-2345-fabc-678901234567'
    Author = 'Agio12 & Nice_EX'
    Description = 'Self-test module for AerionScanner'
    PowerShellVersion = '5.1'
    CompatiblePSEditions = @('Desktop')
    RequiredModules = @('Types', 'Detectors', 'Collectors', 'Reporting')
    Copyright = '(c) 2026 Agio12 & Nice_EX. MIT License.'
    PrivateData = @{
        PSData = @{
            Tags = @('Minecraft', 'Forensics', 'Scanner')
            LicenseUri = 'https://opensource.org/licenses/MIT'
            ProjectUri = 'https://github.com/aerys-ex/AerionScanner'
        }
    }
}