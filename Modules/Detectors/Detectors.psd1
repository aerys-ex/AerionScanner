@{
    ModuleVersion = '1.7.4'
    RootModule = 'Detectors.psm1'
    FunctionsToExport = @(
        'Initialize-Detectors'
        'Get-KeywordTotal'
        'Get-Anchors'
        'Get-PresentAnchors'
        'Test-Hit'
        'Test-HitFast'
        'Test-ChatLine'
        'Get-JavaArgFindings'
        'Get-ForgeRx'
        'Get-CheatPackagesPattern'
        'Get-SeeThroughKeys'
        'Get-ClientConfigNames'
        'Get-AmbiguousNames'
    )
    CmdletsToExport = @()
    VariablesToExport = @()
    AliasesToExport = @()
    GUID = 'b2c3d4e5-f6a7-8901-bcde-f23456789012'
    Author = 'Agio12 & Nice_EX'
    Description = 'Detection engine for AerionScanner'
    PowerShellVersion = '5.1'
    CompatiblePSEditions = @('Desktop')
    RequiredModules = @('Types')
    Copyright = '(c) 2026 Agio12 & Nice_EX. AGPL-3.0 License.'
    PrivateData = @{
        PSData = @{
            Tags = @('Minecraft', 'Forensics', 'Scanner')
            LicenseUri = 'https://www.gnu.org/licenses/agpl-3.0.html'
            ProjectUri = 'https://github.com/aerys-ex/AerionScanner'
        }
    }
}