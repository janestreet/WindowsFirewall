#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

[Diagnostics.CodeAnalysis.SuppressMessageAttribute(
    'PSUseDeclaredVarsMoreThanAssignments', '',
    Justification = 'Pester variables assigned in BeforeAll are used by It blocks at runtime')]
param ()

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)[/\\]Tests\b.*', '$1/$1.psd1'
    $moduleName = $manifestPath -replace '.*[/\\]|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'ConvertFrom-WindowsFirewallExpiryDescription' {
        Context 'When the description ends with an expiry marker' {
            BeforeAll {
                $expiryParams = @{
                    Description = 'Temporary rule created by testuser, expiry@2030-12-31 14:30'
                    RuleName    = 'Allow_Test_Temp'
                }
                $result = ConvertFrom-WindowsFirewallExpiryDescription @expiryParams
            }

            It 'should return a datetime' {
                $result | Should -BeOfType [datetime]
            }

            It 'should return the expiry date and time' {
                $result | Should -Be ([datetime]::new(2030, 12, 31, 14, 30, 0))
            }
        }

        Context 'When the current culture uses a different time separator' {
            BeforeAll {
                $originalCulture = [cultureinfo]::CurrentCulture
                $culture = [cultureinfo]::new('en-US')
                $culture.DateTimeFormat.TimeSeparator = '.'
                [cultureinfo]::CurrentCulture = $culture
                $expiryParams = @{
                    Description = 'Temporary rule created by testuser, expiry@2030-12-31 14:30'
                    RuleName    = 'Allow_Test_Temp'
                }
                $result = ConvertFrom-WindowsFirewallExpiryDescription @expiryParams
            }

            AfterAll {
                [cultureinfo]::CurrentCulture = $originalCulture
            }

            It 'should still parse the expiry date and time' {
                $result | Should -Be ([datetime]::new(2030, 12, 31, 14, 30, 0))
            }
        }

        Context 'When the description is <Case>' -ForEach @(
            @{Case = 'missing the expiry marker'; Description = 'A rule with no expiry date in the description'}
            @{Case = 'followed by more text'; Description = 'expiry@2030-12-31 14:30 extended'}
            @{Case = 'an invalid date'; Description = 'expiry@2030-13-45 14:30'}
            @{Case = 'empty'; Description = ''}
            @{Case = 'null'; Description = $null}
        ) {
            It 'should throw naming the rule' {
                {ConvertFrom-WindowsFirewallExpiryDescription -Description $Description -RuleName 'Some_Rule'} |
                    Should -Throw -ExpectedMessage '*Some_Rule*'
            }
        }
    }
}
