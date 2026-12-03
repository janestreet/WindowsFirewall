#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)[/\\]Tests\b.*', '$1/$1.psd1'
    $moduleName   = $manifestPath -replace '.*[/\\]|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'Get-WindowsFirewallRuleExpiration' {
        BeforeAll {
            Mock Get-NetFirewallRule {
                [pscustomobject]@{
                    Name        = $Name
                    Description = 'Temporary rule created by testuser, expiry@2026-12-31 14:30'
                }
            }
        }

        It 'returns a DateTime object' {
            $result = Get-WindowsFirewallRuleExpiration -Name 'Allow_Test_Temp'
            $result | Should -BeOfType [datetime]
        }

        It 'parses the correct expiry date from the description' {
            $result = Get-WindowsFirewallRuleExpiration -Name 'Allow_Test_Temp'
            $result.Year   | Should -Be 2026
            $result.Month  | Should -Be 12
            $result.Day    | Should -Be 31
            $result.Hour   | Should -Be 14
            $result.Minute | Should -Be 30
        }

        It 'accepts pipeline input' {
            $result = 'Allow_Test_Temp' | Get-WindowsFirewallRuleExpiration
            $result | Should -BeOfType [datetime]
        }

        Context 'When the description has no expiry marker' {
            BeforeAll {
                Mock Get-NetFirewallRule {
                    [pscustomobject]@{
                        Name        = $Name
                        Description = 'A rule with no expiry date in the description'
                    }
                }
            }

            It 'throws an error' {
                { Get-WindowsFirewallRuleExpiration -Name 'Some_Rule' } | Should -Throw
            }
        }

        Context 'When the description is empty' {
            BeforeAll {
                Mock Get-NetFirewallRule {
                    [pscustomobject]@{ Name = $Name; Description = '' }
                }
            }

            It 'throws an error' {
                { Get-WindowsFirewallRuleExpiration -Name 'Some_Rule' } | Should -Throw
            }
        }
    }
}
