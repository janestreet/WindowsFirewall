#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

[Diagnostics.CodeAnalysis.SuppressMessageAttribute(
    'PSUseDeclaredVarsMoreThanAssignments', '',
    Justification = 'Pester variables assigned in BeforeAll are used by It blocks and mocks at runtime')]
param ()

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)[/\\]Tests\b.*', '$1/$1.psd1'
    $moduleName = $manifestPath -replace '.*[/\\]|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'Test-DynamicKeywordAddressSupport' {
        Context 'When the dynamic keyword address cmdlets are available' {
            BeforeAll {
                Mock Get-Command {
                    [pscustomobject]@{Name = 'Get-NetFirewallDynamicKeywordAddress'}
                } -ParameterFilter {$Name -eq 'Get-NetFirewallDynamicKeywordAddress'}

                $result = Test-DynamicKeywordAddressSupport
            }

            It 'should return $true' {
                $result | Should -BeTrue
            }

            It 'should return a boolean' {
                $result | Should -BeOfType 'bool'
            }

            It 'should look for the Get-NetFirewallDynamicKeywordAddress cmdlet' {
                Should -Invoke Get-Command -Exactly -Scope Context -ParameterFilter {
                    $Name -eq 'Get-NetFirewallDynamicKeywordAddress'
                }
            }
        }

        Context 'When the dynamic keyword address cmdlets are not available' {
            BeforeAll {
                Mock Get-Command {$null} -ParameterFilter {$Name -eq 'Get-NetFirewallDynamicKeywordAddress'}

                $result = Test-DynamicKeywordAddressSupport
            }

            It 'should return $false' {
                $result | Should -BeFalse
            }

            It 'should return a boolean' {
                $result | Should -BeOfType 'bool'
            }
        }
    }
}
