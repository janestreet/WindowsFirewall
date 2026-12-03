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
    Describe 'Get-WindowsFirewallDynamicKeywordAddress' {
        BeforeAll {
            Mock Write-Warning {}
            Mock Get-NetFirewallDynamicKeywordAddress {
                [pscustomobject]@{
                    Id        = '{0cb44b78-a813-49de-8404-ce774763a6c4}'
                    Keyword   = '*.example.com'
                    Addresses = @()
                }
                [pscustomobject]@{
                    Id        = '{6252c77b-feb1-42be-ae8d-0669bff795c3}'
                    Keyword   = '*.example.org'
                    Addresses = @('192.0.2.10')
                }
                [pscustomobject]@{
                    Id        = '{aaaaaaaa-0000-4000-8000-000000000001}'
                    Keyword   = 'www.example.net'
                    Addresses = @()
                }
            }
            Mock Get-NetFirewallDynamicKeywordAddress {
                [pscustomobject]@{
                    Id        = '{0cb44b78-a813-49de-8404-ce774763a6c4}'
                    Keyword   = '*.example.com'
                    Addresses = @()
                }
            } -ParameterFilter {$Id}
        }

        Context 'When dynamic keyword addresses are not supported' {
            BeforeAll {
                Mock Test-DynamicKeywordAddressSupport {$false}
                $result = Get-WindowsFirewallDynamicKeywordAddress
            }

            It 'should return nothing' {
                $result | Should -BeNullOrEmpty
            }

            It 'should not call Get-NetFirewallDynamicKeywordAddress' {
                Should -Invoke Get-NetFirewallDynamicKeywordAddress -Times 0 -Scope Context
            }

            It 'should write a warning' {
                Should -Invoke Write-Warning -Exactly -Scope Context -ParameterFilter {
                    $Message -eq 'Dynamic keyword addresses are not supported on this OS version'
                }
            }
        }

        Context 'When called with no parameters' {
            BeforeAll {
                Mock Test-DynamicKeywordAddressSupport {$true}
                $result = Get-WindowsFirewallDynamicKeywordAddress
            }

            It 'should return every dynamic keyword address' {
                $result | Should -HaveCount 3
            }

            It 'should return the Id as a guid' {
                $result[0].Id | Should -BeOfType 'guid'
            }

            It 'should return the expected Id' {
                $result[0].Id | Should -Be ([guid]'0cb44b78-a813-49de-8404-ce774763a6c4')
            }

            It 'should return only the Id, Keyword and Addresses properties' {
                $result[0].PSObject.Properties.Name | Should -Be @('Id', 'Keyword', 'Addresses')
            }

            It 'should not write a warning' {
                Should -Invoke Write-Warning -Times 0 -Scope Context
            }
        }

        Context 'When called with an Id' {
            BeforeAll {
                Mock Test-DynamicKeywordAddressSupport {$true}
                $result = Get-WindowsFirewallDynamicKeywordAddress -Id '0cb44b78-a813-49de-8404-ce774763a6c4'
            }

            It 'should look up the Id in registry format' {
                Should -Invoke Get-NetFirewallDynamicKeywordAddress -Exactly -Scope Context -ParameterFilter {
                    $Id -eq '{0cb44b78-a813-49de-8404-ce774763a6c4}'
                }
            }

            It 'should return the matching dynamic keyword address' {
                $result.Keyword | Should -BeExactly '*.example.com'
            }
        }

        Context 'When an Id is passed through the pipeline' {
            BeforeAll {
                Mock Test-DynamicKeywordAddressSupport {$true}
                $result = [guid]'0cb44b78-a813-49de-8404-ce774763a6c4' | Get-WindowsFirewallDynamicKeywordAddress
            }

            It 'should return the matching dynamic keyword address' {
                $result.Keyword | Should -BeExactly '*.example.com'
            }
        }

        Context 'When called with keywords' {
            BeforeAll {
                Mock Test-DynamicKeywordAddressSupport {$true}
                $result = Get-WindowsFirewallDynamicKeywordAddress -Keyword '*.example.com', 'www.example.net'
            }

            It 'should return only the dynamic keyword addresses with matching keywords' {
                $result.Keyword | Should -Be @('*.example.com', 'www.example.net')
            }

            It 'should retrieve all dynamic keyword addresses once' {
                Should -Invoke Get-NetFirewallDynamicKeywordAddress -Exactly -Scope Context -ParameterFilter {
                    -not $Id
                }
            }
        }

        Context 'When keywords are passed through the pipeline by property name' {
            BeforeAll {
                Mock Test-DynamicKeywordAddressSupport {$true}
                $result = @(
                    [pscustomobject]@{Keyword = '*.example.com'}
                    [pscustomobject]@{Keyword = 'www.example.net'}
                ) | Get-WindowsFirewallDynamicKeywordAddress
            }

            It 'should return the dynamic keyword addresses with matching keywords' {
                $result.Keyword | Should -Be @('*.example.com', 'www.example.net')
            }

            It 'should retrieve all dynamic keyword addresses once' {
                Should -Invoke Get-NetFirewallDynamicKeywordAddress -Exactly -Scope Context -ParameterFilter {
                    -not $Id
                }
            }
        }

        Context 'When called with a keyword that does not exist' {
            BeforeAll {
                Mock Test-DynamicKeywordAddressSupport {$true}
                $result = Get-WindowsFirewallDynamicKeywordAddress -Keyword 'missing.example.com'
            }

            It 'should return nothing' {
                $result | Should -BeNullOrEmpty
            }
        }
    }
}
