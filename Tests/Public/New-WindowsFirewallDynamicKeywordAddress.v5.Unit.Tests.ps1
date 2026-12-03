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
    Describe 'New-WindowsFirewallDynamicKeywordAddress' {
        BeforeAll {
            $exampleComDka = [DynamicKeywordAddress]@{
                Id      = '0cb44b78-a813-49de-8404-ce774763a6c4'
                Keyword = '*.example.com'
            }
            $exampleOrgDka = [DynamicKeywordAddress]@{
                Id      = '6252c77b-feb1-42be-ae8d-0669bff795c3'
                Keyword = '*.example.org'
            }

            Mock New-NetFirewallDynamicKeywordAddress {}
            Mock Write-Warning {}
        }

        Context 'When the dynamic keyword address does not exist' {
            BeforeAll {
                Mock Get-NetFirewallDynamicKeywordAddress {}
                New-WindowsFirewallDynamicKeywordAddress -DynamicKeywordAddress $exampleComDka -Confirm:$false
            }

            It 'should check for the Id in registry format' {
                Should -Invoke Get-NetFirewallDynamicKeywordAddress -Exactly -Scope Context -ParameterFilter {
                    $Id -eq '{0cb44b78-a813-49de-8404-ce774763a6c4}'
                }
            }

            It 'should create it with the Id in registry format' {
                Should -Invoke New-NetFirewallDynamicKeywordAddress -Exactly -Scope Context -ParameterFilter {
                    $Id -eq '{0cb44b78-a813-49de-8404-ce774763a6c4}'
                }
            }

            It 'should create it with the keyword' {
                Should -Invoke New-NetFirewallDynamicKeywordAddress -Exactly -Scope Context -ParameterFilter {
                    $Keyword -eq '*.example.com'
                }
            }

            It 'should make a failure to create it terminating' {
                Should -Invoke New-NetFirewallDynamicKeywordAddress -Exactly -Scope Context -ParameterFilter {
                    $ErrorAction -eq 'Stop'
                }
            }

            It 'should create it with AutoResolve enabled' {
                Should -Invoke New-NetFirewallDynamicKeywordAddress -Exactly -Scope Context -ParameterFilter {
                    $AutoResolve -eq $true
                }
            }

            It 'should not write a warning' {
                Should -Invoke Write-Warning -Times 0 -Scope Context
            }
        }

        Context 'When the dynamic keyword address already exists' {
            BeforeAll {
                Mock Get-NetFirewallDynamicKeywordAddress {
                    [pscustomobject]@{
                        Id      = '{0cb44b78-a813-49de-8404-ce774763a6c4}'
                        Keyword = '*.example.com'
                    }
                }
                New-WindowsFirewallDynamicKeywordAddress -DynamicKeywordAddress $exampleComDka -Confirm:$false
            }

            It 'should not create it' {
                Should -Invoke New-NetFirewallDynamicKeywordAddress -Times 0 -Scope Context
            }

            It 'should write a warning' {
                Should -Invoke Write-Warning -Exactly -Scope Context -ParameterFilter {
                    $Message -like '*0cb44b78-a813-49de-8404-ce774763a6c4 already exists*'
                }
            }
        }

        Context 'When multiple dynamic keyword addresses are passed' {
            BeforeAll {
                Mock Get-NetFirewallDynamicKeywordAddress {}
                $newDkaSplat = @{
                    DynamicKeywordAddress = $exampleComDka, $exampleOrgDka
                    Confirm               = $false
                }
                New-WindowsFirewallDynamicKeywordAddress @newDkaSplat
            }

            It 'should create every dynamic keyword address' {
                Should -Invoke New-NetFirewallDynamicKeywordAddress -Times 2 -Exactly -Scope Context
            }
        }

        Context 'When dynamic keyword addresses are passed through the pipeline' {
            BeforeAll {
                Mock Get-NetFirewallDynamicKeywordAddress {}
                $exampleComDka, $exampleOrgDka | New-WindowsFirewallDynamicKeywordAddress -Confirm:$false
            }

            It 'should create every dynamic keyword address' {
                Should -Invoke New-NetFirewallDynamicKeywordAddress -Times 2 -Exactly -Scope Context
            }
        }

        Context 'When a hashtable definition is passed' {
            BeforeAll {
                Mock Get-NetFirewallDynamicKeywordAddress {}
                $dkaDefinition = @{
                    Id      = '6252c77b-feb1-42be-ae8d-0669bff795c3'
                    Keyword = '*.example.org'
                }
                $newDkaSplat = @{
                    DynamicKeywordAddress = $dkaDefinition
                    Confirm               = $false
                }
                New-WindowsFirewallDynamicKeywordAddress @newDkaSplat
            }

            It 'should convert it and create the dynamic keyword address' {
                Should -Invoke New-NetFirewallDynamicKeywordAddress -Exactly -Scope Context -ParameterFilter {
                    $Id -eq '{6252c77b-feb1-42be-ae8d-0669bff795c3}' -and $Keyword -eq '*.example.org'
                }
            }
        }

        Context 'When the definition has an invalid Id' {
            It 'should throw' {
                $invalidDka = @{Id = 'not-a-valid-guid'; Keyword = '*.example.com'}
                {New-WindowsFirewallDynamicKeywordAddress -DynamicKeywordAddress $invalidDka -Confirm:$false} |
                    Should -Throw
            }
        }

        Context 'When -WhatIf is specified' {
            BeforeAll {
                Mock Get-NetFirewallDynamicKeywordAddress {}
                New-WindowsFirewallDynamicKeywordAddress -DynamicKeywordAddress $exampleComDka -WhatIf
            }

            It 'should not create the dynamic keyword address' {
                Should -Invoke New-NetFirewallDynamicKeywordAddress -Times 0 -Scope Context
            }
        }
    }
}
