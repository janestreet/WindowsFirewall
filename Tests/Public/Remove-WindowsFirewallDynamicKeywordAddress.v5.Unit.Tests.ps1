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
    Describe 'Remove-WindowsFirewallDynamicKeywordAddress' {
        BeforeAll {
            $testId = [guid]'0cb44b78-a813-49de-8404-ce774763a6c4'

            Mock Remove-NetFirewallDynamicKeywordAddress {}
            Mock Write-Warning {}
            Mock Get-WindowsFirewallDynamicKeywordAddress {
                [pscustomobject]@{
                    Id        = [guid]'0cb44b78-a813-49de-8404-ce774763a6c4'
                    Keyword   = '*.example.com'
                    Addresses = @()
                }
            }
            Mock Get-NetFirewallRule {}
        }

        Context 'When the dynamic keyword address does not exist' {
            BeforeAll {
                Mock Get-WindowsFirewallDynamicKeywordAddress {}
                Remove-WindowsFirewallDynamicKeywordAddress -Id $testId -Confirm:$false
            }

            It 'should not remove anything' {
                Should -Invoke Remove-NetFirewallDynamicKeywordAddress -Times 0 -Scope Context
            }

            It 'should not look up firewall rules' {
                Should -Invoke Get-NetFirewallRule -Times 0 -Scope Context
            }

            It 'should write a warning' {
                Should -Invoke Write-Warning -Exactly -Scope Context -ParameterFilter {
                    $Message -eq "Dynamic keyword address $testId does not exist"
                }
            }
        }

        Context 'When the dynamic keyword address is not used by any rule' {
            BeforeAll {
                Remove-WindowsFirewallDynamicKeywordAddress -Id $testId -Confirm:$false
            }

            It 'should check enabled firewall rules for references' {
                Should -Invoke Get-NetFirewallRule -Exactly -Scope Context -ParameterFilter {$Enabled -eq 'True'}
            }

            It 'should remove the dynamic keyword address using the Id in registry format' {
                Should -Invoke Remove-NetFirewallDynamicKeywordAddress -Exactly -Scope Context -ParameterFilter {
                    $Id -eq '{0cb44b78-a813-49de-8404-ce774763a6c4}'
                }
            }

            It 'should make a failure to remove it terminating' {
                Should -Invoke Remove-NetFirewallDynamicKeywordAddress -Exactly -Scope Context -ParameterFilter {
                    $ErrorAction -eq 'Stop'
                }
            }
        }

        Context 'When enabled rules only reference other dynamic keyword addresses' {
            BeforeAll {
                Mock Get-NetFirewallRule {
                    [pscustomobject]@{
                        Name                          = 'Allow_Other_Site'
                        RemoteDynamicKeywordAddresses = @('{6252c77b-feb1-42be-ae8d-0669bff795c3}')
                    }
                }
                Remove-WindowsFirewallDynamicKeywordAddress -Id $testId -Confirm:$false
            }

            It 'should remove the dynamic keyword address' {
                Should -Invoke Remove-NetFirewallDynamicKeywordAddress -Exactly -Scope Context
            }
        }

        Context 'When the dynamic keyword address is used by enabled rules' {
            BeforeAll {
                Mock Get-NetFirewallRule {
                    [pscustomobject]@{
                        Name                          = 'Allow_Site_B'
                        RemoteDynamicKeywordAddresses = @('{0cb44b78-a813-49de-8404-ce774763a6c4}')
                    }
                    [pscustomobject]@{
                        Name                          = 'Allow_Site_A'
                        RemoteDynamicKeywordAddresses = @(
                            '{6252c77b-feb1-42be-ae8d-0669bff795c3}'
                            '{0cb44b78-a813-49de-8404-ce774763a6c4}'
                        )
                    }
                }
            }

            It 'should throw naming the rules that use it' {
                $expectedMessage = ("Cannot remove dynamic keyword address $testId because it is in use by the " +
                    'following firewall rule(s): Allow_Site_A, Allow_Site_B')
                {Remove-WindowsFirewallDynamicKeywordAddress -Id $testId -Confirm:$false} |
                    Should -Throw -ExpectedMessage $expectedMessage
            }

            It 'should not remove the dynamic keyword address' {
                {Remove-WindowsFirewallDynamicKeywordAddress -Id $testId -Confirm:$false} | Should -Throw
                Should -Invoke Remove-NetFirewallDynamicKeywordAddress -Times 0 -Scope It
            }
        }

        Context 'When the dynamic keyword address is used by enabled rules and -WhatIf is specified' {
            BeforeAll {
                Mock Get-NetFirewallRule {
                    [pscustomobject]@{
                        Name                          = 'Allow_Site_A'
                        RemoteDynamicKeywordAddresses = @('{0cb44b78-a813-49de-8404-ce774763a6c4}')
                    }
                }
                Remove-WindowsFirewallDynamicKeywordAddress -Id $testId -WhatIf
            }

            It 'should write a warning instead of throwing' {
                Should -Invoke Write-Warning -Exactly -Scope Context -ParameterFilter {
                    $Message -like 'Cannot remove dynamic keyword address*rerun with -Force to override*'
                }
            }

            It 'should not remove the dynamic keyword address' {
                Should -Invoke Remove-NetFirewallDynamicKeywordAddress -Times 0 -Scope Context
            }
        }

        Context 'When the dynamic keyword address is used by enabled rules and -Force is specified' {
            BeforeAll {
                Mock Get-NetFirewallRule {
                    [pscustomobject]@{
                        Name                          = 'Allow_Site_A'
                        RemoteDynamicKeywordAddresses = @('{0cb44b78-a813-49de-8404-ce774763a6c4}')
                    }
                }
                Remove-WindowsFirewallDynamicKeywordAddress -Id $testId -Force -Confirm:$false
            }

            It 'should not check firewall rules for references' {
                Should -Invoke Get-NetFirewallRule -Times 0 -Scope Context
            }

            It 'should remove the dynamic keyword address' {
                Should -Invoke Remove-NetFirewallDynamicKeywordAddress -Exactly -Scope Context -ParameterFilter {
                    $Id -eq '{0cb44b78-a813-49de-8404-ce774763a6c4}'
                }
            }
        }

        Context 'When -WhatIf is specified and the dynamic keyword address is not used' {
            BeforeAll {
                Remove-WindowsFirewallDynamicKeywordAddress -Id $testId -WhatIf
            }

            It 'should not remove the dynamic keyword address' {
                Should -Invoke Remove-NetFirewallDynamicKeywordAddress -Times 0 -Scope Context
            }
        }

        Context 'When the Id is passed through the pipeline by property name' {
            BeforeAll {
                [pscustomobject]@{Id = $testId} | Remove-WindowsFirewallDynamicKeywordAddress -Confirm:$false
            }

            It 'should remove the dynamic keyword address' {
                Should -Invoke Remove-NetFirewallDynamicKeywordAddress -Exactly -Scope Context
            }
        }

        Context 'When the Id is passed in registry format' {
            BeforeAll {
                $removeDkaSplat = @{
                    Id      = '{0cb44b78-a813-49de-8404-ce774763a6c4}'
                    Confirm = $false
                }
                Remove-WindowsFirewallDynamicKeywordAddress @removeDkaSplat
            }

            It 'should remove the dynamic keyword address' {
                Should -Invoke Remove-NetFirewallDynamicKeywordAddress -Exactly -Scope Context
            }
        }
    }
}
