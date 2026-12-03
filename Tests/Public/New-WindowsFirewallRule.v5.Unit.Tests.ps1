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
    Describe 'New-WindowsFirewallRule' {
        BeforeAll {
            $ruleData = @{
                Name          = 'Allow_SSH'
                DisplayName   = 'Allow SSH'
                Enabled       = 'True'
                Group         = 'TestGroup'
                Profile       = 'Domain'
                LocalAddress  = 'Any'
                LocalPort     = '22'
                RemoteAddress = 'Any'
                RemotePort    = 'Any'
                Protocol      = 'TCP'
                Action        = 'Allow'
                Direction     = 'Inbound'
            }
            $firewallRule = [WindowsFirewallRule]$ruleData

            $packageRuleData = $ruleData.Clone()
            $packageRuleData['Name'] = 'Allow_Contoso_App'
            $packageRuleData['Package'] = 'Contoso.App_abc123'
            $packageRule = [WindowsFirewallRule]$packageRuleData

            $dkaRuleData = @{
                Name                          = 'Allow_Example_Sites'
                Enabled                       = 'True'
                Profile                       = 'Any'
                LocalAddress                  = 'Any'
                LocalPort                     = 'Any'
                RemoteAddress                 = 'Any'
                RemotePort                    = '443'
                Protocol                      = 'TCP'
                Action                        = 'Allow'
                Direction                     = 'Outbound'
                RemoteDynamicKeywordAddresses = @(
                    @{Id = '0cb44b78-a813-49de-8404-ce774763a6c4'; Keyword = '*.example.com'}
                    @{Id = '6252c77b-feb1-42be-ae8d-0669bff795c3'; Keyword = '*.example.org'}
                )
            }
            $dkaRule = [WindowsFirewallRule]$dkaRuleData

            $csRuleData = @{
                Name                 = 'CS_Require_Auth'
                DisplayName          = 'Require Auth'
                Enabled              = 'True'
                Group                = 'IPsec'
                Profile              = 'Domain'
                LocalAddress         = 'Any'
                LocalPort            = 'Any'
                RemoteAddress        = 'Any'
                RemotePort           = 'Any'
                Protocol             = 'Any'
                InboundSecurity      = 'Require'
                OutboundSecurity     = 'Request'
                AuthenticationMethod = 'ComputerOnly'
            }
            $csRule = [ConnectionSecurityRule]$csRuleData

            Mock New-NetFirewallRule {}
            Mock New-NetIPsecRule {}
            Mock Write-Warning {}
            Mock Test-DynamicKeywordAddressSupport {$true}
            Mock Get-WindowsFirewallRule {}
        }

        Context 'When a firewall rule does not already exist' {
            BeforeAll {
                New-WindowsFirewallRule -FirewallRule $firewallRule -Confirm:$false
            }

            It 'should call New-NetFirewallRule' {
                Should -Invoke New-NetFirewallRule -Exactly -Scope Context
            }

            It 'should pass the rule name' {
                Should -Invoke New-NetFirewallRule -Exactly -Scope Context -ParameterFilter {
                    $Name -eq 'Allow_SSH'
                }
            }

            It 'should pass the protocol as a number' {
                Should -Invoke New-NetFirewallRule -Exactly -Scope Context -ParameterFilter {
                    $Protocol -eq '6'
                }
            }

            It 'should not write a warning' {
                Should -Invoke Write-Warning -Times 0 -Scope Context
            }
        }

        Context 'When a connection security rule does not already exist' {
            BeforeAll {
                New-WindowsFirewallRule -ConnectionSecurityRule $csRule -Confirm:$false
            }

            It 'should call New-NetIPsecRule' {
                Should -Invoke New-NetIPsecRule -Exactly -Scope Context
            }

            It 'should not call New-NetFirewallRule' {
                Should -Invoke New-NetFirewallRule -Times 0 -Scope Context
            }
        }

        Context 'When the rule already exists' {
            BeforeAll {
                Mock Get-WindowsFirewallRule {
                    [pscustomobject]@{Name = 'Allow_SSH'; Enabled = 'True'}
                }
                New-WindowsFirewallRule -FirewallRule $firewallRule -Confirm:$false
            }

            It 'should not call New-NetFirewallRule' {
                Should -Invoke New-NetFirewallRule -Times 0 -Scope Context
            }

            It 'should write a warning' {
                Should -Invoke Write-Warning -Exactly -Scope Context -ParameterFilter {
                    $Message -like '*Allow_SSH already exists*'
                }
            }
        }

        Context 'When -WhatIf is specified' {
            BeforeAll {
                New-WindowsFirewallRule -FirewallRule $firewallRule -WhatIf
            }

            It 'should not call New-NetFirewallRule' {
                Should -Invoke New-NetFirewallRule -Times 0 -Scope Context
            }
        }

        Context 'When a firewall rule is passed through the pipeline' {
            BeforeAll {
                $firewallRule | New-WindowsFirewallRule -Confirm:$false
            }

            It 'should call New-NetFirewallRule' {
                Should -Invoke New-NetFirewallRule -Exactly -Scope Context
            }
        }

        Context 'When the rule applies to a package' {
            BeforeAll {
                New-WindowsFirewallRule -FirewallRule $packageRule -Confirm:$false
            }

            It 'should pass the package to New-NetFirewallRule' {
                Should -Invoke New-NetFirewallRule -Exactly -Scope Context -ParameterFilter {
                    $Package -eq 'Contoso.App_abc123'
                }
            }
        }

        Context 'When the rule does not reference dynamic keyword addresses' {
            BeforeAll {
                Mock Get-NetFirewallDynamicKeywordAddress {}
                New-WindowsFirewallRule -FirewallRule $firewallRule -Confirm:$false
            }

            It 'should not look up dynamic keyword addresses' {
                Should -Invoke Get-NetFirewallDynamicKeywordAddress -Times 0 -Scope Context
            }

            It 'should not pass RemoteDynamicKeywordAddresses' {
                Should -Invoke New-NetFirewallRule -Exactly -Scope Context -ParameterFilter {
                    -not $RemoteDynamicKeywordAddresses
                }
            }
        }

        Context 'When the rule references dynamic keyword addresses that exist' {
            BeforeAll {
                Mock Get-NetFirewallDynamicKeywordAddress {
                    [pscustomobject]@{Id = $Id; Keyword = '*.example.com'}
                }
                New-WindowsFirewallRule -FirewallRule $dkaRule -Confirm:$false
            }

            It 'should create the rule' {
                Should -Invoke New-NetFirewallRule -Exactly -Scope Context
            }

            It 'should pass the dynamic keyword address Ids in registry format' {
                $expectedIds = '{0cb44b78-a813-49de-8404-ce774763a6c4},{6252c77b-feb1-42be-ae8d-0669bff795c3}'
                Should -Invoke New-NetFirewallRule -Exactly -Scope Context -ParameterFilter {
                    ($RemoteDynamicKeywordAddresses -join ',') -eq $expectedIds
                }
            }

            It 'should not write a warning' {
                Should -Invoke Write-Warning -Times 0 -Scope Context
            }
        }

        Context 'When the rule references a dynamic keyword address that does not exist' {
            BeforeAll {
                Mock Get-NetFirewallDynamicKeywordAddress {
                    [pscustomobject]@{Id = $Id; Keyword = '*.example.com'}
                }
                Mock Get-NetFirewallDynamicKeywordAddress {} -ParameterFilter {
                    $Id -eq '{6252c77b-feb1-42be-ae8d-0669bff795c3}'
                }
            }

            It 'should throw naming the rule and the missing dynamic keyword address' {
                $expectedMessage = ('Cannot create Allow_Example_Sites since dynamic keyword address(es) ' +
                    '{6252c77b-feb1-42be-ae8d-0669bff795c3} have not been created')
                {New-WindowsFirewallRule -FirewallRule $dkaRule -Confirm:$false} |
                    Should -Throw -ExpectedMessage $expectedMessage
            }

            It 'should not create the rule' {
                Should -Invoke New-NetFirewallRule -Times 0 -Scope Context
            }
        }

        Context 'When the rule references dynamic keyword addresses on an unsupported OS' {
            BeforeAll {
                Mock Test-DynamicKeywordAddressSupport {$false}
                Mock Get-NetFirewallDynamicKeywordAddress {}
                New-WindowsFirewallRule -FirewallRule $dkaRule -Confirm:$false
            }

            It 'should not create the rule' {
                Should -Invoke New-NetFirewallRule -Times 0 -Scope Context
            }

            It 'should not look up dynamic keyword addresses' {
                Should -Invoke Get-NetFirewallDynamicKeywordAddress -Times 0 -Scope Context
            }

            It 'should write a warning' {
                Should -Invoke Write-Warning -Exactly -Scope Context -ParameterFilter {
                    $Message -like '*dynamic keyword addresses are not supported on this OS version*'
                }
            }
        }

        Context 'When the rule does not reference dynamic keyword addresses on an unsupported OS' {
            BeforeAll {
                Mock Test-DynamicKeywordAddressSupport {$false}
                New-WindowsFirewallRule -FirewallRule $firewallRule -Confirm:$false
            }

            It 'should create the rule' {
                Should -Invoke New-NetFirewallRule -Exactly -Scope Context
            }
        }
    }
}
