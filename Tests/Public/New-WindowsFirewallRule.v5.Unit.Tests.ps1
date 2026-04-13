#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)\\Tests\b.*', '$1\$1.psd1'
    $moduleName   = $manifestPath -replace '.*\\|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'New-WindowsFirewallRule' {
        BeforeAll {
            $script:ruleData = [pscustomobject]@{
                Name          = 'Allow_SSH'
                DisplayName   = 'Allow SSH'
                Description   = ''
                Enabled       = 'True'
                Group         = 'TestGroup'
                Profile       = 'Domain'
                LocalAddress  = 'Any'
                LocalPort     = '22'
                RemoteAddress = 'Any'
                RemotePort    = 'Any'
                Protocol      = 'TCP'
                PolicyAppId   = $null
                Action        = 'Allow'
                Direction     = 'Inbound'
                Service       = $null
                Program       = $null
                ICMPType      = $null
            }
            $script:firewallRule = [WindowsFirewallRule]$script:ruleData

            $script:csRuleData = [pscustomobject]@{
                Name             = 'CS_Require_Auth'
                DisplayName      = 'Require Auth'
                Description      = ''
                Enabled          = 'True'
                Group            = 'IPsec'
                Profile          = 'Domain'
                LocalAddress     = 'Any'
                LocalPort        = 'Any'
                RemoteAddress    = 'Any'
                RemotePort       = 'Any'
                Protocol         = 'Any'
                PolicyAppId      = $null
                InboundSecurity  = 'Require'
                OutboundSecurity = 'Request'
                AuthenticationMethod = 'ComputerOnly'
                Phase1AuthSet    = $null
                Phase2AuthSet    = $null
            }
            $script:csRule = [ConnectionSecurityRule]$script:csRuleData

            Mock New-NetFirewallRule {}
            Mock New-NetIPsecRule    {}
            Mock Write-Warning       {}
        }

        Context 'When the rule does not already exist' {
            BeforeAll {
                Mock Get-WindowsFirewallRule { $null }
            }

            It 'calls New-NetFirewallRule for a FirewallRule' {
                New-WindowsFirewallRule -FirewallRule $script:firewallRule -Confirm:$false
                Should -Invoke New-NetFirewallRule -Times 1
            }

            It 'calls New-NetIPsecRule for a ConnectionSecurityRule' {
                New-WindowsFirewallRule -ConnectionSecurityRule $script:csRule -Confirm:$false
                Should -Invoke New-NetIPsecRule -Times 1
            }

            It 'does not emit a warning' {
                New-WindowsFirewallRule -FirewallRule $script:firewallRule -Confirm:$false
                Should -Invoke Write-Warning -Times 0
            }
        }

        Context 'When the rule already exists' {
            BeforeAll {
                Mock Get-WindowsFirewallRule {
                    [pscustomobject]@{ Name = 'Allow_SSH'; Enabled = 'True' }
                }
            }

            It 'does not call New-NetFirewallRule' {
                New-WindowsFirewallRule -FirewallRule $script:firewallRule -Confirm:$false
                Should -Invoke New-NetFirewallRule -Times 0
            }

            It 'emits a warning' {
                New-WindowsFirewallRule -FirewallRule $script:firewallRule -Confirm:$false
                Should -Invoke Write-Warning -Times 1
            }
        }

        Context 'WhatIf support' {
            BeforeAll {
                Mock Get-WindowsFirewallRule { $null }
            }

            It 'does not call New-NetFirewallRule when -WhatIf is specified' {
                New-WindowsFirewallRule -FirewallRule $script:firewallRule -WhatIf
                Should -Invoke New-NetFirewallRule -Times 0
            }
        }

        Context 'Pipeline input' {
            BeforeAll {
                Mock Get-WindowsFirewallRule { $null }
            }

            It 'accepts a FirewallRule object via the pipeline' {
                $script:firewallRule | New-WindowsFirewallRule -Confirm:$false
                Should -Invoke New-NetFirewallRule -Times 1
            }
        }
    }
}
