#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)[/\\]Tests\b.*', '$1/$1.psd1'
    $moduleName   = $manifestPath -replace '.*[/\\]|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'Remove-FirewallRule' {
        BeforeAll {
            $script:resultList = [System.Collections.Generic.List[pscustomobject]]::new()
            Mock Remove-NetFirewallRule {}
        }

        BeforeEach {
            $script:resultList.Clear()
        }

        Context 'When the rule does not exist' {
            BeforeAll {
                Mock Get-NetFirewallRule { $null }
            }

            It 'records NoChange' {
                Remove-FirewallRule -Name 'Nonexistent_Rule' -ResultList $script:resultList
                $script:resultList[0].Action | Should -Be 'NoChange'
            }

            It 'does not call Remove-NetFirewallRule' {
                Remove-FirewallRule -Name 'Nonexistent_Rule' -ResultList $script:resultList
                Should -Invoke Remove-NetFirewallRule -Times 0
            }
        }

        Context 'When the rule exists and Test mode is on' {
            BeforeAll {
                # Remove-NetFirewallRule's only pipeline binding is -InputObject <CimInstance[]> by
                # value.  A plain pscustomobject cannot bind to it regardless of its properties.
                # Return a real CimInstance so the proxy resolves the correct parameter set when
                # the production code does "$rule | Remove-NetFirewallRule".
                Mock Get-NetFirewallRule {
                    [Microsoft.Management.Infrastructure.CimInstance]::new('MSFT_NetFirewallRule')
                }
            }

            It 'records Remove with Configured = false' {
                Remove-FirewallRule -Name 'Allow_Temp_Rule' -Test -ResultList $script:resultList
                $script:resultList[0].Action     | Should -Be 'Remove'
                $script:resultList[0].Configured | Should -BeFalse
            }

            It 'does not call Remove-NetFirewallRule' {
                Remove-FirewallRule -Name 'Allow_Temp_Rule' -Test -ResultList $script:resultList
                Should -Invoke Remove-NetFirewallRule -Times 0
            }
        }

        Context 'When the rule exists and Test mode is off' {
            BeforeAll {
                Mock Get-NetFirewallRule {
                    [Microsoft.Management.Infrastructure.CimInstance]::new('MSFT_NetFirewallRule')
                }
            }

            It 'calls Remove-NetFirewallRule' {
                Remove-FirewallRule -Name 'Allow_Temp_Rule' -ResultList $script:resultList -Confirm:$false
                Should -Invoke Remove-NetFirewallRule -Times 1
            }

            It 'records Remove with Configured = true' {
                Remove-FirewallRule -Name 'Allow_Temp_Rule' -ResultList $script:resultList -Confirm:$false
                $script:resultList[0].Action     | Should -Be 'Remove'
                $script:resultList[0].Configured | Should -BeTrue
            }
        }
    }
}
