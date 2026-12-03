#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)[/\\]Tests\b.*', '$1/$1.psd1'
    $moduleName   = $manifestPath -replace '.*[/\\]|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'Disable-FirewallRule' {
        BeforeAll {
            $script:resultList = [System.Collections.Generic.List[pscustomobject]]::new()

            $script:enabledRule = [pscustomobject]@{
                InstanceId = 'rule-enabled-123'
                Name       = 'Allow_RDP'
                Enabled    = 'True'
            }
            $script:disabledRule = [pscustomobject]@{
                InstanceId = 'rule-disabled-456'
                Name       = 'Allow_HTTP'
                Enabled    = 'False'
            }

            Mock Disable-NetFirewallRule {}
        }

        BeforeEach {
            $script:resultList.Clear()
        }

        Context 'When the rule is already disabled' {
            It 'records NoChange without calling Disable-NetFirewallRule' {
                Disable-FirewallRule -InstanceId 'rule-disabled-456' `
                    -AllInboundRules  @($script:disabledRule) `
                    -AllOutboundRules @() `
                    -ResultList       $script:resultList

                $script:resultList[0].Action            | Should -Be 'NoChange'
                $script:resultList[0].AlreadyConfigured | Should -BeTrue
                Should -Invoke Disable-NetFirewallRule -Times 0
            }
        }

        Context 'When the rule is enabled and Test mode is on' {
            It 'records a Disable action with Configured = false' {
                Disable-FirewallRule -InstanceId 'rule-enabled-123' `
                    -AllInboundRules  @($script:enabledRule) `
                    -AllOutboundRules @() `
                    -Test `
                    -ResultList       $script:resultList

                $script:resultList[0].Action    | Should -Be 'Disable'
                $script:resultList[0].Configured | Should -BeFalse
            }

            It 'does not call Disable-NetFirewallRule' {
                Disable-FirewallRule -InstanceId 'rule-enabled-123' `
                    -AllInboundRules  @($script:enabledRule) `
                    -AllOutboundRules @() `
                    -Test `
                    -ResultList       $script:resultList

                Should -Invoke Disable-NetFirewallRule -Times 0
            }
        }

        Context 'When the rule is enabled and Test mode is off' {
            It 'calls Disable-NetFirewallRule with the InstanceId' {
                Disable-FirewallRule -InstanceId 'rule-enabled-123' `
                    -AllInboundRules  @($script:enabledRule) `
                    -AllOutboundRules @() `
                    -ResultList       $script:resultList `
                    -Confirm:$false

                Should -Invoke Disable-NetFirewallRule -Times 1 `
                    -ParameterFilter { $ID -eq 'rule-enabled-123' }
            }

            It 'records Disable with Configured = true' {
                Disable-FirewallRule -InstanceId 'rule-enabled-123' `
                    -AllInboundRules  @($script:enabledRule) `
                    -AllOutboundRules @() `
                    -ResultList       $script:resultList `
                    -Confirm:$false

                $script:resultList[0].Action    | Should -Be 'Disable'
                $script:resultList[0].Configured | Should -BeTrue
            }
        }

        Context 'When Disable-NetFirewallRule fails' {
            BeforeAll {
                Mock Disable-NetFirewallRule {Write-Error -Message 'Access is denied'}
            }

            It 'records an Error rather than a successful Disable' {
                $disableSplat = @{
                    InstanceId       = 'rule-enabled-123'
                    AllInboundRules  = @($script:enabledRule)
                    AllOutboundRules = @()
                    ResultList       = $script:resultList
                    Confirm          = $false
                }
                Disable-FirewallRule @disableSplat

                $script:resultList.Action | Should -Be 'Error'
            }
        }

        Context 'When the rule is in the outbound list' {
            It 'finds the rule in AllOutboundRules and processes it' {
                Disable-FirewallRule -InstanceId 'rule-enabled-123' `
                    -AllInboundRules  @() `
                    -AllOutboundRules @($script:enabledRule) `
                    -Test `
                    -ResultList       $script:resultList

                $script:resultList[0].Action | Should -Be 'Disable'
            }
        }
    }
}
