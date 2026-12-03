#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)[/\\]Tests\b.*', '$1/$1.psd1'
    $moduleName   = $manifestPath -replace '.*[/\\]|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'Set-WindowsFirewallRule' {
        BeforeAll {
            $script:dkaOne = [DynamicKeywordAddress]@{
                Id      = '2f6d3b9e-0c4a-4d8e-9a51-7b3e6c1f0a24'
                Keyword = 'one.example.com'
            }
            $script:dkaStale = [pscustomobject]@{
                Id      = [guid]'8a1c5e72-4b9d-4f03-b6e8-d29f7a4c3e15'
                Keyword = 'stale.example.com'
            }

            $script:ruleData = [pscustomobject]@{
                Name          = 'Allow_HTTPS'
                Description   = ''
                Enabled       = 'True'
                Group         = 'WebTraffic'
                Profile       = 'Domain'
                LocalAddress  = 'Any'
                LocalPort     = '443'
                RemoteAddress = 'Any'
                RemotePort    = 'Any'
                Protocol      = 'TCP'
                Action        = 'Allow'
                Direction     = 'Inbound'
            }
            $script:dkaRuleData = [pscustomobject]@{
                Name                          = 'Allow_Example_HTTPS'
                Description                   = ''
                Enabled                       = 'True'
                Group                         = 'WebTraffic'
                Profile                       = 'Any'
                LocalAddress                  = 'Any'
                LocalPort                     = 'Any'
                RemoteAddress                 = 'Any'
                RemotePort                    = '443'
                Protocol                      = 'TCP'
                Action                        = 'Allow'
                Direction                     = 'Outbound'
                RemoteDynamicKeywordAddresses = @($script:dkaOne)
            }

            $script:unexpectedRule = [pscustomobject]@{
                Name       = 'Allow_Unexpected'
                InstanceID = 'Allow_Unexpected'
                Group      = 'Other'
                Enabled    = 'True'
                Direction  = 'Inbound'
            }
            $script:tempRule = [pscustomobject]@{
                Name          = 'Allow_Example_Temp'
                InstanceID    = 'Allow_Example_Temp'
                Description   = 'Temporary rule created by testuser, expiry@2030-01-01 00:00'
                Group         = 'TemporaryRules'
                Enabled       = 'True'
                Profile       = 'Any'
                LocalAddress  = 'Any'
                LocalPort     = '445'
                RemoteAddress = '192.0.2.10'
                RemotePort    = 'Any'
                Protocol      = 'TCP'
                Action        = 'Allow'
                Direction     = 'Inbound'
            }
        }

        BeforeEach {
            Mock Test-Administrator                       { $true }
            Mock Test-Path                                { $true }
            Mock Test-DynamicKeywordAddressSupport        { $true }
            Mock Get-FirewallRuleDefinition {
                [WindowsFirewallRule]$script:ruleData
                [WindowsFirewallRule]$script:dkaRuleData
            }
            Mock Get-WindowsFirewallRule                  { $script:unexpectedRule }
            Mock Get-WindowsFirewallDynamicKeywordAddress { $script:dkaStale }
            Mock Get-NetFirewallRule                      { @() }
            Mock Set-FirewallRule                         {}
            Mock Set-FirewallDynamicKeywordAddress        {}
            Mock Remove-FirewallDynamicKeywordAddress     {}
            Mock Disable-FirewallRule                     {}
            Mock Remove-FirewallRule                      {}
            Mock Write-FirewallConfigResults              {}
        }

        Context 'Validation' {
            It 'throws when the caller is not an administrator' {
                Mock Test-Administrator { $false }
                { Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json' } |
                    Should -Throw -ExpectedMessage 'This function must be run as Administrator'
            }

            It 'throws when a rule file does not exist' {
                Mock Test-Path { $false }
                { Set-WindowsFirewallRule -RuleFile 'C:\Rules\Missing.json' } |
                    Should -Throw -ExpectedMessage '*C:\Rules\Missing.json*'
            }

            It 'throws when a dynamic keyword address file does not exist' {
                Mock Test-Path { $Path -ne 'C:\Rules\MissingDKAs.json' }
                $ruleSplat = @{
                    RuleFile                  = 'C:\Rules\BaselineRules.json'
                    DynamicKeywordAddressFile = 'C:\Rules\MissingDKAs.json'
                }
                { Set-WindowsFirewallRule @ruleSplat } | Should -Throw -ExpectedMessage '*MissingDKAs.json*'
            }

            It 'passes the rule and dynamic keyword address files to Get-FirewallRuleDefinition' {
                $ruleSplat = @{
                    RuleFile                  = 'C:\Rules\BaselineRules.json'
                    DynamicKeywordAddressFile = 'C:\Rules\DKAs.json'
                }
                Set-WindowsFirewallRule @ruleSplat
                Should -Invoke Get-FirewallRuleDefinition -Times 1 -ParameterFilter {
                    $RuleFile -eq 'C:\Rules\BaselineRules.json' -and
                    $DynamicKeywordAddressFile -eq 'C:\Rules\DKAs.json'
                }
            }
        }

        Context 'Applying rules' {
            It 'evaluates every expected rule' {
                Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json'
                Should -Invoke Set-FirewallRule -Times 2 -Exactly
            }

            It 'passes the prefetched current state of the rule to Set-FirewallRule' {
                Mock Get-WindowsFirewallRule {
                    $script:unexpectedRule
                    [pscustomobject]@{ Name = 'Allow_HTTPS'; InstanceID = 'Allow_HTTPS'; Enabled = 'True' }
                }
                Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json'
                Should -Invoke Set-FirewallRule -Times 1 -ParameterFilter {
                    $ExpectedRuleDef.Name -eq 'Allow_HTTPS' -and $CurrentRule.InstanceID -eq 'Allow_HTTPS'
                }
            }

            It 'queries all current rules once' {
                Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json'
                Should -Invoke Get-WindowsFirewallRule -Times 1 -Exactly
            }

            It 'passes -Test through to Set-FirewallRule' {
                Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json' -Test
                Should -Invoke Set-FirewallRule -Times 2 -Exactly -ParameterFilter { $Test }
            }

            It 'creates the dynamic keyword addresses referenced by the rules' {
                Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json'
                Should -Invoke Set-FirewallDynamicKeywordAddress -Times 1 -Exactly -ParameterFilter {
                    $ExpectedDynamicKeywordAddress.Keyword -eq 'one.example.com'
                }
            }

            It 'calls Write-FirewallConfigResults once' {
                Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json'
                Should -Invoke Write-FirewallConfigResults -Times 1 -Exactly
            }
        }

        Context 'When applying one rule fails' {
            BeforeEach {
                Mock Set-FirewallRule { throw 'Rule apply failed' } -ParameterFilter {
                    $ExpectedRuleDef.Name -eq 'Allow_HTTPS'
                }
                Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json'
            }

            It 'still applies the other rules' {
                Should -Invoke Set-FirewallRule -Times 1 -Exactly -ParameterFilter {
                    $ExpectedRuleDef.Name -eq 'Allow_Example_HTTPS'
                }
            }

            It 'still reconciles the other rules' {
                Should -Invoke Disable-FirewallRule -Times 1 -Exactly
            }

            It 'reports the failure against the rule' {
                Should -Invoke Write-FirewallConfigResults -Times 1 -Exactly -ParameterFilter {
                    $Results | where {
                        $_.ItemName -eq 'Allow_HTTPS' -and $_.Action -eq 'Error' -and
                            $_.Error -like '*Rule apply failed*'
                    }
                }
            }
        }

        Context 'Reconciling other rules' {
            It 'disables enabled rules that are not expected' {
                Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json'
                Should -Invoke Disable-FirewallRule -Times 1 -Exactly -ParameterFilter {
                    $InstanceId -eq 'Allow_Unexpected'
                }
            }

            It 'removes dynamic keyword addresses that are not referenced by any expected rule' {
                Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json'
                Should -Invoke Remove-FirewallDynamicKeywordAddress -Times 1 -Exactly -ParameterFilter {
                    $Id -eq '8a1c5e72-4b9d-4f03-b6e8-d29f7a4c3e15'
                }
            }

            It 'does not remove dynamic keyword addresses that are referenced' {
                Mock Get-WindowsFirewallDynamicKeywordAddress {
                    [pscustomobject]@{ Id = $script:dkaOne.Id; Keyword = $script:dkaOne.Keyword }
                }
                Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json'
                Should -Invoke Remove-FirewallDynamicKeywordAddress -Times 0
            }

            It 'removes expired temporary rules' {
                Mock Get-NetFirewallRule { $script:tempRule }
                Mock Get-WindowsFirewallRuleExpiration { (Get-Date).AddHours(-1) }
                Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json'
                Should -Invoke Remove-FirewallRule -Times 1 -Exactly -ParameterFilter {
                    $Name -eq 'Allow_Example_Temp'
                }
            }

            It 'keeps unexpired temporary rules' {
                Mock Get-WindowsFirewallRule { $script:tempRule }
                Mock Get-NetFirewallRule { $script:tempRule }
                Mock Get-WindowsFirewallRuleExpiration { (Get-Date).AddHours(1) }
                Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json'
                Should -Invoke Remove-FirewallRule -Times 0
            }

            It 'still applies the other rules when a temporary rule expiry cannot be read' {
                Mock Get-NetFirewallRule { $script:tempRule }
                Mock Get-WindowsFirewallRuleExpiration { throw 'Unable to parse date from Allow_Example_Temp' }
                Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json'
                Should -Invoke Set-FirewallRule -Times 2 -Exactly
            }

            It 'reports a temporary rule whose expiry cannot be read' {
                Mock Get-NetFirewallRule { $script:tempRule }
                Mock Get-WindowsFirewallRuleExpiration { throw 'Unable to parse date from Allow_Example_Temp' }
                Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json'
                Should -Invoke Write-FirewallConfigResults -Times 1 -Exactly -ParameterFilter {
                    $Results | where {$_.ItemName -eq 'Allow_Example_Temp' -and $_.Action -eq 'Error'}
                }
            }

            It 'keeps the dynamic keyword addresses of a temporary rule whose expiry cannot be read' {
                $staleDka = [pscustomobject]@{
                    Id      = '{8a1c5e72-4b9d-4f03-b6e8-d29f7a4c3e15}'
                    Keyword = 'stale.example.com'
                }
                $tempRuleWithDka = $script:tempRule | select *, @{
                    n = 'RemoteDynamicKeywordAddresses'
                    e = {@($staleDka)}
                }
                Mock Get-WindowsFirewallRule { $tempRuleWithDka }
                Mock Get-NetFirewallRule { $script:tempRule }
                Mock Get-WindowsFirewallRuleExpiration { throw 'Unable to parse date from Allow_Example_Temp' }
                Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json'
                Should -Invoke Remove-FirewallDynamicKeywordAddress -Times 0
            }

            It 'leaves a temporary rule whose expiry cannot be read in place' {
                Mock Get-NetFirewallRule { $script:tempRule }
                Mock Get-WindowsFirewallRuleExpiration { throw 'Unable to parse date from Allow_Example_Temp' }
                Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json'
                Should -Invoke Remove-FirewallRule -Times 0
            }

            It 'does not disable temporary rules' {
                Mock Get-WindowsFirewallRule { $script:tempRule }
                Mock Get-NetFirewallRule { $script:tempRule }
                Mock Get-WindowsFirewallRuleExpiration { (Get-Date).AddHours(1) }
                Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json'
                Should -Invoke Disable-FirewallRule -Times 0
            }
        }

        Context 'Additive mode' {
            It 'still applies the expected rules' {
                Set-WindowsFirewallRule -RuleFile 'C:\Rules\AppRules.json' -Additive
                Should -Invoke Set-FirewallRule -Times 2 -Exactly
            }

            It 'does not disable other rules' {
                Set-WindowsFirewallRule -RuleFile 'C:\Rules\AppRules.json' -Additive
                Should -Invoke Disable-FirewallRule -Times 0
            }

            It 'does not remove other dynamic keyword addresses' {
                Set-WindowsFirewallRule -RuleFile 'C:\Rules\AppRules.json' -Additive
                Should -Invoke Remove-FirewallDynamicKeywordAddress -Times 0
            }

            It 'does not touch temporary rules' {
                Mock Get-NetFirewallRule { $script:tempRule }
                Mock Get-WindowsFirewallRuleExpiration { (Get-Date).AddHours(-1) }
                Set-WindowsFirewallRule -RuleFile 'C:\Rules\AppRules.json' -Additive
                Should -Invoke Remove-FirewallRule -Times 0
            }
        }

        Context 'When dynamic keyword addresses are not supported' {
            BeforeEach {
                Mock Test-DynamicKeywordAddressSupport { $false }
            }

            It 'still applies rules without dynamic keyword addresses' {
                Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json' -WarningAction SilentlyContinue
                Should -Invoke Set-FirewallRule -Times 1 -Exactly -ParameterFilter {
                    $ExpectedRuleDef.Name -eq 'Allow_HTTPS'
                }
            }

            It 'does not query or configure dynamic keyword addresses' {
                Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json' -WarningAction SilentlyContinue
                Should -Invoke Get-WindowsFirewallDynamicKeywordAddress -Times 0
                Should -Invoke Set-FirewallDynamicKeywordAddress -Times 0
            }
        }
    }
}
