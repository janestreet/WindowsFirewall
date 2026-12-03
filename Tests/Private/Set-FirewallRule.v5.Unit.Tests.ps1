#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)[/\\]Tests\b.*', '$1/$1.psd1'
    $moduleName   = $manifestPath -replace '.*[/\\]|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'Set-FirewallRule' {
        BeforeAll {
            $script:resultList = [System.Collections.Generic.List[pscustomobject]]::new()

            # Shared base pscustomobject used to construct expected and current state objects
            $script:baseRuleData = [pscustomobject]@{
                Name          = 'Allow_RDP'
                DisplayName   = 'Allow RDP'
                Description   = ''
                Enabled       = 'True'
                Group         = 'TestGroup'
                Profile       = 'Domain'
                LocalAddress  = 'Any'
                LocalPort     = '3389'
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

            $script:expectedRule = [WindowsFirewallRule]$script:baseRuleData

            Mock Set-NetFirewallRule    {}
            Mock Remove-NetFirewallRule {}
            Mock New-WindowsFirewallRule {}
            Mock Write-FirewallConfigResults {}
        }

        BeforeEach {
            $script:resultList.Clear()
        }

        Context 'When the rule does not exist' {
            BeforeAll {
                Mock Get-WindowsFirewallRule { $null }
            }

            It 'records Create with Configured = false in test mode' {
                Set-FirewallRule -Vector $script:expectedRule.ToVectorString() `
                    -ExpectedRuleDef $script:expectedRule `
                    -Test `
                    -ResultList $script:resultList
                $script:resultList[0].Action    | Should -Be 'Create'
                $script:resultList[0].Configured | Should -BeFalse
            }

            It 'does not call New-WindowsFirewallRule in test mode' {
                Set-FirewallRule -Vector $script:expectedRule.ToVectorString() `
                    -ExpectedRuleDef $script:expectedRule `
                    -Test `
                    -ResultList $script:resultList
                Should -Invoke New-WindowsFirewallRule -Times 0
            }

            It 'calls New-WindowsFirewallRule when not in test mode' {
                Set-FirewallRule -Vector $script:expectedRule.ToVectorString() `
                    -ExpectedRuleDef $script:expectedRule `
                    -ResultList $script:resultList `
                    -Confirm:$false
                Should -Invoke New-WindowsFirewallRule -Times 1
            }

            It 'records Create with Configured = true when not in test mode' {
                Set-FirewallRule -Vector $script:expectedRule.ToVectorString() `
                    -ExpectedRuleDef $script:expectedRule `
                    -ResultList $script:resultList `
                    -Confirm:$false
                $script:resultList[0].Action    | Should -Be 'Create'
                $script:resultList[0].Configured | Should -BeTrue
            }
        }

        Context 'When the rule does not exist and cannot be created' {
            BeforeAll {
                Mock Get-WindowsFirewallRule {$null}
                Mock New-WindowsFirewallRule {throw 'Cannot create Allow_RDP'}
            }

            It 'records Error with the reason the rule could not be created' {
                $setRuleParams = @{
                    Vector          = $script:expectedRule.ToVectorString()
                    ExpectedRuleDef = $script:expectedRule
                    ResultList      = $script:resultList
                    Confirm         = $false
                }
                Set-FirewallRule @setRuleParams
                $script:resultList[0].Action | Should -Be 'Error'
                "$($script:resultList[0].Error)" | Should -BeLike '*Cannot create Allow_RDP*'
            }
        }

        Context 'When the rule exists but Profile differs' {
            BeforeAll {
                $driftedData = $script:baseRuleData.PSObject.Copy()
                $driftedData.Profile = 'Public'
                Mock Get-WindowsFirewallRule { [WindowsFirewallRule]$driftedData }
            }

            It 'records Update with Configured = false in test mode' {
                Set-FirewallRule -Vector $script:expectedRule.ToVectorString() `
                    -ExpectedRuleDef $script:expectedRule `
                    -Test `
                    -ResultList $script:resultList
                $script:resultList[0].Action    | Should -Be 'Update'
                $script:resultList[0].Configured | Should -BeFalse
            }

            It 'does not call Set-NetFirewallRule in test mode' {
                Set-FirewallRule -Vector $script:expectedRule.ToVectorString() `
                    -ExpectedRuleDef $script:expectedRule `
                    -Test `
                    -ResultList $script:resultList
                Should -Invoke Set-NetFirewallRule -Times 0
            }

            It 'calls Set-NetFirewallRule when not in test mode' {
                Set-FirewallRule -Vector $script:expectedRule.ToVectorString() `
                    -ExpectedRuleDef $script:expectedRule `
                    -ResultList $script:resultList `
                    -Confirm:$false
                Should -Invoke Set-NetFirewallRule -Times 1
            }

            It 'records changes including the Profile drift' {
                Set-FirewallRule -Vector $script:expectedRule.ToVectorString() `
                    -ExpectedRuleDef $script:expectedRule `
                    -Test `
                    -ResultList $script:resultList
                $script:resultList[0].Changes.ContainsKey('Profile') | Should -BeTrue
                $script:resultList[0].Changes['Profile'].From        | Should -Be 'Public'
                $script:resultList[0].Changes['Profile'].To          | Should -Be 'Domain'
            }
        }

        Context 'When the rule exists but its Group has changed' {
            BeforeAll {
                $differentGroupData = $script:baseRuleData.PSObject.Copy()
                $differentGroupData.Group = 'OldGroup'
                Mock Get-WindowsFirewallRule { [WindowsFirewallRule]$differentGroupData }
            }

            It 'records Recreate in test mode' {
                Set-FirewallRule -Vector $script:expectedRule.ToVectorString() `
                    -ExpectedRuleDef $script:expectedRule `
                    -Test `
                    -ResultList $script:resultList
                $script:resultList[0].Action | Should -Be 'Recreate'
            }

            It 'calls Remove-NetFirewallRule and New-WindowsFirewallRule when not in test mode' {
                Set-FirewallRule -Vector $script:expectedRule.ToVectorString() `
                    -ExpectedRuleDef $script:expectedRule `
                    -ResultList $script:resultList `
                    -Confirm:$false
                Should -Invoke Remove-NetFirewallRule -Times 1
                Should -Invoke New-WindowsFirewallRule -Times 1
            }
        }

        Context 'When a SecureFirewallRule does not exist' {
            BeforeAll {
                Mock Get-WindowsFirewallRule { $null }

                $script:secureRuleData = [pscustomobject]@{
                    Name           = 'Allow_Secure_App'
                    DisplayName    = 'Allow Secure App'
                    Description    = ''
                    Enabled        = 'True'
                    Group          = 'SecureGroup'
                    Profile        = 'Domain'
                    LocalAddress   = 'Any'
                    LocalPort      = '8443'
                    RemoteAddress  = 'Any'
                    RemotePort     = 'Any'
                    Protocol       = 'TCP'
                    PolicyAppId    = $null
                    Action         = 'Allow'
                    Direction      = 'Inbound'
                    Service        = $null
                    Program        = $null
                    ICMPType       = $null
                    LocalUser      = $null
                    RemoteUser     = $null
                    RemoteMachine  = $null
                    Authentication = 'Required'
                    Encryption     = 'NotRequired'
                    OverrideBlockRules = $false
                }
                $script:secureRule = [SecureFirewallRule]$script:secureRuleData
            }

            It 'records Create in test mode for a SecureFirewallRule' {
                Set-FirewallRule -Vector $script:secureRule.ToVectorString() `
                    -ExpectedRuleDefSecure $script:secureRule `
                    -Test `
                    -ResultList $script:resultList
                $script:resultList[0].Action | Should -Be 'Create'
            }
        }

        Context 'When the current rule is passed in by the caller' {
            BeforeAll {
                Mock Get-WindowsFirewallRule { $null }
            }

            It 'does not query the rule again' {
                $setRuleSplat = @{
                    Vector          = $script:expectedRule.ToVectorString()
                    ExpectedRuleDef = $script:expectedRule
                    CurrentRule     = [WindowsFirewallRule]$script:baseRuleData
                    Test            = $true
                    ResultList      = $script:resultList
                }
                Set-FirewallRule @setRuleSplat
                Should -Invoke Get-WindowsFirewallRule -Times 0
            }

            It 'records NoChange when the passed in rule matches' {
                $setRuleSplat = @{
                    Vector          = $script:expectedRule.ToVectorString()
                    ExpectedRuleDef = $script:expectedRule
                    CurrentRule     = [WindowsFirewallRule]$script:baseRuleData
                    Test            = $true
                    ResultList      = $script:resultList
                }
                Set-FirewallRule @setRuleSplat
                $script:resultList[0].Action | Should -Be 'NoChange'
            }

            It 'records Create when the passed in rule is null' {
                $setRuleSplat = @{
                    Vector          = $script:expectedRule.ToVectorString()
                    ExpectedRuleDef = $script:expectedRule
                    CurrentRule     = $null
                    Test            = $true
                    ResultList      = $script:resultList
                }
                Set-FirewallRule @setRuleSplat
                $script:resultList[0].Action | Should -Be 'Create'
            }
        }

        Context 'When the rule has dynamic keyword addresses' {
            BeforeAll {
                $script:dkaOne = [pscustomobject]@{
                    Id      = '2f6d3b9e-0c4a-4d8e-9a51-7b3e6c1f0a24'
                    Keyword = 'one.example.com'
                }
                $script:dkaTwo = [pscustomobject]@{
                    Id      = '8a1c5e72-4b9d-4f03-b6e8-d29f7a4c3e15'
                    Keyword = 'two.example.com'
                }
                $script:dkaRuleData = $script:baseRuleData | select *, @{
                    n = 'RemoteDynamicKeywordAddresses'
                    e = { @($script:dkaOne) }
                }
                $script:expectedDkaRule = [WindowsFirewallRule]$script:dkaRuleData
            }

            It 'records NoChange when the dynamic keyword addresses match' {
                Mock Get-WindowsFirewallRule { [WindowsFirewallRule]$script:dkaRuleData }
                $setRuleSplat = @{
                    Vector          = $script:expectedDkaRule.ToVectorString()
                    ExpectedRuleDef = $script:expectedDkaRule
                    Test            = $true
                    ResultList      = $script:resultList
                }
                Set-FirewallRule @setRuleSplat
                $script:resultList[0].Action | Should -Be 'NoChange'
            }

            It 'records Update when the dynamic keyword addresses differ' {
                $currentData = $script:baseRuleData | select *, @{
                    n = 'RemoteDynamicKeywordAddresses'
                    e = { @($script:dkaTwo) }
                }
                Mock Get-WindowsFirewallRule { [WindowsFirewallRule]$currentData }
                $setRuleSplat = @{
                    Vector          = $script:expectedDkaRule.ToVectorString()
                    ExpectedRuleDef = $script:expectedDkaRule
                    Test            = $true
                    ResultList      = $script:resultList
                }
                Set-FirewallRule @setRuleSplat
                $script:resultList[0].Changes.Keys | Should -Contain 'RemoteDynamicKeywordAddresses'
            }

            Context 'When the expected rule no longer has dynamic keyword addresses' {
                BeforeAll {
                    Mock Get-WindowsFirewallRule { [WindowsFirewallRule]$script:dkaRuleData }
                }

                It 'records Recreate with the dynamic keyword address change in test mode' {
                    $setRuleSplat = @{
                        Vector          = $script:expectedRule.ToVectorString()
                        ExpectedRuleDef = $script:expectedRule
                        Test            = $true
                        ResultList      = $script:resultList
                    }
                    Set-FirewallRule @setRuleSplat
                    $script:resultList[0].Action | Should -Be 'Recreate'
                    $script:resultList[0].Changes.Keys | Should -Contain 'RemoteDynamicKeywordAddresses'
                }

                It 'recreates the rule without them when not in test mode' {
                    $setRuleSplat = @{
                        Vector          = $script:expectedRule.ToVectorString()
                        ExpectedRuleDef = $script:expectedRule
                        ResultList      = $script:resultList
                        Confirm         = $false
                    }
                    Set-FirewallRule @setRuleSplat
                    Should -Invoke Remove-NetFirewallRule -Times 1 -Scope It
                    Should -Invoke New-WindowsFirewallRule -Times 1 -Scope It -ParameterFilter {
                        -not $FirewallRule.RemoteDynamicKeywordAddresses
                    }
                    Should -Invoke Set-NetFirewallRule -Times 0 -Scope It
                    $script:resultList[0].Action | Should -Be 'Recreate'
                    $script:resultList[0].Configured | Should -BeTrue
                }
            }

            It 'passes the expected dynamic keyword address Ids to Set-NetFirewallRule in registry format' {
                Mock Get-WindowsFirewallRule { [WindowsFirewallRule]$script:baseRuleData }
                $setRuleSplat = @{
                    Vector          = $script:expectedDkaRule.ToVectorString()
                    ExpectedRuleDef = $script:expectedDkaRule
                    ResultList      = $script:resultList
                    Confirm         = $false
                }
                Set-FirewallRule @setRuleSplat
                Should -Invoke Set-NetFirewallRule -Times 1 -ParameterFilter {
                    $RemoteDynamicKeywordAddresses -eq '{2f6d3b9e-0c4a-4d8e-9a51-7b3e6c1f0a24}'
                }
            }
        }
    }
}
