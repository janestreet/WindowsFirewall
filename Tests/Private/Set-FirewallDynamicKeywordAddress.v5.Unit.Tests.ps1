#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)[/\\]Tests\b.*', '$1/$1.psd1'
    $moduleName   = $manifestPath -replace '.*[/\\]|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'Set-FirewallDynamicKeywordAddress' {
        BeforeAll {
            $script:resultList = [System.Collections.Generic.List[pscustomobject]]::new()
            $script:expected = [DynamicKeywordAddress]@{
                Id      = '2f6d3b9e-0c4a-4d8e-9a51-7b3e6c1f0a24'
                Keyword = '*.example.com'
            }
        }

        BeforeEach {
            $script:resultList.Clear()
            Mock New-WindowsFirewallDynamicKeywordAddress {}
            Mock Remove-WindowsFirewallDynamicKeywordAddress {}
        }

        Context 'When the dynamic keyword address already matches' {
            BeforeEach {
                $setSplat = @{
                    ExpectedDynamicKeywordAddress = $script:expected
                    CurrentDynamicKeywordAddress  = [pscustomobject]@{
                        Id      = $script:expected.Id
                        Keyword = '*.example.com'
                    }
                    ResultList                    = $script:resultList
                    Confirm                       = $false
                }
                Set-FirewallDynamicKeywordAddress @setSplat
            }

            It 'records NoChange' {
                $script:resultList[0].Action | Should -Be 'NoChange'
            }

            It 'does not create or remove anything' {
                Should -Invoke New-WindowsFirewallDynamicKeywordAddress -Times 0
                Should -Invoke Remove-WindowsFirewallDynamicKeywordAddress -Times 0
            }
        }

        Context 'When the dynamic keyword address does not exist' {
            It 'records Create without creating it in test mode' {
                $setSplat = @{
                    ExpectedDynamicKeywordAddress = $script:expected
                    CurrentDynamicKeywordAddress  = $null
                    Test                          = $true
                    ResultList                    = $script:resultList
                }
                Set-FirewallDynamicKeywordAddress @setSplat
                $script:resultList[0].Action | Should -Be 'Create'
                Should -Invoke New-WindowsFirewallDynamicKeywordAddress -Times 0
            }

            It 'creates it when not in test mode' {
                $setSplat = @{
                    ExpectedDynamicKeywordAddress = $script:expected
                    CurrentDynamicKeywordAddress  = $null
                    ResultList                    = $script:resultList
                    Confirm                       = $false
                }
                Set-FirewallDynamicKeywordAddress @setSplat
                Should -Invoke New-WindowsFirewallDynamicKeywordAddress -Times 1 -Exactly -ParameterFilter {
                    $DynamicKeywordAddress.Keyword -eq '*.example.com'
                }
                $script:resultList[0].Configured | Should -BeTrue
            }
        }

        Context 'When the keyword has changed' {
            BeforeEach {
                $setSplat = @{
                    ExpectedDynamicKeywordAddress = $script:expected
                    CurrentDynamicKeywordAddress  = [pscustomobject]@{
                        Id      = $script:expected.Id
                        Keyword = 'old.example.com'
                    }
                    ResultList                    = $script:resultList
                    Confirm                       = $false
                }
            }

            It 'removes and recreates the dynamic keyword address' {
                Set-FirewallDynamicKeywordAddress @setSplat
                Should -Invoke Remove-WindowsFirewallDynamicKeywordAddress -Times 1 -Exactly
                Should -Invoke New-WindowsFirewallDynamicKeywordAddress -Times 1 -Exactly
            }

            It 'records Recreate with the keyword change' {
                Set-FirewallDynamicKeywordAddress @setSplat
                $script:resultList[0].Action | Should -Be 'Recreate'
                $script:resultList[0].Changes['Keyword'].From | Should -Be 'old.example.com'
            }
        }

        Context 'When creating fails' {
            It 'records Error' {
                Mock New-WindowsFirewallDynamicKeywordAddress {throw 'Creation failed'}
                $setSplat = @{
                    ExpectedDynamicKeywordAddress = $script:expected
                    CurrentDynamicKeywordAddress  = $null
                    ResultList                    = $script:resultList
                    Confirm                       = $false
                }
                Set-FirewallDynamicKeywordAddress @setSplat
                $script:resultList[0].Action | Should -Be 'Error'
            }
        }
    }
}
