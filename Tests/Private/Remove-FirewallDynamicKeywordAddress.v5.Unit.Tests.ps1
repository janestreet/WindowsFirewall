#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)[/\\]Tests\b.*', '$1/$1.psd1'
    $moduleName   = $manifestPath -replace '.*[/\\]|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'Remove-FirewallDynamicKeywordAddress' {
        BeforeAll {
            $script:resultList = [System.Collections.Generic.List[pscustomobject]]::new()
            $script:id = [guid]'2f6d3b9e-0c4a-4d8e-9a51-7b3e6c1f0a24'
        }

        BeforeEach {
            $script:resultList.Clear()
            Mock Remove-WindowsFirewallDynamicKeywordAddress {}
        }

        It 'records Remove without removing it in test mode' {
            $removeSplat = @{
                Id         = $script:id
                Keyword    = '*.example.com'
                Test       = $true
                ResultList = $script:resultList
            }
            Remove-FirewallDynamicKeywordAddress @removeSplat
            $script:resultList[0].Action | Should -Be 'Remove'
            Should -Invoke Remove-WindowsFirewallDynamicKeywordAddress -Times 0
        }

        It 'force removes the dynamic keyword address when not in test mode' {
            $removeSplat = @{
                Id         = $script:id
                Keyword    = '*.example.com'
                ResultList = $script:resultList
                Confirm    = $false
            }
            Remove-FirewallDynamicKeywordAddress @removeSplat
            Should -Invoke Remove-WindowsFirewallDynamicKeywordAddress -Times 1 -Exactly -ParameterFilter {
                $Id -eq $script:id -and $Force
            }
            $script:resultList[0].Configured | Should -BeTrue
        }

        It 'includes the keyword in the item name' {
            $removeSplat = @{
                Id         = $script:id
                Keyword    = '*.example.com'
                ResultList = $script:resultList
                Confirm    = $false
            }
            Remove-FirewallDynamicKeywordAddress @removeSplat
            $expectedName = 'DynamicKeywordAddress: *.example.com (2f6d3b9e-0c4a-4d8e-9a51-7b3e6c1f0a24)'
            $script:resultList[0].ItemName | Should -Be $expectedName
        }

        It 'records Error when removal fails' {
            Mock Remove-WindowsFirewallDynamicKeywordAddress {throw 'Removal failed'}
            $removeSplat = @{
                Id         = $script:id
                Keyword    = '*.example.com'
                ResultList = $script:resultList
                Confirm    = $false
            }
            Remove-FirewallDynamicKeywordAddress @removeSplat
            $script:resultList[0].Action | Should -Be 'Error'
        }
    }
}
