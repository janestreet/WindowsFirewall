#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)[/\\]Tests\b.*', '$1/$1.psd1'
    $moduleName   = $manifestPath -replace '.*[/\\]|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'New-FirewallConfigResult' {
        BeforeAll {
            $script:resultList = [System.Collections.Generic.List[pscustomobject]]::new()
        }

        BeforeEach {
            $script:resultList.Clear()
        }

        It 'appends exactly one item to the ResultList' {
            New-FirewallConfigResult -ItemName 'Allow_RDP' -Action 'NoChange' -ResultList $script:resultList
            $script:resultList.Count | Should -Be 1
        }

        It 'sets ItemName on the result object' {
            New-FirewallConfigResult -ItemName 'Allow_SSH' -Action 'Create' -ResultList $script:resultList
            $script:resultList[0].ItemName | Should -Be 'Allow_SSH'
        }

        It 'sets Action on the result object' {
            New-FirewallConfigResult -ItemName 'Allow_SSH' -Action 'Update' -ResultList $script:resultList
            $script:resultList[0].Action | Should -Be 'Update'
        }

        It 'defaults AlreadyConfigured to false' {
            New-FirewallConfigResult -ItemName 'Allow_SSH' -Action 'Create' -ResultList $script:resultList
            $script:resultList[0].AlreadyConfigured | Should -BeFalse
        }

        It 'defaults Configured to false' {
            New-FirewallConfigResult -ItemName 'Allow_SSH' -Action 'Create' -ResultList $script:resultList
            $script:resultList[0].Configured | Should -BeFalse
        }

        It 'honours an explicit AlreadyConfigured = true' {
            New-FirewallConfigResult -ItemName 'Allow_SSH' -Action 'NoChange' `
                -AlreadyConfigured $true -Configured $true -ResultList $script:resultList
            $script:resultList[0].AlreadyConfigured | Should -BeTrue
            $script:resultList[0].Configured        | Should -BeTrue
        }

        It 'stores an ErrorMessage when provided' {
            New-FirewallConfigResult -ItemName 'Allow_SSH' -Action 'Error' `
                -ErrorMessage 'Access denied' -ResultList $script:resultList
            $script:resultList[0].Error | Should -Be 'Access denied'
        }

        It 'stores Changes when provided' {
            $changes = @{ Protocol = @{ From = 'TCP'; To = 'UDP' } }
            New-FirewallConfigResult -ItemName 'Allow_SSH' -Action 'Update' `
                -Changes $changes -ResultList $script:resultList
            $script:resultList[0].Changes['Protocol'].From | Should -Be 'TCP'
            $script:resultList[0].Changes['Protocol'].To   | Should -Be 'UDP'
        }

        It 'sets ComputerName to the current machine name' {
            New-FirewallConfigResult -ItemName 'Allow_SSH' -Action 'NoChange' -ResultList $script:resultList
            $script:resultList[0].ComputerName | Should -Be $env:COMPUTERNAME
        }

        It 'accumulates multiple results in the same list' {
            New-FirewallConfigResult -ItemName 'Rule1' -Action 'Create'   -ResultList $script:resultList
            New-FirewallConfigResult -ItemName 'Rule2' -Action 'NoChange' -ResultList $script:resultList
            New-FirewallConfigResult -ItemName 'Rule3' -Action 'Disable'  -ResultList $script:resultList
            $script:resultList.Count | Should -Be 3
        }
    }
}
