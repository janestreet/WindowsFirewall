#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)\\Tests\b.*', '$1\$1.psd1'
    $moduleName   = $manifestPath -replace '.*\\|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'Get-WindowsFirewallAppPath' {
        BeforeAll {
            $script:fakeExe = [pscustomobject]@{
                FullName     = 'C:\Program Files\MyApp\1.2.0\MyApp.exe'
                CreationTime = (Get-Date).AddDays(-1)
            }
            $script:newerExe = [pscustomobject]@{
                FullName     = 'C:\Program Files\MyApp\2.0.0\MyApp.exe'
                CreationTime = Get-Date
            }
        }

        Context 'When the application is found' {
            BeforeAll {
                Mock Test-Path { $true }
                Mock Get-ChildItem { @($script:fakeExe) }
            }

            It 'returns the full path of the application' {
                $result = Get-WindowsFirewallAppPath -Application 'MyApp.exe' `
                    -RootDir 'C:\Program Files'
                $result | Should -Be 'C:\Program Files\MyApp\1.2.0\MyApp.exe'
            }
        }

        Context 'When multiple versions are found' {
            BeforeAll {
                Mock Test-Path { $true }
                Mock Get-ChildItem { @($script:fakeExe, $script:newerExe) }
            }

            It 'returns the most recently created version' {
                $result = Get-WindowsFirewallAppPath -Application 'MyApp.exe' `
                    -RootDir 'C:\Program Files'
                $result | Should -Be 'C:\Program Files\MyApp\2.0.0\MyApp.exe'
            }
        }

        Context 'When the application is not found' {
            BeforeAll {
                Mock Test-Path { $true }
                Mock Get-ChildItem { @() }
                Mock Write-Warning {}
            }

            It 'issues a warning' {
                Get-WindowsFirewallAppPath -Application 'Missing.exe' -RootDir 'C:\Program Files'
                Should -Invoke Write-Warning -Times 1
            }

            It 'returns nothing' {
                $result = Get-WindowsFirewallAppPath -Application 'Missing.exe' -RootDir 'C:\Program Files'
                $result | Should -BeNullOrEmpty
            }
        }
    }
}
