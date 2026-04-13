#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)\\Tests\b.*', '$1\$1.psd1'
    $moduleName   = $manifestPath -replace '.*\\|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'Set-WindowsFirewallProfile' {
        BeforeAll {
            # Shadow Write-FirewallConfigResults with a permissive wrapper before mocking.
            # The original has [pscustomobject[]] $Results without [AllowEmptyCollection()];
            # Pester's proxy inherits that constraint and rejects the empty list produced
            # when both Set-FirewallService and Set-FirewallProfile are themselves mocked.
            function Write-FirewallConfigResults {
                [CmdletBinding()]
                param(
                    [AllowEmptyCollection()]
                    [pscustomobject[]]$Results,
                    [string]$Title,
                    [switch]$TestMode
                )
            }

            Mock Write-FirewallConfigResults {}
            Mock Set-FirewallService         {}
            Mock Set-FirewallProfile         {}
        }

        It 'calls Set-FirewallService for the mpssvc service' {
            Set-WindowsFirewallProfile -NetworkProfile 'Domain'
            Should -Invoke Set-FirewallService -Times 1 `
                -ParameterFilter { $ServiceName -eq 'mpssvc' }
        }

        It 'calls Set-FirewallProfile with the specified NetworkProfile' {
            Set-WindowsFirewallProfile -NetworkProfile 'Domain'
            Should -Invoke Set-FirewallProfile -Times 1 `
                -ParameterFilter { $NetworkProfile -eq 'Domain' }
        }

        It 'passes -Test to Set-FirewallProfile when -Test is specified' {
            Set-WindowsFirewallProfile -NetworkProfile 'Private' -Test
            Should -Invoke Set-FirewallProfile -Times 1 `
                -ParameterFilter { $Test -eq $true }
        }

        It 'does not pass -Test to Set-FirewallProfile when -Test is not specified' {
            Set-WindowsFirewallProfile -NetworkProfile 'Domain'
            Should -Invoke Set-FirewallProfile -Times 1 `
                -ParameterFilter { -not $Test }
        }

        It 'calls Write-FirewallConfigResults' {
            Set-WindowsFirewallProfile -NetworkProfile 'Domain'
            Should -Invoke Write-FirewallConfigResults -Times 1
        }

        Context 'DefaultInboundAction parameter' {
            It 'passes DefaultInboundAction = Allow in the Settings object when specified' {
                $script:capturedSettings = $null
                Mock Set-FirewallProfile { $script:capturedSettings = $Settings }

                Set-WindowsFirewallProfile -NetworkProfile 'Domain' -DefaultInboundAction Allow
                $script:capturedSettings.DefaultInboundAction | Should -Be 'Allow'
            }

            It 'defaults DefaultInboundAction to Block when not specified' {
                $script:capturedSettings = $null
                Mock Set-FirewallProfile { $script:capturedSettings = $Settings }

                Set-WindowsFirewallProfile -NetworkProfile 'Domain'
                $script:capturedSettings.DefaultInboundAction | Should -Be 'Block'
            }
        }
    }
}
