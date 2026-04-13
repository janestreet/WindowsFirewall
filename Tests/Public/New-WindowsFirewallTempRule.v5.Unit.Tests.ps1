#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)\\Tests\b.*', '$1\$1.psd1'
    $moduleName   = $manifestPath -replace '.*\\|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'New-WindowsFirewallTempRule' {
        BeforeAll {
            Mock New-WindowsFirewallRule {}
            Mock Test-Path { $true }
        }

        Context 'Basic rule creation' {
            It 'calls New-WindowsFirewallRule' {
                New-WindowsFirewallTempRule -Name 'Excel' -RemoteAddress '10.0.0.1' `
                    -Port 8888 -Confirm:$false
                Should -Invoke New-WindowsFirewallRule -Times 1
            }

            It 'prefixes the rule name with Allow_ and appends _Temp' {
                $script:capturedRule = $null
                Mock New-WindowsFirewallRule { $script:capturedRule = $FirewallRule }

                New-WindowsFirewallTempRule -Name 'Excel' -RemoteAddress '10.0.0.1' `
                    -Port 8888 -Confirm:$false
                $script:capturedRule.Name | Should -Be 'Allow_Excel_Temp'
            }

            It 'assigns the rule to the TemporaryRules group' {
                $script:capturedRule = $null
                Mock New-WindowsFirewallRule { $script:capturedRule = $FirewallRule }

                New-WindowsFirewallTempRule -Name 'Excel' -RemoteAddress '10.0.0.1' `
                    -Port 8888 -Confirm:$false
                $script:capturedRule.Group | Should -Be 'TemporaryRules'
            }

            It 'embeds the expiry timestamp in the description' {
                $script:capturedRule = $null
                Mock New-WindowsFirewallRule { $script:capturedRule = $FirewallRule }

                New-WindowsFirewallTempRule -Name 'Excel' -RemoteAddress '10.0.0.1' `
                    -Port 8888 -Confirm:$false
                $script:capturedRule.Description | Should -BeLike '*expiry@*'
            }

            It 'sets RemoteAddress to the supplied IP' {
                $script:capturedRule = $null
                Mock New-WindowsFirewallRule { $script:capturedRule = $FirewallRule }

                New-WindowsFirewallTempRule -Name 'Excel' -RemoteAddress '192.168.1.50' `
                    -Port 8888 -Confirm:$false
                $script:capturedRule.RemoteAddress | Should -Be '192.168.1.50'
            }
        }

        Context 'Inbound direction (default)' {
            It 'sets LocalPort to the supplied port and RemotePort to Any' {
                $script:capturedRule = $null
                Mock New-WindowsFirewallRule { $script:capturedRule = $FirewallRule }

                New-WindowsFirewallTempRule -Name 'Test' -RemoteAddress '10.0.0.1' `
                    -Port 443 -Direction Inbound -Confirm:$false
                $script:capturedRule.LocalPort  | Should -Be '443'
                $script:capturedRule.RemotePort | Should -Be 'Any'
            }
        }

        Context 'Outbound direction' {
            It 'sets RemotePort to the supplied port and LocalPort to Any' {
                $script:capturedRule = $null
                Mock New-WindowsFirewallRule { $script:capturedRule = $FirewallRule }

                New-WindowsFirewallTempRule -Name 'Test' -RemoteAddress '10.0.0.1' `
                    -Port 443 -Direction Outbound -Confirm:$false
                $script:capturedRule.RemotePort | Should -Be '443'
                $script:capturedRule.LocalPort  | Should -Be 'Any'
            }
        }

        Context 'IGMP protocol' {
            It 'sets both LocalPort and RemotePort to Any' {
                $script:capturedRule = $null
                Mock New-WindowsFirewallRule { $script:capturedRule = $FirewallRule }

                New-WindowsFirewallTempRule -Name 'Multicast' -RemoteAddress '224.0.0.1' `
                    -Protocol IGMP -Confirm:$false
                $script:capturedRule.LocalPort  | Should -Be 'Any'
                $script:capturedRule.RemotePort | Should -Be 'Any'
            }
        }

        Context 'Expiry calculation' {
            It 'defaults to 8 hours expiry' {
                $script:capturedRule = $null
                Mock New-WindowsFirewallRule { $script:capturedRule = $FirewallRule }

                # Use a ±1-minute window: the format 'yyyy-MM-dd HH:mm' floors to the
                # start of the minute, so a tighter window fails mid-minute.
                $before = (Get-Date).AddHours(8).AddMinutes(-1)
                New-WindowsFirewallTempRule -Name 'Test' -RemoteAddress '10.0.0.1' `
                    -Port 443 -Confirm:$false
                $after = (Get-Date).AddHours(8).AddMinutes(1)

                $capturedExpiry = [datetime]($script:capturedRule.Description -replace '.*expiry@')
                $capturedExpiry | Should -BeGreaterThan $before
                $capturedExpiry | Should -BeLessThan $after
            }

            It 'honours a custom Hours value' {
                $script:capturedRule = $null
                Mock New-WindowsFirewallRule { $script:capturedRule = $FirewallRule }

                $before = (Get-Date).AddHours(24).AddMinutes(-1)
                New-WindowsFirewallTempRule -Name 'Test' -RemoteAddress '10.0.0.1' `
                    -Port 443 -Hours 24 -Confirm:$false
                $after = (Get-Date).AddHours(24).AddMinutes(1)

                $capturedExpiry = [datetime]($script:capturedRule.Description -replace '.*expiry@')
                $capturedExpiry | Should -BeGreaterThan $before
                $capturedExpiry | Should -BeLessThan $after
            }
        }

        Context 'Validation errors' {
            It 'throws when TCP is specified without a Port' {
                { New-WindowsFirewallTempRule -Name 'Test' -RemoteAddress '10.0.0.1' `
                    -Protocol TCP -Confirm:$false } | Should -Throw
            }

            It 'throws when UDP is specified without a Port' {
                { New-WindowsFirewallTempRule -Name 'Test' -RemoteAddress '10.0.0.1' `
                    -Protocol UDP -Confirm:$false } | Should -Throw
            }

            It 'throws when an invalid AppPath is provided' {
                Mock Test-Path { $false }
                { New-WindowsFirewallTempRule -Name 'Test' -RemoteAddress '10.0.0.1' `
                    -Port 443 -AppPath 'C:\nonexistent\app.exe' -Confirm:$false } |
                    Should -Throw
            }
        }

        Context 'WhatIf support' {
            It 'does not call New-WindowsFirewallRule when -WhatIf is specified' {
                New-WindowsFirewallTempRule -Name 'Test' -RemoteAddress '10.0.0.1' `
                    -Port 443 -WhatIf
                Should -Invoke New-WindowsFirewallRule -Times 0
            }
        }
    }
}
