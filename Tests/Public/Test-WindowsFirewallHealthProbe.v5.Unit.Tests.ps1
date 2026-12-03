#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)[/\\]Tests\b.*', '$1/$1.psd1'
    $moduleName   = $manifestPath -replace '.*[/\\]|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'Test-WindowsFirewallHealthProbe' {
        BeforeAll {
            Mock New-WindowsFirewallTempRule  {}
            Mock Set-NetFirewallProfile       {}
            Mock Write-Warning                {}
            # Suppress informational Write-Output strings so $result only contains the
            # boolean return value from $firewallHealthy.
            Mock Write-Output                 {}
            # Provide a default Get-Content mock so Should -Invoke assertions work in all
            # contexts even when the code path never reaches the log-read branch.
            Mock Get-Content                  { @() }

            # Build 10 drop log entries from the probe IP within the last minute
            $script:recentDropLines = 1..10 | foreach {
                $ts = (Get-Date).AddSeconds(-$_).ToString('yyyy-MM-dd HH:mm:ss')
                "$ts DROP TCP 10.0.0.1 10.0.0.2 54321 443 0 RECEIVE"
            }
        }

        Context 'When the machine rebooted less than 2 hours ago' {
            BeforeAll {
                Mock Get-CimInstance {
                    [pscustomobject]@{ LastBootUpTime = (Get-Date).AddMinutes(-30) }
                }
            }

            It 'issues a warning' {
                Test-WindowsFirewallHealthProbe -ProbeIP '10.0.0.1'
                Should -Invoke Write-Warning -Times 1
            }

            It 'returns true (cannot determine unhealthy state)' {
                $result = Test-WindowsFirewallHealthProbe -ProbeIP '10.0.0.1'
                $result | Should -BeExactly $true
            }

            It 'does not read the log' {
                Test-WindowsFirewallHealthProbe -ProbeIP '10.0.0.1'
                Should -Invoke Get-Content -Times 0
            }
        }

        Context 'When the firewall log flushed within the last 10 minutes' {
            BeforeAll {
                Mock Get-CimInstance {
                    [pscustomobject]@{ LastBootUpTime = (Get-Date).AddHours(-3) }
                }
                Mock Get-ChildItem {
                    [pscustomobject]@{ LastWriteTime = (Get-Date).AddMinutes(-2) }
                }
                Mock Get-NetFirewallProfile {
                    [pscustomobject]@{ DefaultInboundAction = 'Block' }
                }
                Mock Get-NetFirewallRule { $null }
            }

            It 'issues a warning' {
                Test-WindowsFirewallHealthProbe -ProbeIP '10.0.0.1'
                Should -Invoke Write-Warning -Times 1
            }

            It 'still returns true (cannot determine unhealthy state)' {
                $result = Test-WindowsFirewallHealthProbe -ProbeIP '10.0.0.1'
                $result | Should -Be $true
            }
        }

        Context 'When the firewall is blocking and the log contains fewer than 5 drops' {
            BeforeAll {
                Mock Get-CimInstance {
                    [pscustomobject]@{ LastBootUpTime = (Get-Date).AddHours(-3) }
                }
                Mock Get-ChildItem {
                    [pscustomobject]@{ LastWriteTime = (Get-Date).AddMinutes(-20) }
                }
                Mock Get-NetFirewallProfile {
                    [pscustomobject]@{ DefaultInboundAction = 'Block' }
                }
                Mock Get-Content {
                    # Only 3 drops from probe IP in the last 10 minutes
                    1..3 | foreach {
                        $ts = (Get-Date).AddSeconds(-$_).ToString('yyyy-MM-dd HH:mm:ss')
                        "$ts DROP TCP 10.0.0.1 10.0.0.2 54321 443 0 RECEIVE"
                    }
                }
                Mock Get-NetFirewallRule { $null }
            }

            It 'returns true (firewall is healthy)' {
                $result = Test-WindowsFirewallHealthProbe -ProbeIP '10.0.0.1'
                $result | Should -BeTrue
            }

            It 'does not create a temp rule' {
                Test-WindowsFirewallHealthProbe -ProbeIP '10.0.0.1'
                Should -Invoke New-WindowsFirewallTempRule -Times 0
            }
        }

        Context 'When 5+ drops from the probe IP and no temp rule exists' {
            BeforeAll {
                Mock Get-CimInstance {
                    [pscustomobject]@{ LastBootUpTime = (Get-Date).AddHours(-3) }
                }
                Mock Get-ChildItem {
                    [pscustomobject]@{ LastWriteTime = (Get-Date).AddMinutes(-20) }
                }
                Mock Get-NetFirewallProfile {
                    [pscustomobject]@{ DefaultInboundAction = 'Block' }
                }
                Mock Get-Content { $script:recentDropLines }
                Mock Get-NetFirewallRule { $null }
            }

            It 'returns false (firewall is not healthy)' {
                $result = Test-WindowsFirewallHealthProbe -ProbeIP '10.0.0.1' -Confirm:$false
                $result | Should -BeFalse
            }

            It 'creates a temporary allow rule for the probe IP' {
                Test-WindowsFirewallHealthProbe -ProbeIP '10.0.0.1' -Confirm:$false
                Should -Invoke New-WindowsFirewallTempRule -Times 1
            }

            It 'does not call Set-NetFirewallProfile' {
                Test-WindowsFirewallHealthProbe -ProbeIP '10.0.0.1' -Confirm:$false
                Should -Invoke Set-NetFirewallProfile -Times 0
            }
        }

        Context 'When 5+ drops from the probe IP only match the port outside the destination port' {
            BeforeAll {
                Mock Get-CimInstance {
                    [pscustomobject]@{ LastBootUpTime = (Get-Date).AddHours(-3) }
                }
                Mock Get-ChildItem {
                    [pscustomobject]@{ LastWriteTime = (Get-Date).AddMinutes(-20) }
                }
                Mock Get-NetFirewallProfile {
                    [pscustomobject]@{ DefaultInboundAction = 'Block' }
                }
                Mock Get-Content {
                    1..10 | foreach {
                        $ts = (Get-Date).AddSeconds(-$_).ToString('yyyy-MM-dd HH:mm:ss')
                        # 443 is the source port, or part of the destination port or an address
                        "$ts DROP TCP 10.0.0.1 10.0.0.2 443 54321 0 RECEIVE"
                        "$ts DROP TCP 10.0.0.1 10.0.0.2 54321 4433 0 RECEIVE"
                        "$ts DROP TCP 10.0.0.1 10.0.4.43 54321 8080 0 RECEIVE"
                    }
                }
                Mock Get-NetFirewallRule { $null }
            }

            It 'returns true (firewall is healthy)' {
                $result = Test-WindowsFirewallHealthProbe -ProbeIP '10.0.0.1' -Confirm:$false
                $result | Should -BeTrue
            }

            It 'does not create a temp rule' {
                Test-WindowsFirewallHealthProbe -ProbeIP '10.0.0.1' -Confirm:$false
                Should -Invoke New-WindowsFirewallTempRule -Times 0
            }
        }

        Context 'When 5+ drops from the probe IP and a temp rule already exists' {
            BeforeAll {
                Mock Get-CimInstance {
                    [pscustomobject]@{ LastBootUpTime = (Get-Date).AddHours(-3) }
                }
                Mock Get-ChildItem {
                    [pscustomobject]@{ LastWriteTime = (Get-Date).AddMinutes(-20) }
                }
                Mock Get-NetFirewallProfile {
                    [pscustomobject]@{ DefaultInboundAction = 'Block' }
                }
                Mock Get-Content { $script:recentDropLines }
                # The temp rule already exists
                Mock Get-NetFirewallRule {
                    [pscustomobject]@{ Name = 'Allow_HealthCheck_443_Temp' }
                }
            }

            It 'returns false (firewall is not healthy)' {
                $result = Test-WindowsFirewallHealthProbe -ProbeIP '10.0.0.1' -Confirm:$false
                $result | Should -BeFalse
            }

            It 'disables the inbound action on the specified profile' {
                Test-WindowsFirewallHealthProbe -ProbeIP '10.0.0.1' -Confirm:$false
                Should -Invoke Set-NetFirewallProfile -Times 1 `
                    -ParameterFilter { $DefaultInboundAction -eq 'Allow' }
            }

            It 'does not create another temp rule' {
                Test-WindowsFirewallHealthProbe -ProbeIP '10.0.0.1' -Confirm:$false
                Should -Invoke New-WindowsFirewallTempRule -Times 0
            }
        }

        Context 'When the firewall profile is already set to Allow inbound' {
            BeforeAll {
                Mock Get-CimInstance {
                    [pscustomobject]@{ LastBootUpTime = (Get-Date).AddHours(-3) }
                }
                Mock Get-ChildItem {
                    [pscustomobject]@{ LastWriteTime = (Get-Date).AddMinutes(-20) }
                }
                Mock Get-NetFirewallProfile {
                    [pscustomobject]@{ DefaultInboundAction = 'Allow' }
                }
                Mock Get-NetFirewallRule { $null }
            }

            It 'returns true without reading the log' {
                $result = Test-WindowsFirewallHealthProbe -ProbeIP '10.0.0.1'
                $result | Should -BeTrue
                Should -Invoke Get-Content -Times 0
            }
        }
    }
}
