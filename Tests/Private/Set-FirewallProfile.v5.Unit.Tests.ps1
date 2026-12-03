#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)[/\\]Tests\b.*', '$1/$1.psd1'
    $moduleName   = $manifestPath -replace '.*[/\\]|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'Set-FirewallProfile' {
        BeforeAll {
            $script:resultList = [System.Collections.Generic.List[pscustomobject]]::new()

            $script:desiredSettings = [pscustomobject]@{
                Enabled                 = $true
                DefaultInboundAction    = 'Block'
                DefaultOutboundAction   = 'Allow'
                AllowLocalFirewallRules = $true
                NotifyOnListen          = 'False'
                LogBlocked              = 'True'
                LogAllowed              = 'True'
                LogFileName             = '%systemroot%\system32\LogFiles\Firewall\pfirewall.log'
                LogMaxSizeKilobytes     = 8192
            }

            # Shadow the CDXML cmdlet with a permissive wrapper so Pester's mock proxy does
            # not fail on NetSecurity enum type coercion (GpoBoolean, Action, etc.) when
            # Set-FirewallProfile splats $policyDiff with plain PowerShell values.
            function Set-NetFirewallProfile {
                [CmdletBinding()]
                param(
                    [string]$Name,
                    [string]$PolicyStore,
                    [object]$Enabled,
                    [string]$DefaultInboundAction,
                    [string]$DefaultOutboundAction,
                    [object]$AllowLocalFirewallRules,
                    [string]$NotifyOnListen,
                    [string]$LogBlocked,
                    [string]$LogAllowed,
                    [string]$LogFileName,
                    [long]$LogMaxSizeKilobytes
                )
            }

            Mock Set-NetFirewallProfile {}
        }

        BeforeEach {
            $script:resultList.Clear()
        }

        Context 'When the current profile already matches the desired settings' {
            BeforeAll {
                Mock Get-NetFirewallProfile {
                    [pscustomobject]@{
                        Enabled                 = $true
                        DefaultInboundAction    = 'Block'
                        DefaultOutboundAction   = 'Allow'
                        AllowLocalFirewallRules = $true
                        NotifyOnListen          = 'False'
                        LogBlocked              = 'True'
                        LogAllowed              = 'True'
                        LogFileName             = '%systemroot%\system32\LogFiles\Firewall\pfirewall.log'
                        LogMaxSizeKilobytes     = 8192
                    }
                }
            }

            It 'records NoChange' {
                $setFirewallProfileSplat = @{
                    NetworkProfile = 'Domain'
                    Settings       = $script:desiredSettings
                    ResultList     = $script:resultList
                }
                Set-FirewallProfile @setFirewallProfileSplat
                $script:resultList[0].Action            | Should -Be 'NoChange'
                $script:resultList[0].AlreadyConfigured | Should -BeTrue
            }

            It 'does not call Set-NetFirewallProfile' {
                $setFirewallProfileSplat = @{
                    NetworkProfile = 'Domain'
                    Settings       = $script:desiredSettings
                    ResultList     = $script:resultList
                }
                Set-FirewallProfile @setFirewallProfileSplat
                Should -Invoke Set-NetFirewallProfile -Times 0
            }
        }

        Context 'When the profile differs and Test mode is on' {
            BeforeAll {
                Mock Get-NetFirewallProfile {
                    [pscustomobject]@{
                        Enabled                 = $false
                        DefaultInboundAction    = 'Allow'
                        DefaultOutboundAction   = 'Allow'
                        AllowLocalFirewallRules = $true
                        NotifyOnListen          = 'False'
                        LogBlocked              = 'True'
                        LogAllowed              = 'True'
                        LogFileName             = '%systemroot%\system32\LogFiles\Firewall\pfirewall.log'
                        LogMaxSizeKilobytes     = 8192
                    }
                }
            }

            It 'records Update with Configured = false' {
                $setFirewallProfileSplat = @{
                    NetworkProfile = 'Domain'
                    Settings       = $script:desiredSettings
                    ResultList     = $script:resultList
                    Test           = $true
                }
                Set-FirewallProfile @setFirewallProfileSplat
                $script:resultList[0].Action    | Should -Be 'Update'
                $script:resultList[0].Configured | Should -BeFalse
            }

            It 'captures property changes' {
                $setFirewallProfileSplat = @{
                    NetworkProfile = 'Domain'
                    Settings       = $script:desiredSettings
                    ResultList     = $script:resultList
                    Test           = $true
                }
                Set-FirewallProfile @setFirewallProfileSplat
                $script:resultList[0].Changes.Count | Should -BeGreaterThan 0
            }

            It 'does not call Set-NetFirewallProfile' {
                $setFirewallProfileSplat = @{
                    NetworkProfile = 'Domain'
                    Settings       = $script:desiredSettings
                    ResultList     = $script:resultList
                    Test           = $true
                }
                Set-FirewallProfile @setFirewallProfileSplat
                Should -Invoke Set-NetFirewallProfile -Times 0
            }
        }

        Context 'When the profile differs and Test mode is off' {
            BeforeAll {
                Mock Get-NetFirewallProfile {
                    [pscustomobject]@{
                        Enabled                 = $false
                        DefaultInboundAction    = 'Allow'
                        DefaultOutboundAction   = 'Allow'
                        AllowLocalFirewallRules = $true
                        NotifyOnListen          = 'False'
                        LogBlocked              = 'True'
                        LogAllowed              = 'True'
                        LogFileName             = '%systemroot%\system32\LogFiles\Firewall\pfirewall.log'
                        LogMaxSizeKilobytes     = 8192
                    }
                }
            }

            It 'calls Set-NetFirewallProfile with PersistentStore' {
                $setFirewallProfileSplat = @{
                    NetworkProfile = 'Domain'
                    Settings       = $script:desiredSettings
                    ResultList     = $script:resultList
                    Confirm        = $false
                }
                Set-FirewallProfile @setFirewallProfileSplat
                Should -Invoke Set-NetFirewallProfile -Times 1 `
                    -ParameterFilter { $PolicyStore -eq 'PersistentStore' }
            }

            It 'records Update with Configured = true' {
                $setFirewallProfileSplat = @{
                    NetworkProfile = 'Domain'
                    Settings       = $script:desiredSettings
                    ResultList     = $script:resultList
                    Confirm        = $false
                }
                Set-FirewallProfile @setFirewallProfileSplat
                $script:resultList[0].Action    | Should -Be 'Update'
                $script:resultList[0].Configured | Should -BeTrue
            }
        }
    }
}
