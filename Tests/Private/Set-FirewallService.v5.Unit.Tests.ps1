#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)[/\\]Tests\b.*', '$1/$1.psd1'
    $moduleName   = $manifestPath -replace '.*[/\\]|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'Set-FirewallService' {
        BeforeAll {
            $script:resultList = [System.Collections.Generic.List[pscustomobject]]::new()
            Mock Start-Service {}
            Mock Set-Service   {}
        }

        BeforeEach {
            $script:resultList.Clear()
        }

        Context 'When the service is already running with the correct startup type' {
            BeforeAll {
                Mock Get-Service {
                    [pscustomobject]@{ Status = 'Running'; StartType = 'Automatic' }
                }
            }

            It 'records NoChange' {
                Set-FirewallService -ServiceName 'mpssvc' -StartupType 'Automatic' `
                    -ResultList $script:resultList
                $script:resultList[0].Action | Should -Be 'NoChange'
            }

            It 'does not call Start-Service or Set-Service' {
                Set-FirewallService -ServiceName 'mpssvc' -StartupType 'Automatic' `
                    -ResultList $script:resultList
                Should -Invoke Start-Service -Times 0
                Should -Invoke Set-Service   -Times 0
            }
        }

        Context 'When the service is stopped and Test mode is on' {
            BeforeAll {
                Mock Get-Service {
                    [pscustomobject]@{ Status = 'Stopped'; StartType = 'Disabled' }
                }
            }

            It 'records Update with Configured = false' {
                Set-FirewallService -ServiceName 'mpssvc' -StartupType 'Automatic' `
                    -Test -ResultList $script:resultList
                $script:resultList[0].Action    | Should -Be 'Update'
                $script:resultList[0].Configured | Should -BeFalse
            }

            It 'captures Status and StartupType changes' {
                Set-FirewallService -ServiceName 'mpssvc' -StartupType 'Automatic' `
                    -Test -ResultList $script:resultList
                $script:resultList[0].Changes['Status'].From     | Should -Be 'Stopped'
                $script:resultList[0].Changes['Status'].To       | Should -Be 'Running'
                $script:resultList[0].Changes['StartupType'].From | Should -Be 'Disabled'
                $script:resultList[0].Changes['StartupType'].To   | Should -Be 'Automatic'
            }

            It 'does not call Start-Service or Set-Service' {
                Set-FirewallService -ServiceName 'mpssvc' -StartupType 'Automatic' `
                    -Test -ResultList $script:resultList
                Should -Invoke Start-Service -Times 0
                Should -Invoke Set-Service   -Times 0
            }
        }

        Context 'When the service is stopped and Test mode is off' {
            BeforeAll {
                Mock Get-Service {
                    [pscustomobject]@{ Status = 'Stopped'; StartType = 'Manual' }
                }
            }

            It 'calls Start-Service and Set-Service' {
                Set-FirewallService -ServiceName 'mpssvc' -StartupType 'Automatic' `
                    -ResultList $script:resultList -Confirm:$false
                Should -Invoke Start-Service -Times 1
                Should -Invoke Set-Service   -Times 1
            }

            It 'records Update with Configured = true' {
                Set-FirewallService -ServiceName 'mpssvc' -StartupType 'Automatic' `
                    -ResultList $script:resultList -Confirm:$false
                $script:resultList[0].Action    | Should -Be 'Update'
                $script:resultList[0].Configured | Should -BeTrue
            }
        }

        Context 'When only the startup type needs changing' {
            BeforeAll {
                Mock Get-Service {
                    [pscustomobject]@{ Status = 'Running'; StartType = 'Manual' }
                }
            }

            It 'captures only the StartupType change' {
                Set-FirewallService -ServiceName 'mpssvc' -StartupType 'Automatic' `
                    -Test -ResultList $script:resultList
                $script:resultList[0].Changes.ContainsKey('StartupType') | Should -BeTrue
                $script:resultList[0].Changes.ContainsKey('Status')      | Should -BeFalse
            }
        }
    }
}
