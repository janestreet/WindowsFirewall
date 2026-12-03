#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

[Diagnostics.CodeAnalysis.SuppressMessageAttribute(
    'PSUseDeclaredVarsMoreThanAssignments', '',
    Justification = 'Pester variables assigned in BeforeAll are used by It blocks and mocks at runtime')]
param ()

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)[/\\]Tests\b.*', '$1/$1.psd1'
    $moduleName = $manifestPath -replace '.*[/\\]|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'Stop-WindowsFirewallAuditLogging' {
        BeforeAll {
            Mock Write-Warning {}
            Mock Test-Administrator {$true}
            Mock Set-WindowsFirewallAuditPolicy {}
        }

        AfterAll {
            $script:originalAuditPolicy = $null
            $script:auditingStartTime = $null
        }

        Context 'When checking the module surface' {
            It 'should be exported by the module' {
                (Get-Module 'WindowsFirewall').ExportedFunctions.Keys |
                    Should -Contain 'Stop-WindowsFirewallAuditLogging'
            }

            It 'should support WhatIf' {
                Get-Command Stop-WindowsFirewallAuditLogging | Should -HaveParameter 'WhatIf'
            }
        }

        Context 'When auditing was started in this session' {
            BeforeAll {
                # Connection auditing was on beforehand and packet drop auditing was off, so a faithful
                # restore is distinguishable from a blanket disable
                $script:originalAuditPolicy = @(
                    [pscustomobject]@{
                        Subcategory  = 'Filtering Platform Connection'
                        AuditSuccess = $true
                        AuditFailure = $true
                    }
                    [pscustomobject]@{
                        Subcategory  = 'Filtering Platform Packet Drop'
                        AuditSuccess = $false
                        AuditFailure = $false
                    }
                )
                $script:auditingStartTime = [datetime]::new(2026, 1, 1, 10, 0, 0)

                Stop-WindowsFirewallAuditLogging
            }

            It 'should put back the subcategory that was being audited' {
                Should -Invoke Set-WindowsFirewallAuditPolicy -Exactly -Scope Context -ParameterFilter {
                    $Subcategory -eq 'Filtering Platform Connection' -and $AuditSuccess -and $AuditFailure
                }
            }

            It 'should leave the subcategory that was not being audited switched off' {
                Should -Invoke Set-WindowsFirewallAuditPolicy -Exactly -Scope Context -ParameterFilter {
                    $Subcategory -eq 'Filtering Platform Packet Drop' -and
                    -not $AuditSuccess -and -not $AuditFailure
                }
            }

            It 'should only change the audit policy for the captured subcategories' {
                Should -Invoke Set-WindowsFirewallAuditPolicy -Times 2 -Exactly -Scope Context
            }

            It 'should not warn about a missing snapshot' {
                Should -Invoke Write-Warning -Times 0 -Scope Context -ParameterFilter {
                    $Message -like 'No existing audit policy*'
                }
            }

            It 'should forget the snapshot so auditing can be started again' {
                $script:originalAuditPolicy | Should -BeNullOrEmpty
            }

            It 'should forget when auditing started' {
                $script:auditingStartTime | Should -BeNullOrEmpty
            }
        }

        Context 'When auditing was started in another session' {
            BeforeAll {
                $script:originalAuditPolicy = $null

                Stop-WindowsFirewallAuditLogging
            }

            It 'should warn that auditing is being disabled rather than restored' {
                Should -Invoke Write-Warning -Exactly -Scope Context -ParameterFilter {
                    $Message -like 'No existing audit policy was recorded*'
                }
            }

            It 'should disable success and failure auditing for <_>' -ForEach @(
                'Filtering Platform Connection'
                'Filtering Platform Packet Drop'
            ) {
                $subcategoryName = $_
                Should -Invoke Set-WindowsFirewallAuditPolicy -Exactly -Scope Context -ParameterFilter {
                    $Subcategory -eq $subcategoryName -and -not $AuditSuccess -and -not $AuditFailure
                }
            }

            It 'should only change the audit policy for the two subcategories' {
                Should -Invoke Set-WindowsFirewallAuditPolicy -Times 2 -Exactly -Scope Context
            }
        }

        Context 'When restoring the audit policy fails' {
            BeforeAll {
                $script:originalAuditPolicy = [pscustomobject]@{
                    Subcategory  = 'Filtering Platform Connection'
                    AuditSuccess = $true
                    AuditFailure = $true
                }

                Mock Set-WindowsFirewallAuditPolicy {throw 'auditpol exited with code 1'}
            }

            AfterAll {
                $script:originalAuditPolicy = $null
            }

            It 'should surface the failure' {
                {Stop-WindowsFirewallAuditLogging} | Should -Throw -ExpectedMessage '*auditpol exited with code 1*'
            }

            It 'should keep the captured policy so the restore can be retried' {
                $script:originalAuditPolicy | Should -Not -BeNullOrEmpty
            }
        }

        Context 'When the caller is not a local administrator' {
            BeforeAll {
                Mock Test-Administrator {$false}
            }

            It 'should throw explaining administrator rights are needed' {
                $expected = 'You must be a local administrator to change the audit policy'
                {Stop-WindowsFirewallAuditLogging} | Should -Throw -ExpectedMessage $expected
            }

            It 'should not change the audit policy' {
                Should -Invoke Set-WindowsFirewallAuditPolicy -Times 0 -Scope Context
            }
        }

        Context 'When WhatIf is supplied' {
            BeforeAll {
                $script:originalAuditPolicy = [pscustomobject]@{
                    Subcategory  = 'Filtering Platform Connection'
                    AuditSuccess = $true
                    AuditFailure = $true
                }

                Stop-WindowsFirewallAuditLogging -WhatIf
            }

            AfterAll {
                $script:originalAuditPolicy = $null
            }

            It 'should not change the audit policy' {
                Should -Invoke Set-WindowsFirewallAuditPolicy -Times 0 -Scope Context
            }

            It 'should keep the captured policy so a real stop can still restore it' {
                $script:originalAuditPolicy | Should -Not -BeNullOrEmpty
            }
        }
    }
}
