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
    Describe 'Start-WindowsFirewallAuditLogging' {
        BeforeAll {
            Mock Write-Warning {}
            Mock Test-Administrator {$true}
            Mock Set-WindowsFirewallAuditPolicy {}

            # The pre-existing policy has auditing switched off, so a restore is easy to tell apart from
            # the enable calls
            Mock Get-WindowsFirewallAuditPolicy {
                [pscustomobject]@{
                    Subcategory  = $Subcategory
                    AuditSuccess = $false
                    AuditFailure = $false
                }
            }
        }

        AfterAll {
            $script:originalAuditPolicy = $null
            $script:auditingStartTime = $null
        }

        Context 'When checking the module surface' {
            It 'should be exported by the module' {
                (Get-Module 'WindowsFirewall').ExportedFunctions.Keys |
                    Should -Contain 'Start-WindowsFirewallAuditLogging'
            }

            It 'should support WhatIf' {
                Get-Command Start-WindowsFirewallAuditLogging | Should -HaveParameter 'WhatIf'
            }
        }

        Context 'When auditing is not already running' {
            BeforeAll {
                $script:originalAuditPolicy = $null
                $script:auditingStartTime = $null

                Start-WindowsFirewallAuditLogging
            }

            AfterAll {
                $script:originalAuditPolicy = $null
                $script:auditingStartTime = $null
            }

            It 'should snapshot the current policy for <_>' -ForEach @(
                'Filtering Platform Connection'
                'Filtering Platform Packet Drop'
            ) {
                $subcategoryName = $_
                Should -Invoke Get-WindowsFirewallAuditPolicy -Exactly -Scope Context -ParameterFilter {
                    $Subcategory -eq $subcategoryName
                }
            }

            It 'should enable success and failure auditing for <_>' -ForEach @(
                'Filtering Platform Connection'
                'Filtering Platform Packet Drop'
            ) {
                $subcategoryName = $_
                Should -Invoke Set-WindowsFirewallAuditPolicy -Exactly -Scope Context -ParameterFilter {
                    $Subcategory -eq $subcategoryName -and $AuditSuccess -and $AuditFailure
                }
            }

            It 'should only change the audit policy for the two subcategories' {
                Should -Invoke Set-WindowsFirewallAuditPolicy -Times 2 -Exactly -Scope Context
            }

            It 'should keep the captured policy so it can be restored later' {
                $script:originalAuditPolicy | Should -HaveCount 2
            }

            It 'should record when auditing started so traffic can be searched from there' {
                $script:auditingStartTime | Should -BeOfType 'datetime'
            }

            It 'should warn how verbose the auditing is' {
                Should -Invoke Write-Warning -Exactly -Scope Context -ParameterFilter {
                    $Message -like 'Filtering Platform auditing is now enabled*'
                }
            }
        }

        Context 'When auditing is already running' {
            BeforeAll {
                $script:originalAuditPolicy = [pscustomobject]@{
                    Subcategory  = 'Filtering Platform Connection'
                    AuditSuccess = $false
                    AuditFailure = $false
                }

                Start-WindowsFirewallAuditLogging
            }

            AfterAll {
                $script:originalAuditPolicy = $null
            }

            It 'should warn that it is already running' {
                Should -Invoke Write-Warning -Exactly -Scope Context -ParameterFilter {
                    $Message -like 'Audit logging is already running*'
                }
            }

            It 'should not take a new snapshot of the audit policy' {
                Should -Invoke Get-WindowsFirewallAuditPolicy -Times 0 -Scope Context
            }

            It 'should not touch the audit policy' {
                Should -Invoke Set-WindowsFirewallAuditPolicy -Times 0 -Scope Context
            }

            It 'should keep the original snapshot' {
                $script:originalAuditPolicy.Subcategory | Should -Be 'Filtering Platform Connection'
            }
        }

        Context 'When the current audit policy cannot be fully captured' {
            BeforeAll {
                $script:originalAuditPolicy = $null

                # Only one of the two subcategories can be read, so the snapshot is incomplete
                Mock Get-WindowsFirewallAuditPolicy {} -ParameterFilter {
                    $Subcategory -eq 'Filtering Platform Packet Drop'
                }
            }

            It 'should throw rather than enable auditing it cannot undo' {
                {Start-WindowsFirewallAuditLogging} |
                    Should -Throw -ExpectedMessage 'Unable to snapshot the current audit policy*'
            }

            It 'should not change the audit policy' {
                Should -Invoke Set-WindowsFirewallAuditPolicy -Times 0 -Scope Context
            }

            It 'should not record a snapshot' {
                $script:originalAuditPolicy | Should -BeNullOrEmpty
            }
        }

        Context 'When enabling auditing fails part way through' {
            BeforeAll {
                $script:originalAuditPolicy = $null
                $script:auditingStartTime = $null

                # Only the enable calls fail, so the rollback still goes through the default mock
                Mock Set-WindowsFirewallAuditPolicy {throw 'auditpol exited with code 1'} -ParameterFilter {
                    $AuditSuccess -or $AuditFailure
                }
            }

            It 'should surface the failure' {
                {Start-WindowsFirewallAuditLogging} |
                    Should -Throw -ExpectedMessage '*auditpol exited with code 1*'
            }

            It 'should roll the audit policy back to what it was' {
                Should -Invoke Set-WindowsFirewallAuditPolicy -Times 2 -Exactly -Scope Context -ParameterFilter {
                    -not $AuditSuccess -and -not $AuditFailure
                }
            }

            It 'should not record a snapshot, so a later start is not blocked' {
                $script:originalAuditPolicy | Should -BeNullOrEmpty
            }

            It 'should not record a start time' {
                $script:auditingStartTime | Should -BeNullOrEmpty
            }

            It 'should not warn that auditing is now enabled' {
                Should -Invoke Write-Warning -Times 0 -Scope Context -ParameterFilter {
                    $Message -like 'Filtering Platform auditing is now enabled*'
                }
            }
        }

        Context 'When the caller is not a local administrator' {
            BeforeAll {
                $script:originalAuditPolicy = $null

                Mock Test-Administrator {$false}
            }

            It 'should throw explaining administrator rights are needed' {
                $expected = 'You must be a local administrator to change the audit policy'
                {Start-WindowsFirewallAuditLogging} | Should -Throw -ExpectedMessage $expected
            }

            It 'should not read the audit policy' {
                Should -Invoke Get-WindowsFirewallAuditPolicy -Times 0 -Scope Context
            }

            It 'should not change the audit policy' {
                Should -Invoke Set-WindowsFirewallAuditPolicy -Times 0 -Scope Context
            }
        }

        Context 'When WhatIf is supplied' {
            BeforeAll {
                $script:originalAuditPolicy = $null

                Start-WindowsFirewallAuditLogging -WhatIf
            }

            It 'should not capture the current audit policy' {
                Should -Invoke Get-WindowsFirewallAuditPolicy -Times 0 -Scope Context
            }

            It 'should not change the audit policy' {
                Should -Invoke Set-WindowsFirewallAuditPolicy -Times 0 -Scope Context
            }

            It 'should not record a snapshot' {
                $script:originalAuditPolicy | Should -BeNullOrEmpty
            }
        }
    }
}
