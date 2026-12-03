#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

[Diagnostics.CodeAnalysis.SuppressMessageAttribute(
    'PSUseDeclaredVarsMoreThanAssignments', '',
    Justification = 'Pester variables assigned in BeforeAll are used by It blocks and mocks at runtime')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute(
    'PSAvoidGlobalVars', '',
    Justification = 'Mocks of native commands must set the global LASTEXITCODE that the function checks')]
param ()

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)[/\\]Tests\b.*', '$1/$1.psd1'
    $moduleName = $manifestPath -replace '.*[/\\]|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'Set-WindowsFirewallAuditPolicy' {
        BeforeAll {
            Mock auditpol.exe {
                $global:LASTEXITCODE = 0
                'The command was successfully executed.'
            }
        }

        AfterAll {
            $global:LASTEXITCODE = 0
        }

        Context 'When both success and failure auditing are requested' {
            BeforeAll {
                $setParams = @{
                    Subcategory  = 'Filtering Platform Connection'
                    AuditSuccess = $true
                    AuditFailure = $true
                }
                Set-WindowsFirewallAuditPolicy @setParams
            }

            It 'should set the policy for the requested subcategory' {
                Should -Invoke auditpol.exe -Exactly -Scope Context -ParameterFilter {
                    $args -contains '/set' -and $args -contains '/subcategory:Filtering Platform Connection'
                }
            }

            It 'should enable success auditing' {
                Should -Invoke auditpol.exe -Exactly -Scope Context -ParameterFilter {
                    $args -contains '/success:enable'
                }
            }

            It 'should enable failure auditing' {
                Should -Invoke auditpol.exe -Exactly -Scope Context -ParameterFilter {
                    $args -contains '/failure:enable'
                }
            }
        }

        Context 'When neither success nor failure auditing is requested' {
            BeforeAll {
                Set-WindowsFirewallAuditPolicy -Subcategory 'Filtering Platform Packet Drop'
            }

            It 'should disable success auditing' {
                Should -Invoke auditpol.exe -Exactly -Scope Context -ParameterFilter {
                    $args -contains '/success:disable'
                }
            }

            It 'should disable failure auditing' {
                Should -Invoke auditpol.exe -Exactly -Scope Context -ParameterFilter {
                    $args -contains '/failure:disable'
                }
            }
        }

        Context 'When a captured policy is piped in to restore it' {
            BeforeAll {
                [pscustomobject]@{
                    Subcategory  = 'Filtering Platform Connection'
                    AuditSuccess = $true
                    AuditFailure = $false
                } | Set-WindowsFirewallAuditPolicy
            }

            It 'should restore the policy for the captured subcategory' {
                Should -Invoke auditpol.exe -Exactly -Scope Context -ParameterFilter {
                    $args -contains '/subcategory:Filtering Platform Connection'
                }
            }

            It 'should restore the captured success setting' {
                Should -Invoke auditpol.exe -Exactly -Scope Context -ParameterFilter {
                    $args -contains '/success:enable'
                }
            }

            It 'should restore the captured failure setting' {
                Should -Invoke auditpol.exe -Exactly -Scope Context -ParameterFilter {
                    $args -contains '/failure:disable'
                }
            }
        }

        Context 'When several captured policies are piped in' {
            BeforeAll {
                @(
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
                ) | Set-WindowsFirewallAuditPolicy
            }

            It 'should call auditpol once per policy' {
                Should -Invoke auditpol.exe -Times 2 -Exactly -Scope Context
            }
        }

        Context 'When WhatIf is supplied' {
            BeforeAll {
                $whatIfParams = @{
                    Subcategory  = 'Filtering Platform Connection'
                    AuditSuccess = $true
                    WhatIf       = $true
                }
                Set-WindowsFirewallAuditPolicy @whatIfParams
            }

            It 'should not change the audit policy' {
                Should -Invoke auditpol.exe -Times 0 -Scope Context
            }
        }

        Context 'When auditpol exits with a non-zero exit code' {
            BeforeAll {
                Mock auditpol.exe {
                    $global:LASTEXITCODE = 87
                    'Error 0x00000057 occurred:'
                    'The parameter is incorrect.'
                }
            }

            It 'should throw naming the subcategory' {
                $expected = "Unable to set the audit policy for subcategory 'Filtering Platform Connection':*"
                {Set-WindowsFirewallAuditPolicy -Subcategory 'Filtering Platform Connection'} |
                    Should -Throw -ExpectedMessage $expected
            }

            It 'should include the auditpol exit code in the error' {
                {Set-WindowsFirewallAuditPolicy -Subcategory 'Filtering Platform Connection'} |
                    Should -Throw -ExpectedMessage '*exited with code 87*'
            }
        }

        Context 'When checking the parameters' {
            BeforeAll {
                $command = Get-Command Set-WindowsFirewallAuditPolicy
            }

            It 'should require a subcategory' {
                $command | Should -HaveParameter 'Subcategory' -Mandatory
            }

            It 'should support WhatIf' {
                $command | Should -HaveParameter 'WhatIf'
            }
        }
    }
}
