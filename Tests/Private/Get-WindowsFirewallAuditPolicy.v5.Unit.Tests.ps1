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
    Describe 'Get-WindowsFirewallAuditPolicy' {
        BeforeAll {
            Mock Write-Warning {}

            $auditpolHeader = 'Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,' +
                'Setting Value'
            $connectionGuid = '{0CCE9226-69AE-11D9-BED3-505054503030}'
            $packetDropGuid = '{0CCE9225-69AE-11D9-BED3-505054503030}'
        }

        AfterAll {
            $global:LASTEXITCODE = 0
        }

        Context 'When the subcategory audits both success and failure' {
            BeforeAll {
                $bothCsv = @(
                    $auditpolHeader
                    "HOST01,System,Filtering Platform Connection,$connectionGuid,Success and Failure,3"
                    ''
                )
                Mock auditpol.exe {
                    $global:LASTEXITCODE = 0
                    $bothCsv
                }

                $result = Get-WindowsFirewallAuditPolicy -Subcategory 'Filtering Platform Connection'
            }

            It 'should report <Property> as <Expected>' -ForEach @(
                @{Property = 'Subcategory' ; Expected = 'Filtering Platform Connection'}
                @{Property = 'AuditSuccess'; Expected = $true}
                @{Property = 'AuditFailure'; Expected = $true}
            ) {
                $result.$Property | Should -Be $Expected
            }

            It 'should ask auditpol for machine readable output' {
                Should -Invoke auditpol.exe -Exactly -Scope Context -ParameterFilter {
                    $args -contains '/get' -and $args -contains '/r'
                }
            }

            It 'should ask auditpol about the requested subcategory' {
                Should -Invoke auditpol.exe -Exactly -Scope Context -ParameterFilter {
                    $args -contains '/subcategory:Filtering Platform Connection'
                }
            }

            It 'should not warn' {
                Should -Invoke Write-Warning -Times 0 -Scope Context
            }
        }

        Context 'When the subcategory audits success only' {
            BeforeAll {
                $successCsv = @(
                    $auditpolHeader
                    "HOST01,System,Filtering Platform Connection,$connectionGuid,Success,1"
                )
                Mock auditpol.exe {
                    $global:LASTEXITCODE = 0
                    $successCsv
                }

                $result = Get-WindowsFirewallAuditPolicy -Subcategory 'Filtering Platform Connection'
            }

            It 'should report <Property> as <Expected>' -ForEach @(
                @{Property = 'AuditSuccess'; Expected = $true}
                @{Property = 'AuditFailure'; Expected = $false}
            ) {
                $result.$Property | Should -Be $Expected
            }
        }

        Context 'When the subcategory audits failure only' {
            BeforeAll {
                $failureCsv = @(
                    $auditpolHeader
                    "HOST01,System,Filtering Platform Packet Drop,$packetDropGuid,Failure,2"
                )
                Mock auditpol.exe {
                    $global:LASTEXITCODE = 0
                    $failureCsv
                }

                $result = Get-WindowsFirewallAuditPolicy -Subcategory 'Filtering Platform Packet Drop'
            }

            It 'should report <Property> as <Expected>' -ForEach @(
                @{Property = 'AuditSuccess'; Expected = $false}
                @{Property = 'AuditFailure'; Expected = $true}
            ) {
                $result.$Property | Should -Be $Expected
            }
        }

        Context 'When the subcategory is not audited' {
            BeforeAll {
                $noAuditingCsv = @(
                    $auditpolHeader
                    "HOST01,System,Filtering Platform Packet Drop,$packetDropGuid,No Auditing,0"
                )
                Mock auditpol.exe {
                    $global:LASTEXITCODE = 0
                    $noAuditingCsv
                }

                $result = Get-WindowsFirewallAuditPolicy -Subcategory 'Filtering Platform Packet Drop'
            }

            It 'should report <Property> as <Expected>' -ForEach @(
                @{Property = 'AuditSuccess'; Expected = $false}
                @{Property = 'AuditFailure'; Expected = $false}
            ) {
                $result.$Property | Should -Be $Expected
            }
        }

        Context 'When several subcategories are piped in' {
            BeforeAll {
                $pipelineCsv = @(
                    $auditpolHeader
                    "HOST01,System,Filtering Platform Connection,$connectionGuid,Success and Failure,3"
                )
                Mock auditpol.exe {
                    $global:LASTEXITCODE = 0
                    $pipelineCsv
                }

                $result = @('Filtering Platform Connection', 'Filtering Platform Packet Drop') |
                    Get-WindowsFirewallAuditPolicy
            }

            It 'should return one policy per subcategory' {
                $result | Should -HaveCount 2
            }

            It 'should label each policy with the subcategory it was asked about' {
                $result.Subcategory | Should -Be @(
                    'Filtering Platform Connection'
                    'Filtering Platform Packet Drop'
                )
            }

            It 'should call auditpol once per subcategory' {
                Should -Invoke auditpol.exe -Times 2 -Exactly -Scope Context
            }
        }

        Context 'When auditpol exits with a non-zero exit code' {
            BeforeAll {
                Mock auditpol.exe {
                    $global:LASTEXITCODE = 87
                    'Error 0x00000057 occurred:'
                    'The parameter is incorrect.'
                }

                $result = Get-WindowsFirewallAuditPolicy -Subcategory 'Not A Subcategory'
            }

            It 'should return nothing rather than an unusable policy' {
                $result | Should -BeNullOrEmpty
            }

            It 'should warn naming the subcategory and the exit code' {
                Should -Invoke Write-Warning -Exactly -Scope Context -ParameterFilter {
                    $Message -like "*'Not A Subcategory'*exited with code 87*"
                }
            }
        }
    }
}
