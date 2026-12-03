#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

[Diagnostics.CodeAnalysis.SuppressMessageAttribute(
    'PSUseDeclaredVarsMoreThanAssignments', '',
    Justification = 'Pester variables assigned in BeforeAll are used by It blocks at runtime')]
param ()

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)[/\\]Tests\b.*', '$1/$1.psd1'
    $moduleName = $manifestPath -replace '.*[/\\]|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'ConvertTo-WindowsFirewallPackageSid' {
        Context 'When the value is already a package SID' {
            It 'should return it unchanged' {
                $packageSid = 'S-1-15-2-1-2-3-4-5-6-7'
                ConvertTo-WindowsFirewallPackageSid -PackageFamilyName $packageSid | Should -BeExactly $packageSid
            }
        }

        Context 'When the value is a package family name' {
            BeforeAll {
                $packageFamilyName = 'Contoso.App_abc123'
                $result = ConvertTo-WindowsFirewallPackageSid -PackageFamilyName $packageFamilyName
            }

            It 'should return a package SID' {
                $result | Should -Match '^S-1-15-2(-\d+){7}$'
            }

            It 'should return the same SID for the same package family name' {
                ConvertTo-WindowsFirewallPackageSid -PackageFamilyName $packageFamilyName |
                    Should -BeExactly $result
            }

            It 'should return a different SID for a different package family name' {
                ConvertTo-WindowsFirewallPackageSid -PackageFamilyName 'Contoso.Other_abc123' |
                    Should -Not -Be $result
            }
        }
    }
}
