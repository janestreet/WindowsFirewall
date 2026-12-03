#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)[/\\]Tests\b.*', '$1/$1.psd1'
    $moduleName   = $manifestPath -replace '.*[/\\]|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'ConvertFrom-SecureFirewallSddlString' {
        Context 'With allowed and denied principals' {
            BeforeAll {
                Mock ConvertFrom-SddlString {
                    [pscustomobject]@{
                        DiscretionaryAcl = @(
                            'DOMAIN\alice: AccessAllowed',
                            'DOMAIN\bob: AccessDenied',
                            'DOMAIN\carol: AccessAllowed'
                        )
                    }
                }
            }

            It 'returns allowed principals' {
                $result = ConvertFrom-SecureFirewallSddlString -SddlString 'O:LSD:(A;;CC;;;S-1-5-21-1)'
                $result.Allowed | Should -Contain 'DOMAIN\alice'
                $result.Allowed | Should -Contain 'DOMAIN\carol'
            }

            It 'returns denied principals' {
                $result = ConvertFrom-SecureFirewallSddlString -SddlString 'O:LSD:(D;;CC;;;S-1-5-21-2)'
                $result.Denied | Should -Contain 'DOMAIN\bob'
            }

            It 'does not mix allowed into denied' {
                $result = ConvertFrom-SecureFirewallSddlString -SddlString 'O:LSD:(A;;CC;;;S-1-5-21-1)'
                $result.Denied | Should -Not -Contain 'DOMAIN\alice'
            }
        }

        Context 'With no principals in the ACL' {
            BeforeAll {
                Mock ConvertFrom-SddlString {
                    [pscustomobject]@{ DiscretionaryAcl = @() }
                }
            }

            It 'returns Any for Allowed when the ACL is empty' {
                $result = ConvertFrom-SecureFirewallSddlString -SddlString 'O:LSD:'
                $result.Allowed | Should -Be 'Any'
            }

            It 'returns null for Denied when the ACL is empty' {
                $result = ConvertFrom-SecureFirewallSddlString -SddlString 'O:LSD:'
                $result.Denied | Should -BeNullOrEmpty
            }
        }

        Context 'With only denied principals' {
            BeforeAll {
                Mock ConvertFrom-SddlString {
                    [pscustomobject]@{
                        DiscretionaryAcl = @('DOMAIN\dave: AccessDenied')
                    }
                }
            }

            It 'returns Any for Allowed when no principals are explicitly allowed' {
                $result = ConvertFrom-SecureFirewallSddlString -SddlString 'O:LSD:(D;;CC;;;S-1-5-21-3)'
                $result.Allowed | Should -Be 'Any'
            }
        }

        It 'accepts pipeline input' {
            Mock ConvertFrom-SddlString {
                [pscustomobject]@{ DiscretionaryAcl = @('DOMAIN\eve: AccessAllowed') }
            }
            $result = 'O:LSD:(A;;CC;;;S-1-5-21-4)' | ConvertFrom-SecureFirewallSddlString
            $result | Should -Not -BeNullOrEmpty
        }
    }
}
