#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)\\Tests\b.*', '$1\$1.psd1'
    $moduleName   = $manifestPath -replace '.*\\|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'Get-WindowsFirewallRule' {
        BeforeAll {
            $script:mockFirewallRule = [pscustomobject]@{
                Name        = 'Allow_RDP'
                DisplayName = 'Allow RDP'
                Description = ''
                Group       = 'Remote Access'
                Profile     = 'Domain'
                Enabled     = 'True'
                Action      = 'Allow'
                Direction   = 'Inbound'
                PolicyAppId = $null
                CimClass    = [pscustomobject]@{ CimClassName = 'MSFT_NetFirewallRule' }
            }

            $script:mockAddressFilter = [pscustomobject]@{
                LocalAddress  = 'Any'
                RemoteAddress = 'Any'
            }
            $script:mockPortFilter = [pscustomobject]@{
                Protocol = 'TCP'
                LocalPort  = '3389'
                RemotePort = 'Any'
                IcmpType   = 'Any'
            }
            $script:mockAppFilter = [pscustomobject]@{
                Program = 'Any'
                Package = $null
            }
            $script:mockServiceFilter = [pscustomobject]@{ Service = 'Any' }
            $script:mockSecurityFilter = [pscustomobject]@{
                Authentication     = 'NotRequired'
                Encryption         = 'NotRequired'
                OverrideBlockRules = $false
                LocalUser          = 'Any'
                RemoteUser         = 'Any'
                RemoteMachine      = 'Any'
            }

            # Shadow CDXML filter cmdlets with permissive wrappers before mocking.
            # These cmdlets only accept CimInstance via pipeline; pscustomobjects fail
            # parameter binding at the Pester proxy level before the mock is recorded.
            function Get-NetFirewallAddressFilter {
                [CmdletBinding()]
                param([Parameter(ValueFromPipeline)][object]$AssociatedNetFirewallRule,
                      [string]$PolicyStore)
                process { }
            }
            function Get-NetFirewallPortFilter {
                [CmdletBinding()]
                param([Parameter(ValueFromPipeline)][object]$AssociatedNetFirewallRule,
                      [string]$PolicyStore)
                process { }
            }
            function Get-NetFirewallApplicationFilter {
                [CmdletBinding()]
                param([Parameter(ValueFromPipeline)][object]$AssociatedNetFirewallRule,
                      [string]$PolicyStore)
                process { }
            }
            function Get-NetFirewallServiceFilter {
                [CmdletBinding()]
                param([Parameter(ValueFromPipeline)][object]$AssociatedNetFirewallRule,
                      [string]$PolicyStore)
                process { }
            }
            function Get-NetFirewallSecurityFilter {
                [CmdletBinding()]
                param([Parameter(ValueFromPipeline)][object]$AssociatedNetFirewallRule,
                      [string]$PolicyStore)
                process { }
            }

            Mock Get-NetFirewallRule               { $script:mockFirewallRule }
            Mock Get-NetIPsecRule                  { $null }
            Mock Get-NetFirewallAddressFilter      { $script:mockAddressFilter }
            Mock Get-NetFirewallPortFilter         { $script:mockPortFilter }
            Mock Get-NetFirewallApplicationFilter  { $script:mockAppFilter }
            Mock Get-NetFirewallServiceFilter      { $script:mockServiceFilter }
            Mock Get-NetFirewallSecurityFilter     { $script:mockSecurityFilter }
        }

        Context 'SpecificRule parameter set' {
            It 'returns a rule object with expected properties' {
                $result = Get-WindowsFirewallRule -Name 'Allow_RDP'
                $result.Name      | Should -Be 'Allow_RDP'
                $result.Protocol  | Should -Be 'TCP'
                $result.Direction | Should -Be 'Inbound'
                $result.Action    | Should -Be 'Allow'
            }

            It 'populates address and port filter data' {
                $result = Get-WindowsFirewallRule -Name 'Allow_RDP'
                $result.LocalAddress  | Should -Be 'Any'
                $result.RemoteAddress | Should -Be 'Any'
                $result.LocalPort     | Should -Be '3389'
            }

            It 'falls back to Get-NetIPsecRule when Get-NetFirewallRule returns nothing' {
                Mock Get-NetFirewallRule { $null }
                $script:mockIpsecRule = [pscustomobject]@{
                    Name             = 'CS_Rule'
                    DisplayName      = 'Connection Security Rule'
                    Description      = ''
                    Group            = 'IPsec'
                    Profile          = 'Domain'
                    Enabled          = 'True'
                    PolicyAppId      = $null
                    Mode             = 'Transport'
                    InboundSecurity  = 'Require'
                    OutboundSecurity = 'Request'
                    Phase1AuthSet    = 'ComputerKerberos'
                    Phase2AuthSet    = 'UserKerberos'
                    CimClass         = [pscustomobject]@{ CimClassName = 'MSFT_NetIKERule' }
                }
                Mock Get-NetIPsecRule { $script:mockIpsecRule }
                $result = Get-WindowsFirewallRule -Name 'CS_Rule'
                $result.Name | Should -Be 'CS_Rule'
            }

            It 'returns nothing when the rule is not found in either cmdlet' {
                Mock Get-NetFirewallRule { $null }
                Mock Get-NetIPsecRule   { $null }
                $result = Get-WindowsFirewallRule -Name 'Nonexistent_Rule'
                $result | Should -BeNullOrEmpty
            }
        }

        Context 'AllFirewallRules parameter set' {
            It 'calls Get-NetFirewallRule with Enabled filter when -Enabled is specified' {
                Get-WindowsFirewallRule -Enabled
                Should -Invoke Get-NetFirewallRule -Times 1 `
                    -ParameterFilter { $Enabled -eq 'True' }
            }

            It 'calls Get-NetFirewallRule with Direction filter' {
                Get-WindowsFirewallRule -Direction Inbound
                Should -Invoke Get-NetFirewallRule -Times 1 `
                    -ParameterFilter { $Direction -eq 'Inbound' }
            }

            It 'calls Get-NetFirewallRule with Group filter' {
                Get-WindowsFirewallRule -Group 'Remote Access'
                Should -Invoke Get-NetFirewallRule -Times 1 `
                    -ParameterFilter { $Group -eq 'Remote Access' }
            }
        }

        Context 'ConnectionSecurity type' {
            It 'throws when Direction is combined with Type = ConnectionSecurity' {
                { Get-WindowsFirewallRule -Type ConnectionSecurity -Direction Inbound } |
                    Should -Throw
            }

            It 'calls Get-NetIPsecRule when Type is ConnectionSecurity' {
                Mock Get-NetFirewallRule {}
                Mock Get-NetIPsecRule   { @() }
                Get-WindowsFirewallRule -Type ConnectionSecurity
                Should -Invoke Get-NetIPsecRule -Times 1
            }
        }
    }
}
