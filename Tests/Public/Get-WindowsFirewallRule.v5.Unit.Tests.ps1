#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)[/\\]Tests\b.*', '$1/$1.psd1'
    $moduleName   = $manifestPath -replace '.*[/\\]|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'Get-WindowsFirewallRule' {
        BeforeAll {
            $script:mockFirewallRule = [pscustomobject]@{
                Name        = 'Allow_RDP'
                InstanceID  = 'Allow_RDP'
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

            # InstanceID is what the bulk path joins filters to their rules on
            $script:mockAddressFilter = [pscustomobject]@{
                InstanceID    = 'Allow_RDP'
                LocalAddress  = 'Any'
                RemoteAddress = 'Any'
            }
            $script:mockPortFilter = [pscustomobject]@{
                InstanceID = 'Allow_RDP'
                Protocol   = 'TCP'
                LocalPort  = '3389'
                RemotePort = 'Any'
                IcmpType   = 'Any'
            }
            $script:mockAppFilter = [pscustomobject]@{
                InstanceID = 'Allow_RDP'
                Program    = 'Any'
                Package    = $null
            }
            $script:mockServiceFilter = [pscustomobject]@{InstanceID = 'Allow_RDP'; Service = 'Any'}
            $script:mockSecurityFilter = [pscustomobject]@{
                InstanceID         = 'Allow_RDP'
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
                      [string]$PolicyStore,
                      [switch]$All)
                process { }
            }
            function Get-NetFirewallPortFilter {
                [CmdletBinding()]
                param([Parameter(ValueFromPipeline)][object]$AssociatedNetFirewallRule,
                      [string]$PolicyStore,
                      [switch]$All)
                process { }
            }
            function Get-NetFirewallApplicationFilter {
                [CmdletBinding()]
                param([Parameter(ValueFromPipeline)][object]$AssociatedNetFirewallRule,
                      [string]$PolicyStore,
                      [switch]$All)
                process { }
            }
            function Get-NetFirewallServiceFilter {
                [CmdletBinding()]
                param([Parameter(ValueFromPipeline)][object]$AssociatedNetFirewallRule,
                      [string]$PolicyStore,
                      [switch]$All)
                process { }
            }
            function Get-NetFirewallSecurityFilter {
                [CmdletBinding()]
                param([Parameter(ValueFromPipeline)][object]$AssociatedNetFirewallRule,
                      [string]$PolicyStore,
                      [switch]$All)
                process { }
            }

            Mock Test-DynamicKeywordAddressSupport { $false }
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

            It 'includes the rule InstanceID' {
                $result = Get-WindowsFirewallRule -Name 'Allow_RDP'
                $result.InstanceID | Should -Be 'Allow_RDP'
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

        Context 'AllFirewallRules bulk retrieval' {
            It 'calls Get-NetFirewallRule with Action filter when -Action is specified' {
                Get-WindowsFirewallRule -Action Block
                Should -Invoke Get-NetFirewallRule -Times 1 -ParameterFilter { $Action -eq 'Block' }
            }

            It 'does not filter Get-NetFirewallRule by action when -Action is not specified' {
                Get-WindowsFirewallRule
                Should -Invoke Get-NetFirewallRule -Times 1 -ParameterFilter { $null -eq $Action }
            }

            It 'rejects an action the firewall does not support' {
                { Get-WindowsFirewallRule -Action 'Bypass' } | Should -Throw
            }

            It 'fetches each filter type once for all rules' {
                Get-WindowsFirewallRule
                Should -Invoke Get-NetFirewallAddressFilter -Times 1 -Exactly -ParameterFilter { $All }
                Should -Invoke Get-NetFirewallPortFilter -Times 1 -Exactly -ParameterFilter { $All }
                Should -Invoke Get-NetFirewallApplicationFilter -Times 1 -Exactly -ParameterFilter { $All }
            }

            It 'joins the prefetched filters to their rule by InstanceID' {
                $result = Get-WindowsFirewallRule
                $result.LocalPort | Should -Be '3389'
            }

            It 'does not query dynamic keyword addresses when they are not supported' {
                Mock Get-NetFirewallDynamicKeywordAddress {}
                Get-WindowsFirewallRule
                Should -Invoke Get-NetFirewallDynamicKeywordAddress -Times 0
            }
        }

        Context 'Dynamic keyword addresses' {
            BeforeAll {
                $script:dkaId = '{2f6d3b9e-0c4a-4d8e-9a51-7b3e6c1f0a24}'
                $script:mockDkaRule = $script:mockFirewallRule | select *, @{
                    n = 'RemoteDynamicKeywordAddresses'
                    e = {@($script:dkaId)}
                }
                Mock Test-DynamicKeywordAddressSupport { $true }
                Mock Get-NetFirewallRule { $script:mockDkaRule }
                Mock Get-NetFirewallDynamicKeywordAddress {
                    [pscustomobject]@{ Id = $script:dkaId; Keyword = '*.example.com' }
                }
            }

            It 'returns the keyword of each dynamic keyword address on a specific rule' {
                $result = Get-WindowsFirewallRule -Name 'Allow_RDP'
                $result.RemoteDynamicKeywordAddresses.Keyword | Should -Be '*.example.com'
            }

            It 'returns the keyword of each dynamic keyword address when retrieving all rules' {
                $result = Get-WindowsFirewallRule
                $result.RemoteDynamicKeywordAddresses.Keyword | Should -Be '*.example.com'
            }

            It 'fetches dynamic keyword addresses once when retrieving all rules' {
                Get-WindowsFirewallRule
                Should -Invoke Get-NetFirewallDynamicKeywordAddress -Times 1 -Exactly
            }
        }

        Context 'ConnectionSecurity type' {
            It 'throws when Direction is combined with Type = ConnectionSecurity' {
                { Get-WindowsFirewallRule -Type ConnectionSecurity -Direction Inbound } |
                    Should -Throw
            }

            It 'throws when Action is combined with Type = ConnectionSecurity' {
                { Get-WindowsFirewallRule -Type ConnectionSecurity -Action Allow } |
                    Should -Throw -ExpectedMessage 'Action does not apply to connection security rules'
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
