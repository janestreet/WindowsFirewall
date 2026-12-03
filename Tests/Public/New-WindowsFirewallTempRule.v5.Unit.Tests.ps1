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
    Describe 'New-WindowsFirewallTempRule' {
        BeforeAll {
            # The mock returns the rule it receives, so each call's output is the rule that would be created
            Mock New-WindowsFirewallRule {$FirewallRule}
            Mock Test-Path {$true}
            Mock Write-Warning {}
            Mock Read-Host {'yes'}
            Mock Test-DynamicKeywordAddressSupport {$true}
            Mock Get-WindowsFirewallDynamicKeywordAddress {}
            Mock New-WindowsFirewallDynamicKeywordAddress {}

            $existingDka = [pscustomobject]@{
                Id        = [guid]'0cb44b78-a813-49de-8404-ce774763a6c4'
                Keyword   = 'www.example.com'
                Addresses = @()
            }
        }

        Context 'When creating an allow rule with a remote address' {
            BeforeAll {
                $tempRuleSplat = @{
                    Name          = 'Contoso'
                    RemoteAddress = '192.0.2.50'
                    Port          = '8888'
                    Confirm       = $false
                }
                $result = New-WindowsFirewallTempRule @tempRuleSplat
            }

            It 'should call New-WindowsFirewallRule' {
                Should -Invoke New-WindowsFirewallRule -Exactly -Scope Context
            }

            It 'should prefix the rule name with Allow_ and append _Temp' {
                $result.Name | Should -BeExactly 'Allow_Contoso_Temp'
            }

            It 'should create an allow rule' {
                $result.Action | Should -BeExactly 'Allow'
            }

            It 'should assign the rule to the TemporaryRules group' {
                $result.Group | Should -BeExactly 'TemporaryRules'
            }

            It 'should embed the expiry timestamp in the description' {
                $result.Description | Should -BeLike '*expiry@*'
            }

            It 'should set RemoteAddress to the supplied IP' {
                $result.RemoteAddress | Should -BeExactly '192.0.2.50'
            }

            It 'should not ask for confirmation' {
                Should -Invoke Read-Host -Times 0 -Scope Context
            }

            It 'should not attach dynamic keyword addresses' {
                $result.RemoteDynamicKeywordAddresses | Should -BeNullOrEmpty
            }
        }

        Context 'When no remote address is specified' {
            BeforeAll {
                $result = New-WindowsFirewallTempRule -Name 'Contoso' -Port '8888' -Confirm:$false
            }

            It 'should set RemoteAddress to Any' {
                $result.RemoteAddress | Should -BeExactly 'Any'
            }
        }

        Context 'When the direction is Inbound' {
            BeforeAll {
                $tempRuleSplat = @{
                    Name          = 'Test'
                    RemoteAddress = '192.0.2.1'
                    Port          = '443'
                    Direction     = 'Inbound'
                    Confirm       = $false
                }
                $result = New-WindowsFirewallTempRule @tempRuleSplat
            }

            It 'should set LocalPort to the supplied port' {
                $result.LocalPort | Should -BeExactly '443'
            }

            It 'should set RemotePort to Any' {
                $result.RemotePort | Should -BeExactly 'Any'
            }
        }

        Context 'When the direction is Outbound' {
            BeforeAll {
                $tempRuleSplat = @{
                    Name          = 'Test'
                    RemoteAddress = '192.0.2.1'
                    Port          = '443'
                    Direction     = 'Outbound'
                    Confirm       = $false
                }
                $result = New-WindowsFirewallTempRule @tempRuleSplat
            }

            It 'should set RemotePort to the supplied port' {
                $result.RemotePort | Should -BeExactly '443'
            }

            It 'should set LocalPort to Any' {
                $result.LocalPort | Should -BeExactly 'Any'
            }
        }

        Context 'When the protocol is IGMP' {
            BeforeAll {
                $tempRuleSplat = @{
                    Name          = 'Multicast'
                    RemoteAddress = '224.0.0.1'
                    Protocol      = 'IGMP'
                    Confirm       = $false
                }
                $result = New-WindowsFirewallTempRule @tempRuleSplat
            }

            It 'should set LocalPort to Any' {
                $result.LocalPort | Should -BeExactly 'Any'
            }

            It 'should set RemotePort to Any' {
                $result.RemotePort | Should -BeExactly 'Any'
            }
        }

        Context 'When the protocol is ICMPv4' {
            BeforeAll {
                $tempRuleSplat = @{
                    Name          = 'Ping'
                    RemoteAddress = '192.0.2.50'
                    Protocol      = 'ICMPv4'
                    Confirm       = $false
                }
                $result = New-WindowsFirewallTempRule @tempRuleSplat
            }

            It 'should create the rule' {
                Should -Invoke New-WindowsFirewallRule -Exactly -Scope Context
            }

            It 'should allow any ICMP type' {
                $result.ICMPType | Should -BeExactly 'Any'
            }

            It 'should set <Property> to Any' -ForEach @(
                @{Property = 'LocalPort'}
                @{Property = 'RemotePort'}
            ) {
                $result.$Property | Should -BeExactly 'Any'
            }
        }

        Context 'When the expiry is calculated with <Description>' -ForEach @(
            @{Description = 'the default of 8 hours'; HoursSplat = @{}; ExpectedHours = 8}
            @{Description = 'a custom Hours value'; HoursSplat = @{Hours = 24}; ExpectedHours = 24}
        ) {
            BeforeAll {
                # The expiry is formatted to the minute, and the call may cross a minute boundary
                $culture = [cultureinfo]::InvariantCulture
                $expiryBefore = (Get-Date).AddHours($ExpectedHours).ToString('yyyy-MM-dd HH:mm', $culture)
                $result = New-WindowsFirewallTempRule -Name 'Test' -Port '443' -Confirm:$false @HoursSplat
                $expiryAfter = (Get-Date).AddHours($ExpectedHours).ToString('yyyy-MM-dd HH:mm', $culture)
            }

            It 'should set the expiry to <ExpectedHours> hours from now' {
                ($result.Description -replace '.*expiry@') | Should -BeIn @($expiryBefore, $expiryAfter)
            }
        }

        Context 'When the parameters are invalid' {
            It 'should throw when <Protocol> is specified without a Port' -ForEach @(
                @{Protocol = 'TCP'}
                @{Protocol = 'UDP'}
            ) {
                $tempRuleSplat = @{
                    Name          = 'Test'
                    RemoteAddress = '192.0.2.1'
                    Protocol      = $Protocol
                    Confirm       = $false
                }
                {New-WindowsFirewallTempRule @tempRuleSplat} |
                    Should -Throw -ExpectedMessage "You specified $Protocol but did not include a port number*"
            }

            It 'should throw when a Port is specified with <Protocol>' -ForEach @(
                @{Protocol = 'Any'}
                @{Protocol = 'ICMPv4'}
                @{Protocol = 'IGMP'}
            ) {
                $tempRuleSplat = @{
                    Name     = 'Test'
                    Action   = 'Block'
                    Protocol = $Protocol
                    Port     = '445'
                    Confirm  = $false
                }
                {New-WindowsFirewallTempRule @tempRuleSplat} |
                    Should -Throw -ExpectedMessage "Port can only be used with TCP or UDP, not $Protocol"
            }

            It 'should throw when an invalid AppPath is provided' {
                Mock Test-Path {$false}
                $tempRuleSplat = @{
                    Name    = 'Test'
                    Port    = '443'
                    AppPath = 'C:\Program Files\Contoso\missing.exe'
                    Confirm = $false
                }
                {New-WindowsFirewallTempRule @tempRuleSplat} |
                    Should -Throw -ExpectedMessage 'Invalid application path detected*'
            }

            It 'should throw when RemoteAddress is not an IP address' {
                {New-WindowsFirewallTempRule -Name 'Test' -Port '443' -RemoteAddress 'Any' -Confirm:$false} |
                    Should -Throw
            }
        }

        Context 'When -WhatIf is specified' {
            BeforeAll {
                New-WindowsFirewallTempRule -Name 'Test' -RemoteAddress '192.0.2.1' -Port '443' -WhatIf
            }

            It 'should not call New-WindowsFirewallRule' {
                Should -Invoke New-WindowsFirewallRule -Times 0 -Scope Context
            }
        }

        Context 'When creating a block rule and the user types yes' {
            BeforeAll {
                $blockRuleSplat = @{
                    Name          = 'BlockSMB'
                    Action        = 'Block'
                    Protocol      = 'TCP'
                    Port          = '445'
                    RemoteAddress = '192.0.2.30'
                    Confirm       = $false
                }
                $result = New-WindowsFirewallTempRule @blockRuleSplat
            }

            It 'should ask the user to type yes' {
                Should -Invoke Read-Host -Exactly -Scope Context
            }

            It 'should warn the user before creating the rule' {
                Should -Invoke Write-Warning -Exactly -Scope Context -ParameterFilter {
                    $Message -like 'Make sure you know what you are doing*'
                }
            }

            It 'should create the rule with the Block action' {
                $result.Action | Should -BeExactly 'Block'
            }

            It 'should prefix the rule name with Block_' {
                $result.Name | Should -BeExactly 'Block_BlockSMB_Temp'
            }
        }

        Context 'When creating a block rule and the user does not type yes' {
            BeforeAll {
                $blockRuleSplat = @{
                    Name          = 'BlockSMB'
                    Action        = 'Block'
                    Protocol      = 'TCP'
                    Port          = '445'
                    RemoteAddress = '192.0.2.30'
                    Confirm       = $false
                }
            }

            It 'should cancel rule creation when the user types <Response>' -ForEach @(
                @{Response = 'no'}
                @{Response = 'YES'}
                @{Response = ''}
            ) {
                Mock Read-Host {$Response}
                {New-WindowsFirewallTempRule @blockRuleSplat} |
                    Should -Throw -ExpectedMessage 'Block firewall rule creation cancelled'
            }

            It 'should not create the rule' {
                Mock Read-Host {'no'}
                {New-WindowsFirewallTempRule @blockRuleSplat} | Should -Throw
                Should -Invoke New-WindowsFirewallRule -Times 0 -Scope It
            }
        }

        Context 'When creating a block rule with -WhatIf' {
            BeforeAll {
                $blockRuleSplat = @{
                    Name          = 'BlockSMB'
                    Action        = 'Block'
                    Protocol      = 'TCP'
                    Port          = '445'
                    RemoteAddress = '192.0.2.30'
                    WhatIf        = $true
                }
                New-WindowsFirewallTempRule @blockRuleSplat
            }

            It 'should not ask for confirmation' {
                Should -Invoke Read-Host -Times 0 -Scope Context
            }
        }

        Context 'When a block rule would block all traffic' {
            It 'should throw' {
                {New-WindowsFirewallTempRule -Name 'BlockAll' -Action 'Block' -Protocol 'Any' -Confirm:$false} |
                    Should -Throw -ExpectedMessage 'Specified block rule would block all traffic*'
            }
        }

        Context 'When a block rule for any protocol is limited to a remote address' {
            BeforeAll {
                $blockRuleSplat = @{
                    Name          = 'BlockHost'
                    Action        = 'Block'
                    Protocol      = 'Any'
                    RemoteAddress = '192.0.2.30'
                    Confirm       = $false
                }
                $result = New-WindowsFirewallTempRule @blockRuleSplat
            }

            It 'should create the rule' {
                $result.Name | Should -BeExactly 'Block_BlockHost_Temp'
            }
        }

        Context 'When RemoteFQDN is specified for an inbound rule' {
            It 'should throw' {
                $tempRuleSplat = @{
                    Name       = 'Example'
                    Port       = '443'
                    Direction  = 'Inbound'
                    RemoteFQDN = 'www.example.com'
                    Confirm    = $false
                }
                $expectedMessage = 'RemoteFQDN can only be used with outbound temporary firewall rules'
                {New-WindowsFirewallTempRule @tempRuleSplat} | Should -Throw -ExpectedMessage $expectedMessage
            }
        }

        Context 'When RemoteFQDN is specified on an OS without dynamic keyword address support' {
            BeforeAll {
                Mock Test-DynamicKeywordAddressSupport {$false}
                $tempRuleSplat = @{
                    Name       = 'Example'
                    Port       = '443'
                    Direction  = 'Outbound'
                    RemoteFQDN = 'www.example.com'
                    Confirm    = $false
                }
            }

            It 'should throw' {
                {New-WindowsFirewallTempRule @tempRuleSplat} |
                    Should -Throw -ExpectedMessage 'RemoteFQDN requires dynamic keyword addresses*'
            }

            It 'should not create the rule' {
                {New-WindowsFirewallTempRule @tempRuleSplat} | Should -Throw
                Should -Invoke New-WindowsFirewallRule -Times 0 -Scope It
            }
        }

        Context 'When RemoteFQDN names an existing dynamic keyword address' {
            BeforeAll {
                Mock Get-WindowsFirewallDynamicKeywordAddress {$existingDka}
                $tempRuleSplat = @{
                    Name       = 'Example'
                    Port       = '443'
                    Direction  = 'Outbound'
                    RemoteFQDN = 'www.example.com'
                    Confirm    = $false
                }
                $result = New-WindowsFirewallTempRule @tempRuleSplat
            }

            It 'should look up the dynamic keyword addresses by keyword' {
                Should -Invoke Get-WindowsFirewallDynamicKeywordAddress -Exactly -Scope Context -ParameterFilter {
                    $Keyword -contains 'www.example.com'
                }
            }

            It 'should not create a dynamic keyword address' {
                Should -Invoke New-WindowsFirewallDynamicKeywordAddress -Times 0 -Scope Context
            }

            It 'should attach the existing dynamic keyword address to the rule' {
                $result.RemoteDynamicKeywordAddresses.Id | Should -Be $existingDka.Id
            }

            It 'should set RemoteAddress to Any' {
                $result.RemoteAddress | Should -BeExactly 'Any'
            }
        }

        Context 'When RemoteFQDN names existing and new dynamic keyword addresses' {
            BeforeAll {
                Mock Get-WindowsFirewallDynamicKeywordAddress {$existingDka}
                $tempRuleSplat = @{
                    Name       = 'Example'
                    Port       = '443'
                    Direction  = 'Outbound'
                    RemoteFQDN = 'www.example.com', '*.example.org', '*.example.org'
                    Confirm    = $false
                }
                $result = New-WindowsFirewallTempRule @tempRuleSplat
            }

            It 'should create only the missing dynamic keyword address once' {
                Should -Invoke New-WindowsFirewallDynamicKeywordAddress -Exactly -Scope Context
            }

            It 'should create the missing dynamic keyword address with its keyword' {
                Should -Invoke New-WindowsFirewallDynamicKeywordAddress -Exactly -Scope Context -ParameterFilter {
                    $DynamicKeywordAddress.Keyword -eq '*.example.org'
                }
            }

            It 'should attach the existing and new dynamic keyword addresses to the rule' {
                $result.RemoteDynamicKeywordAddresses.Keyword | Should -Be @('www.example.com', '*.example.org')
            }

            It 'should attach the existing dynamic keyword address by its Id' {
                $result.RemoteDynamicKeywordAddresses.Id | Should -Contain $existingDka.Id
            }
        }

        Context 'When RemoteFQDN and RemoteAddress are both specified' {
            BeforeAll {
                Mock Get-WindowsFirewallDynamicKeywordAddress {$existingDka}
                $tempRuleSplat = @{
                    Name          = 'Example'
                    Port          = '443'
                    Direction     = 'Outbound'
                    RemoteAddress = '192.0.2.1'
                    RemoteFQDN    = 'www.example.com'
                    Confirm       = $false
                }
                $result = New-WindowsFirewallTempRule @tempRuleSplat
            }

            It 'should keep the remote address' {
                $result.RemoteAddress | Should -BeExactly '192.0.2.1'
            }

            It 'should attach the dynamic keyword address' {
                $result.RemoteDynamicKeywordAddresses.Id | Should -Be $existingDka.Id
            }
        }

        Context 'When RemoteFQDN is specified with -WhatIf' {
            BeforeAll {
                $tempRuleSplat = @{
                    Name       = 'Example'
                    Port       = '443'
                    Direction  = 'Outbound'
                    RemoteFQDN = 'www.example.com'
                    WhatIf     = $true
                }
                New-WindowsFirewallTempRule @tempRuleSplat
            }

            It 'should not create a dynamic keyword address' {
                Should -Invoke New-WindowsFirewallDynamicKeywordAddress -Times 0 -Scope Context
            }
        }
    }
}
