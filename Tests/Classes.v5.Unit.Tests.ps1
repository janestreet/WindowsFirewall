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
    Describe 'WindowsFirewallRule' {
        BeforeAll {
            $baseRule = @{
                Name          = 'Allow_HTTPS'
                Group         = 'TestGroup'
                Profile       = 'Any'
                Action        = 'Allow'
                Enabled       = $true
                Direction     = 'Outbound'
                LocalAddress  = 'Any'
                RemoteAddress = 'Any'
                Protocol      = 'TCP'
                LocalPort     = 'Any'
                RemotePort    = '443'
            }
        }

        Context 'When constructed from a TCP rule definition' {
            BeforeDiscovery {
                $defaultPropertyCases = @(
                    @{Property = 'Name'; Expected = 'Allow_HTTPS'}
                    @{Property = 'DisplayName'; Expected = 'Allow_HTTPS'}
                    @{Property = 'Group'; Expected = 'TestGroup'}
                    @{Property = 'Profile'; Expected = 'Any'}
                    @{Property = 'Action'; Expected = 'Allow'}
                    @{Property = 'Enabled'; Expected = 'True'}
                    @{Property = 'Direction'; Expected = 'Outbound'}
                    @{Property = 'LocalAddress'; Expected = 'Any'}
                    @{Property = 'RemoteAddress'; Expected = 'Any'}
                    @{Property = 'LocalPort'; Expected = 'Any'}
                    @{Property = 'RemotePort'; Expected = '443'}
                    @{Property = 'Protocol'; Expected = 'TCP'}
                    @{Property = 'ICMPType'; Expected = 'Any'}
                    @{Property = 'Program'; Expected = 'Any'}
                    @{Property = 'Service'; Expected = 'Any'}
                )
            }

            BeforeAll {
                $result = [WindowsFirewallRule]$baseRule
            }

            It 'should set <Property> to <Expected>' -ForEach $defaultPropertyCases {
                $result.$Property | Should -Be $Expected
            }

            It 'should not set a Package' {
                $result.Package | Should -BeNullOrEmpty
            }

            It 'should not set any RemoteDynamicKeywordAddresses' {
                $result.RemoteDynamicKeywordAddresses | Should -BeNullOrEmpty
            }
        }

        Context 'When a DisplayName is specified' {
            BeforeAll {
                $rule = $baseRule.Clone()
                $rule['DisplayName'] = 'Allow HTTPS'
                $result = [WindowsFirewallRule]$rule
            }

            It 'should use the specified DisplayName' {
                $result.DisplayName | Should -BeExactly 'Allow HTTPS'
            }
        }

        Context 'When the rule is disabled' {
            BeforeAll {
                $rule = $baseRule.Clone()
                $rule['Enabled'] = $false
                $result = [WindowsFirewallRule]$rule
            }

            It 'should set Enabled to False' {
                $result.Enabled | Should -Be 'False'
            }
        }

        Context 'When a Service is specified' {
            BeforeAll {
                $rule = $baseRule.Clone()
                $rule['Service'] = 'dhcp'
                $result = [WindowsFirewallRule]$rule
            }

            It 'should apply to the specified service' {
                $result.Service | Should -BeExactly 'dhcp'
            }
        }

        Context 'When remote addresses are specified in CIDR notation' {
            BeforeAll {
                $rule = $baseRule.Clone()
                $rule['RemoteAddress'] = @('198.51.100.7', '192.0.2.0/24')
                $result = [WindowsFirewallRule]$rule
            }

            It 'should convert CIDR addresses to address/mask notation and sort them' {
                $result.RemoteAddress | Should -Be @('192.0.2.0/255.255.255.0', '198.51.100.7')
            }
        }

        Context 'When a property has an invalid value' {
            It 'should throw for an invalid <Property>' -ForEach @(
                @{Property = 'Profile'}
                @{Property = 'Action'}
                @{Property = 'Direction'}
                @{Property = 'Protocol'}
            ) {
                $rule = $baseRule.Clone()
                $rule[$Property] = 'Invalid'
                {[WindowsFirewallRule]$rule} | Should -Throw
            }
        }

        Context 'When a TCP rule has no LocalPort' {
            It 'should throw' {
                $rule = $baseRule.Clone()
                $rule.Remove('LocalPort')
                {[WindowsFirewallRule]$rule} |
                    Should -Throw -ExpectedMessage '*Protocol TCP requires a RemotePort and LocalPort*'
            }
        }

        Context 'When the rule is an ICMPv4 rule' {
            BeforeAll {
                $rule = $baseRule.Clone()
                $rule['Protocol'] = 'ICMPv4'
                $rule['ICMPType'] = '0'
                $result = [WindowsFirewallRule]$rule
            }

            It 'should set Protocol to ICMPv4' {
                $result.Protocol | Should -Be 'ICMPv4'
            }

            It 'should set the specified ICMPType' {
                $result.ICMPType | Should -BeExactly '0'
            }
        }

        Context 'When an ICMPv4 rule has no ICMPType' {
            It 'should throw' {
                $rule = $baseRule.Clone()
                $rule['Protocol'] = 'ICMPv4'
                {[WindowsFirewallRule]$rule} |
                    Should -Throw -ExpectedMessage '*Protocol ICMPv4 requires an ICMPType*'
            }
        }

        Context 'When the rule is an IGMP rule' {
            BeforeAll {
                $rule = $baseRule.Clone()
                $rule['Protocol'] = 'IGMP'
                $result = [WindowsFirewallRule]$rule
            }

            It 'should set ICMPType to Any' {
                $result.ICMPType | Should -BeExactly 'Any'
            }
        }

        Context 'When a Program is specified' {
            BeforeAll {
                $rule = $baseRule.Clone()
                $rule['Program'] = 'C:\Program Files\Contoso\contoso.exe'
                $result = [WindowsFirewallRule]$rule
            }

            It 'should apply to the specified program' {
                $result.Program | Should -BeExactly 'C:\Program Files\Contoso\contoso.exe'
            }
        }

        Context 'When a Package is specified' {
            BeforeAll {
                $rule = $baseRule.Clone()
                $rule['Package'] = 'Contoso.App_abc123'
                $result = [WindowsFirewallRule]$rule
            }

            It 'should apply to the specified package' {
                $result.Package | Should -BeExactly 'Contoso.App_abc123'
            }

            It 'should apply to any program' {
                $result.Program | Should -BeExactly 'Any'
            }
        }

        Context 'When Package is Any' {
            BeforeAll {
                $rule = $baseRule.Clone()
                $rule['Package'] = 'Any'
                $result = [WindowsFirewallRule]$rule
            }

            It 'should not set a Package' {
                $result.Package | Should -BeNullOrEmpty
            }
        }

        Context 'When more than one application identity is specified' {
            BeforeDiscovery {
                $exeSearchApplication = @{
                    Type           = 'ExeSearch'
                    ExecutableName = 'contoso.exe'
                }
                $identityCases = @(
                    @{
                        Description = 'Program and Package'
                        Identity    = @{Program = 'C:\Contoso\contoso.exe'; Package = 'Contoso.App_abc123'}
                    }
                    @{
                        Description = 'Program and Application'
                        Identity    = @{Program = 'C:\Contoso\contoso.exe'; Application = $exeSearchApplication}
                    }
                    @{
                        Description = 'Package and Application'
                        Identity    = @{Package = 'Contoso.App_abc123'; Application = $exeSearchApplication}
                    }
                )
            }

            It 'should throw for <Description>' -ForEach $identityCases {
                $rule = $baseRule.Clone()
                foreach ($key in $Identity.Keys) {
                    $rule[$key] = $Identity[$key]
                }
                {[WindowsFirewallRule]$rule} |
                    Should -Throw -ExpectedMessage '*must specify only one of Program, Package, or Application*'
            }
        }

        Context 'When Program is Any and a Package is specified' {
            BeforeAll {
                $rule = $baseRule.Clone()
                $rule['Program'] = 'Any'
                $rule['Package'] = 'Contoso.App_abc123'
                $result = [WindowsFirewallRule]$rule
            }

            It 'should keep the package' {
                $result.Package | Should -BeExactly 'Contoso.App_abc123'
            }

            It 'should leave Program as Any' {
                $result.Program | Should -BeExactly 'Any'
            }
        }

        Context 'When an Application resolves to a program' {
            BeforeAll {
                $appRoot = New-Item -Path (Join-Path $TestDrive 'ClassAppRoot') -ItemType Directory
                New-Item -Path (Join-Path $appRoot.FullName 'contoso.exe') -ItemType File > $null
                $env:WF_TEST_CLASS_APP_ROOT = $appRoot.FullName
                $rule = $baseRule.Clone()
                $rule['Application'] = @{
                    Type           = 'ExeSearch'
                    ExecutableName = 'contoso.exe'
                    RootDirs       = @('$env:WF_TEST_CLASS_APP_ROOT')
                    Depth          = 1
                }
                $result = [WindowsFirewallRule]$rule
            }

            AfterAll {
                Remove-Item -Path 'Env:\WF_TEST_CLASS_APP_ROOT'
            }

            It 'should set Program to the resolved executable path' {
                $result.Program | Should -BeExactly (Join-Path $appRoot.FullName 'contoso.exe')
            }

            It 'should not set a Package' {
                $result.Package | Should -BeNullOrEmpty
            }
        }

        Context 'When an Application resolves to a package' {
            BeforeAll {
                # Not mocked: a class keeps calling the module instance it was first loaded from, so mocks
                # from a later import of the module do not apply when every test file runs in one session
                $rule = $baseRule.Clone()
                $rule['Application'] = @{
                    Type              = 'AppxPackage'
                    Target            = 'Package'
                    PackageFamilyName = 'Contoso.App_abc123'
                }
                $result = [WindowsFirewallRule]$rule
            }

            It 'should set Package to the SID of the resolved package' {
                $result.Package | Should -Match '^S-1-15-2(-\d+){7}$'
            }

            It 'should apply to any program' {
                $result.Program | Should -BeExactly 'Any'
            }
        }

        Context 'When an Application definition is invalid' {
            It 'should throw' {
                $rule = $baseRule.Clone()
                $rule['Application'] = @{Type = 'AppxPackage'}
                {[WindowsFirewallRule]$rule} |
                    Should -Throw -ExpectedMessage '*AppxPackage application requires Target*'
            }
        }

        Context 'When RemoteDynamicKeywordAddresses are specified' {
            BeforeAll {
                $rule = $baseRule.Clone()
                $rule['RemoteDynamicKeywordAddresses'] = @(
                    @{Id = 'bbbbbbbb-0000-4000-8000-000000000002'; Keyword = 'www.example.com'}
                    @{Id = 'aaaaaaaa-0000-4000-8000-000000000001'; Keyword = '*.example.org'}
                )
                $result = [WindowsFirewallRule]$rule
            }

            It 'should store both dynamic keyword addresses' {
                $result.RemoteDynamicKeywordAddresses | Should -HaveCount 2
            }

            It 'should store them as DynamicKeywordAddress objects' {
                $result.RemoteDynamicKeywordAddresses[0].GetType().Name | Should -BeExactly 'DynamicKeywordAddress'
            }

            It 'should keep the keyword of each address' {
                $result.RemoteDynamicKeywordAddresses.Keyword | Should -Be @('www.example.com', '*.example.org')
            }

            It 'should return the sorted Ids joined by commas from GetDKAVector' {
                $expectedVector = 'aaaaaaaa-0000-4000-8000-000000000001,bbbbbbbb-0000-4000-8000-000000000002'
                $result.GetDKAVector() | Should -BeExactly $expectedVector
            }
        }

        Context 'When no RemoteDynamicKeywordAddresses are specified' {
            BeforeAll {
                $result = [WindowsFirewallRule]$baseRule
            }

            It 'should return an empty string from GetDKAVector' {
                $result.GetDKAVector() | Should -BeExactly ''
            }
        }

        Context 'When the rule is a temporary rule' {
            BeforeAll {
                $rule = $baseRule.Clone()
                $rule['Group'] = 'TemporaryRules'
                $expiry = (Get-Date).AddHours(3).AddMinutes(30).ToString(
                    'yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture)
                $rule['Description'] = "Temporary rule created by testuser, expiry@$expiry"
                $result = [WindowsFirewallRule]$rule
            }

            It 'should return the hours left until the expiry in the description from GetTimeRemaining' {
                $result.GetTimeRemaining() | Should -BeExactly '4h'
            }
        }

        Context 'When a temporary rule has no expiry in its description' {
            BeforeAll {
                $rule = $baseRule.Clone()
                $rule['Group'] = 'TemporaryRules'
                $result = [WindowsFirewallRule]$rule
            }

            It 'should throw from GetTimeRemaining' {
                {$result.GetTimeRemaining()} |
                    Should -Throw -ExpectedMessage '*Unable to parse date from Allow_HTTPS*'
            }
        }

        Context 'When the rule is not a temporary rule' {
            BeforeAll {
                $result = [WindowsFirewallRule]$baseRule
            }

            It 'should return N/A from GetTimeRemaining' {
                $result.GetTimeRemaining() | Should -BeExactly 'N/A'
            }

            It 'should return the expected vector string from ToVectorString' {
                $expectedVector = 'Allow_HTTPS:TestGroup:A:True:Any:Any:Any:443:Any:Any:::TCP:Any:N/A'
                $result.ToVectorString() | Should -BeExactly $expectedVector
            }
        }

        Context 'When the rule applies to a package' {
            BeforeAll {
                $rule = $baseRule.Clone()
                $rule['Package'] = 'Contoso.App_abc123'
                $result = [WindowsFirewallRule]$rule
            }

            It 'should include the package in the vector string' {
                $expectedVector = ('Allow_HTTPS:TestGroup:A:True:Any:Any:Any:443:Any:Any:' +
                    'Contoso.App_abc123::TCP:Any:N/A')
                $result.ToVectorString() | Should -BeExactly $expectedVector
            }
        }
    }

    Describe 'DynamicKeywordAddress' {
        Context 'When constructed from a valid definition' {
            BeforeAll {
                $result = [DynamicKeywordAddress]@{
                    Id      = '0cb44b78-a813-49de-8404-ce774763a6c4'
                    Keyword = '*.example.com'
                }
            }

            It 'should set the Id' {
                $result.Id | Should -Be ([guid]'0cb44b78-a813-49de-8404-ce774763a6c4')
            }

            It 'should store the Id as a guid' {
                $result.Id | Should -BeOfType 'guid'
            }

            It 'should set the Keyword' {
                $result.Keyword | Should -BeExactly '*.example.com'
            }

            It 'should return Id:Keyword from ToVectorString' {
                $result.ToVectorString() | Should -BeExactly '0cb44b78-a813-49de-8404-ce774763a6c4:*.example.com'
            }
        }

        Context 'When the Id is in registry format' {
            BeforeAll {
                $result = [DynamicKeywordAddress]@{
                    Id      = '{0cb44b78-a813-49de-8404-ce774763a6c4}'
                    Keyword = '*.example.com'
                }
            }

            It 'should parse the Id' {
                $result.Id | Should -Be ([guid]'0cb44b78-a813-49de-8404-ce774763a6c4')
            }
        }

        Context 'When the Id is not a valid guid' {
            It 'should throw' {
                {[DynamicKeywordAddress]@{Id = 'not-a-valid-guid'; Keyword = '*.example.com'}} | Should -Throw
            }
        }
    }

    Describe 'SecureFirewallRule' {
        BeforeAll {
            $baseSecureRule = @{
                Name          = 'Allow_WinRM'
                Profile       = 'Any'
                Action        = 'Allow'
                Enabled       = $true
                Direction     = 'Inbound'
                LocalAddress  = 'Any'
                RemoteAddress = 'Any'
                Protocol      = 'TCP'
                LocalPort     = '5985'
                RemotePort    = 'Any'
            }
        }

        Context 'When no security properties are specified' {
            BeforeAll {
                $result = [SecureFirewallRule]$baseSecureRule
            }

            It 'should set <Property> to <Expected>' -ForEach @(
                @{Property = 'LocalUser'; Expected = 'Any'}
                @{Property = 'RemoteUser'; Expected = 'Any'}
                @{Property = 'RemoteMachine'; Expected = 'Any'}
                @{Property = 'Authentication'; Expected = 'NoEncap'}
                @{Property = 'Encryption'; Expected = 'NotRequired'}
                @{Property = 'OverrideBlockRules'; Expected = $false}
            ) {
                $result.$Property | Should -Be $Expected
            }
        }

        Context 'When security properties are specified' {
            BeforeAll {
                $rule = $baseSecureRule.Clone()
                $rule['RemoteMachine'] = 'O:LSD:(A;;CC;;;S-1-2-3-4)'
                $rule['RemoteUser'] = 'O:LSD:(A;;CC;;;S-1-2-3-5)'
                $rule['Authentication'] = 'Required'
                $rule['Encryption'] = 'Dynamic'
                $rule['OverrideBlockRules'] = $true
                $result = [SecureFirewallRule]$rule
            }

            It 'should set <Property> to <Expected>' -ForEach @(
                @{Property = 'RemoteMachine'; Expected = 'O:LSD:(A;;CC;;;S-1-2-3-4)'}
                @{Property = 'RemoteUser'; Expected = 'O:LSD:(A;;CC;;;S-1-2-3-5)'}
                @{Property = 'Authentication'; Expected = 'Required'}
                @{Property = 'Encryption'; Expected = 'Dynamic'}
                @{Property = 'OverrideBlockRules'; Expected = $true}
            ) {
                $result.$Property | Should -Be $Expected
            }
        }

        Context 'When a security property has an invalid value' {
            It 'should throw for an invalid <Property>' -ForEach @(
                @{Property = 'Authentication'}
                @{Property = 'Encryption'}
            ) {
                $rule = $baseSecureRule.Clone()
                $rule[$Property] = 'Invalid'
                {[SecureFirewallRule]$rule} | Should -Throw
            }
        }
    }

    Describe 'ConnectionSecurityRule' {
        BeforeAll {
            $baseConnectionSecurityRule = @{
                Name             = 'Request_Auth'
                Profile          = 'Any'
                Enabled          = $true
                LocalAddress     = 'Any'
                RemoteAddress    = 'Any'
                Protocol         = 'Any'
                LocalPort        = 'Any'
                RemotePort       = 'Any'
                InboundSecurity  = 'Request'
                OutboundSecurity = 'Request'
            }
        }

        Context 'When the AuthenticationMethod is <AuthenticationMethod>' -ForEach @(
            @{AuthenticationMethod = 'ComputerAndUser'; Phase1 = 'ComputerKerberos'; Phase2 = 'UserKerberos'}
            @{AuthenticationMethod = 'ComputerOnly'; Phase1 = 'ComputerKerberos'; Phase2 = 'EmptySet'}
            @{AuthenticationMethod = 'UserOnly'; Phase1 = 'Anonymous'; Phase2 = 'UserKerberos'}
            @{AuthenticationMethod = 'Default'; Phase1 = 'Default'; Phase2 = 'Default'}
        ) {
            BeforeAll {
                $rule = $baseConnectionSecurityRule.Clone()
                $rule['AuthenticationMethod'] = $AuthenticationMethod
                $result = [ConnectionSecurityRule]$rule
            }

            It 'should set Phase1AuthSet to <Phase1>' {
                $result.Phase1AuthSet | Should -BeExactly $Phase1
            }

            It 'should set Phase2AuthSet to <Phase2>' {
                $result.Phase2AuthSet | Should -BeExactly $Phase2
            }
        }

        Context 'When auth sets are specified explicitly' {
            BeforeAll {
                $rule = $baseConnectionSecurityRule.Clone()
                $rule['AuthenticationMethod'] = 'ComputerOnly'
                $rule['Phase1AuthSet'] = 'CustomPhase1'
                $rule['Phase2AuthSet'] = 'CustomPhase2'
                $result = [ConnectionSecurityRule]$rule
            }

            It 'should use the specified Phase1AuthSet' {
                $result.Phase1AuthSet | Should -BeExactly 'CustomPhase1'
            }

            It 'should use the specified Phase2AuthSet' {
                $result.Phase2AuthSet | Should -BeExactly 'CustomPhase2'
            }
        }
    }
}
