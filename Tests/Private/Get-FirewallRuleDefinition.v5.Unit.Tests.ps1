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
    Describe 'Get-FirewallRuleDefinition' {
        BeforeAll {
            function Get-TestRule {
                <#
                .SYNOPSIS
                    Returns a test firewall rule definition, overriding default properties
                #>
                [CmdletBinding()]
                param (
                    # Properties that override the default test rule properties
                    [hashtable]
                    $Property = @{}
                )

                $rule = @{
                    Name          = 'Test Rule'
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
                foreach ($key in $Property.Keys) {
                    $rule[$key] = $Property[$key]
                }
                $rule
            }

            function Export-TestJsonFile {
                <#
                .SYNOPSIS
                    Writes objects as a JSON array to a file in TestDrive and returns the file path
                #>
                [CmdletBinding()]
                param (
                    # File name to create in TestDrive
                    [string]
                    $FileName,

                    # Objects to write as a JSON array
                    [object[]]
                    $InputObject
                )

                $filePath = Join-Path $TestDrive $FileName
                ConvertTo-Json -InputObject @($InputObject) -Depth 5 | Set-Content -Path $filePath
                $filePath
            }

            $dkaFile = Export-TestJsonFile -FileName 'DynamicKeywordAddresses.json' -InputObject @(
                @{Name = 'ExampleCom'; Id = '0cb44b78-a813-49de-8404-ce774763a6c4'; Keyword = '*.example.com'}
                @{Name = 'ExampleOrg'; Id = '6252c77b-feb1-42be-ae8d-0669bff795c3'; Keyword = '*.example.org'}
            )

            $missingAppRoot = New-Item -Path (Join-Path $TestDrive 'MissingAppRoot') -ItemType Directory
            $env:WF_TEST_MISSING_APP_ROOT = $missingAppRoot.FullName
            $missingApplication = @{
                Type           = 'ExeSearch'
                ExecutableName = 'missing.exe'
                RootDirs       = @('$env:WF_TEST_MISSING_APP_ROOT')
            }

            Mock Write-Warning {}
            Mock Test-DynamicKeywordAddressSupport {$true}
        }

        AfterAll {
            Remove-Item -Path 'Env:\WF_TEST_MISSING_APP_ROOT'
        }

        Context 'When a rule file contains valid rules' {
            BeforeAll {
                $ruleFile = Export-TestJsonFile -FileName 'ValidRules.json' -InputObject @(
                    (Get-TestRule -Property @{Name = 'Test Rule 1'})
                    (Get-TestRule -Property @{Name = 'Test Rule 2'; Protocol = 'UDP'})
                )
                $result = Get-FirewallRuleDefinition -RuleFile $ruleFile
            }

            It 'should return every rule' {
                $result.Name | Should -Be @('Test Rule 1', 'Test Rule 2')
            }

            It 'should return WindowsFirewallRule objects' {
                $result[0].GetType().Name | Should -BeExactly 'WindowsFirewallRule'
            }

            It 'should not return SecureFirewallRule objects' {
                $result | where {$_ -is [SecureFirewallRule]} | Should -BeNullOrEmpty
            }
        }

        Context 'When a rule file name contains -Secure' {
            BeforeAll {
                $ruleFile = Export-TestJsonFile -FileName 'Baseline-Secure.json' -InputObject @(
                    (Get-TestRule -Property @{
                        Name       = 'Test Secure Rule'
                        Direction  = 'Inbound'
                        LocalPort  = '5985'
                        RemotePort = 'Any'
                        RemoteUser = 'O:LSD:(A;;CC;;;S-1-2-3-4)'
                    })
                )
                $result = Get-FirewallRuleDefinition -RuleFile $ruleFile
            }

            It 'should return SecureFirewallRule objects' {
                $result.GetType().Name | Should -BeExactly 'SecureFirewallRule'
            }

            It 'should keep the secure rule properties' {
                $result.RemoteUser | Should -BeExactly 'O:LSD:(A;;CC;;;S-1-2-3-4)'
            }
        }

        Context 'When rules are read from multiple files' {
            BeforeAll {
                $firstFile = Export-TestJsonFile -FileName 'FirstRules.json' -InputObject @(
                    (Get-TestRule -Property @{Name = 'First Rule'})
                )
                $secondFile = Export-TestJsonFile -FileName 'SecondRules.json' -InputObject @(
                    (Get-TestRule -Property @{Name = 'Second Rule'})
                )
                $result = Get-FirewallRuleDefinition -RuleFile $firstFile, $secondFile
            }

            It 'should return the rules from every file' {
                $result.Name | Should -Be @('First Rule', 'Second Rule')
            }
        }

        Context 'When a rule references dynamic keyword addresses by name' {
            BeforeAll {
                $ruleFile = Export-TestJsonFile -FileName 'KeywordRules.json' -InputObject @(
                    (Get-TestRule -Property @{RemoteKeywordAddress = @('ExampleCom', 'ExampleOrg')})
                )
                $result = Get-FirewallRuleDefinition -RuleFile $ruleFile -DynamicKeywordAddressFile $dkaFile
            }

            It 'should attach every referenced dynamic keyword address' {
                $result.RemoteDynamicKeywordAddresses | Should -HaveCount 2
            }

            It 'should attach DynamicKeywordAddress objects' {
                $result.RemoteDynamicKeywordAddresses[0].GetType().Name | Should -BeExactly 'DynamicKeywordAddress'
            }

            It 'should resolve the dynamic keyword address Ids' {
                $result.RemoteDynamicKeywordAddresses.Id | Should -Be @(
                    [guid]'0cb44b78-a813-49de-8404-ce774763a6c4'
                    [guid]'6252c77b-feb1-42be-ae8d-0669bff795c3'
                )
            }

            It 'should resolve the dynamic keyword address keywords' {
                $result.RemoteDynamicKeywordAddresses.Keyword | Should -Be @('*.example.com', '*.example.org')
            }
        }

        Context 'When dynamic keyword addresses are defined across multiple files' {
            BeforeAll {
                $secondDkaFile = Export-TestJsonFile -FileName 'MoreDynamicKeywordAddresses.json' -InputObject @(
                    @{
                        Name    = 'ExampleNet'
                        Id      = 'aaaaaaaa-0000-4000-8000-000000000001'
                        Keyword = 'www.example.net'
                    }
                )
                $ruleFile = Export-TestJsonFile -FileName 'SecondFileKeywordRules.json' -InputObject @(
                    (Get-TestRule -Property @{RemoteKeywordAddress = @('ExampleNet')})
                )
                $getRuleSplat = @{
                    RuleFile                  = $ruleFile
                    DynamicKeywordAddressFile = $dkaFile, $secondDkaFile
                }
                $result = Get-FirewallRuleDefinition @getRuleSplat
            }

            It 'should resolve a dynamic keyword address from any of the files' {
                $result.RemoteDynamicKeywordAddresses.Keyword | Should -BeExactly 'www.example.net'
            }
        }

        Context 'When dynamic keyword addresses are not supported on this OS' {
            BeforeAll {
                Mock Test-DynamicKeywordAddressSupport {$false}
                $ruleFile = Export-TestJsonFile -FileName 'UnsupportedKeywordRules.json' -InputObject @(
                    (Get-TestRule -Property @{Name = 'Keyword Rule'; RemoteKeywordAddress = @('ExampleCom')})
                    (Get-TestRule -Property @{Name = 'Plain Rule'})
                )
                $result = Get-FirewallRuleDefinition -RuleFile $ruleFile -DynamicKeywordAddressFile $dkaFile
            }

            It 'should leave out rules that reference dynamic keyword addresses' {
                $result.Name | Should -BeExactly 'Plain Rule'
            }

            It 'should warn naming the skipped rules' {
                Should -Invoke Write-Warning -Exactly -Scope Context -ParameterFilter {
                    $Message -like '*not supported on this OS version*Keyword Rule'
                }
            }

            It 'should still reject an unknown dynamic keyword address' {
                $unknownFile = Export-TestJsonFile -FileName 'UnsupportedUnknownRules.json' -InputObject @(
                    (Get-TestRule -Property @{Name = 'Keyword Rule'; RemoteKeywordAddress = @('Missing')})
                )
                {Get-FirewallRuleDefinition -RuleFile $unknownFile -DynamicKeywordAddressFile $dkaFile} |
                    Should -Throw -ExpectedMessage '*references unknown dynamic keyword address Missing*'
            }
        }

        Context 'When a rule references an unknown dynamic keyword address' {
            BeforeAll {
                $ruleFile = Export-TestJsonFile -FileName 'UnknownKeywordRules.json' -InputObject @(
                    (Get-TestRule -Property @{Name = 'Unknown Keyword Rule'; RemoteKeywordAddress = @('Missing')})
                    (Get-TestRule -Property @{Name = 'Plain Rule'})
                )
            }

            It 'should throw naming the file, the rule and the unknown dynamic keyword address' {
                $expectedMessage = ("Unable to parse rule file '$ruleFile': Unknown Keyword Rule references " +
                    'unknown dynamic keyword address Missing')
                {Get-FirewallRuleDefinition -RuleFile $ruleFile -DynamicKeywordAddressFile $dkaFile} |
                    Should -Throw -ExpectedMessage $expectedMessage
            }
        }

        Context 'When a rule references a dynamic keyword address and no definitions are passed' {
            BeforeAll {
                $ruleFile = Export-TestJsonFile -FileName 'NoDefinitionRules.json' -InputObject @(
                    (Get-TestRule -Property @{Name = 'Keyword Rule'; RemoteKeywordAddress = @('Missing')})
                )
            }

            It 'should throw rather than drop the rule' {
                $expectedMessage = '*Keyword Rule references unknown dynamic keyword address Missing*'
                {Get-FirewallRuleDefinition -RuleFile $ruleFile} | Should -Throw -ExpectedMessage $expectedMessage
            }
        }

        Context 'When a rule cannot be converted to a rule object' {
            BeforeAll {
                $ruleFile = Export-TestJsonFile -FileName 'InvalidRules.json' -InputObject @(
                    (Get-TestRule -Property @{Name = 'Invalid Rule'; Protocol = 'NotAProtocol'})
                    (Get-TestRule -Property @{Name = 'Plain Rule'})
                )
                $result = Get-FirewallRuleDefinition -RuleFile $ruleFile
            }

            It 'should skip the invalid rule' {
                $result.Name | Should -BeExactly 'Plain Rule'
            }

            It 'should write a warning' {
                Should -Invoke Write-Warning -Exactly -Scope Context -ParameterFilter {
                    $Message -like 'Unable to create rule object from*'
                }
            }
        }

        Context 'When an Application is missing and WhenMissing is Skip' {
            BeforeAll {
                Mock Write-Verbose {}
                $ruleFile = Export-TestJsonFile -FileName 'SkipRules.json' -InputObject @(
                    (Get-TestRule -Property @{
                        Name        = 'Missing App Rule'
                        Application = $missingApplication + @{WhenMissing = 'Skip'}
                    })
                    (Get-TestRule -Property @{Name = 'Plain Rule'})
                )
                $result = Get-FirewallRuleDefinition -RuleFile $ruleFile
            }

            It 'should skip the rule' {
                $result.Name | Should -BeExactly 'Plain Rule'
            }

            It 'should not write a warning' {
                Should -Invoke Write-Warning -Times 0 -Scope Context
            }

            It 'should write a verbose message naming the skipped rule' {
                Should -Invoke Write-Verbose -Exactly -Scope Context -ParameterFilter {
                    $Message -like 'Skipping firewall rule Missing App Rule because application is missing:*'
                }
            }
        }

        Context 'When an Application is missing and WhenMissing is <WhenMissingLabel>' -ForEach @(
            @{WhenMissingLabel = 'Fail'; WhenMissing = @{WhenMissing = 'Fail'}}
            @{WhenMissingLabel = 'not specified'; WhenMissing = @{}}
        ) {
            BeforeAll {
                $ruleFile = Export-TestJsonFile -FileName 'FailRules.json' -InputObject @(
                    (Get-TestRule -Property @{Application = $missingApplication + $WhenMissing})
                )
            }

            It 'should throw that the application was not found' {
                {Get-FirewallRuleDefinition -RuleFile $ruleFile} |
                    Should -Throw -ExpectedMessage '*missing.exe was not found*'
            }

            It 'should name the rule file and the rule in the error' {
                {Get-FirewallRuleDefinition -RuleFile $ruleFile} |
                    Should -Throw -ExpectedMessage "Unable to parse rule file '$ruleFile': Rule Test Rule: *"
            }
        }

        Context 'When an Application definition is invalid' {
            BeforeAll {
                $ruleFile = Export-TestJsonFile -FileName 'MalformedAppRules.json' -InputObject @(
                    (Get-TestRule -Property @{
                        Application = @{Type = 'AppxPackage'; PackageName = 'Contoso.App'; WhenMissing = 'Skip'}
                    })
                )
            }

            It 'should throw even when WhenMissing is Skip' {
                {Get-FirewallRuleDefinition -RuleFile $ruleFile} |
                    Should -Throw -ExpectedMessage '*AppxPackage application requires Target*'
            }
        }

        Context 'When an Application resolves to an installed program' {
            BeforeAll {
                $appRoot = New-Item -Path (Join-Path $TestDrive 'InstalledAppRoot') -ItemType Directory
                $appExe = New-Item -Path (Join-Path $appRoot.FullName 'contoso.exe') -ItemType File
                $env:WF_TEST_INSTALLED_APP_ROOT = $appRoot.FullName
                $ruleFile = Export-TestJsonFile -FileName 'InstalledAppRules.json' -InputObject @(
                    (Get-TestRule -Property @{
                        Application = @{
                            Type           = 'ExeSearch'
                            ExecutableName = 'contoso.exe'
                            RootDirs       = @('$env:WF_TEST_INSTALLED_APP_ROOT')
                        }
                    })
                )
                $result = Get-FirewallRuleDefinition -RuleFile $ruleFile
            }

            AfterAll {
                Remove-Item -Path 'Env:\WF_TEST_INSTALLED_APP_ROOT'
            }

            It 'should set Program to the resolved executable' {
                $result.Program | Should -BeExactly $appExe.FullName
            }
        }

        Context 'When a secure rule is invalid' {
            BeforeAll {
                $ruleFile = Export-TestJsonFile -FileName 'Broken-Secure.json' -InputObject @(
                    (Get-TestRule -Property @{Encryption = 'InvalidEncryption'})
                )
            }

            It 'should throw' {
                {Get-FirewallRuleDefinition -RuleFile $ruleFile} |
                    Should -Throw -ExpectedMessage "Unable to parse rule file '$ruleFile'*"
            }
        }

        Context 'When a secure rule references dynamic keyword addresses by name' {
            BeforeAll {
                $ruleFile = Export-TestJsonFile -FileName 'Keyword-Secure.json' -InputObject @(
                    (Get-TestRule -Property @{
                        Name                 = 'Secure Keyword Rule'
                        RemoteKeywordAddress = @('ExampleCom')
                    })
                )
                $result = Get-FirewallRuleDefinition -RuleFile $ruleFile -DynamicKeywordAddressFile $dkaFile
            }

            It 'should return a SecureFirewallRule' {
                $result.GetType().Name | Should -BeExactly 'SecureFirewallRule'
            }

            It 'should attach the referenced dynamic keyword address' {
                $expectedId = [guid]'0cb44b78-a813-49de-8404-ce774763a6c4'
                $result.RemoteDynamicKeywordAddresses.Id | Should -Be $expectedId
            }
        }

        Context 'When a secure rule references an unknown dynamic keyword address' {
            BeforeAll {
                $ruleFile = Export-TestJsonFile -FileName 'UnknownKeyword-Secure.json' -InputObject @(
                    (Get-TestRule -Property @{Name = 'Secure Keyword Rule'; RemoteKeywordAddress = @('Missing')})
                )
            }

            It 'should throw naming the rule and the unknown dynamic keyword address' {
                $expectedMessage = '*Secure Keyword Rule references unknown dynamic keyword address Missing*'
                {Get-FirewallRuleDefinition -RuleFile $ruleFile -DynamicKeywordAddressFile $dkaFile} |
                    Should -Throw -ExpectedMessage $expectedMessage
            }
        }

        Context 'When a secure rule Application is missing and WhenMissing is Skip' {
            BeforeAll {
                Mock Write-Verbose {}
                $ruleFile = Export-TestJsonFile -FileName 'Skip-Secure.json' -InputObject @(
                    (Get-TestRule -Property @{
                        Name        = 'Missing App Secure Rule'
                        Application = $missingApplication + @{WhenMissing = 'Skip'}
                    })
                    (Get-TestRule -Property @{Name = 'Plain Secure Rule'})
                )
                $result = Get-FirewallRuleDefinition -RuleFile $ruleFile
            }

            It 'should skip only that rule' {
                $result.Name | Should -BeExactly 'Plain Secure Rule'
            }

            It 'should return the other rules as SecureFirewallRule objects' {
                $result.GetType().Name | Should -BeExactly 'SecureFirewallRule'
            }
        }

        Context 'When rules in different files have the same name' {
            BeforeAll {
                $firstFile = Export-TestJsonFile -FileName 'DuplicateOne.json' -InputObject @(
                    (Get-TestRule -Property @{Name = 'Duplicate Rule'})
                )
                $secondFile = Export-TestJsonFile -FileName 'DuplicateTwo.json' -InputObject @(
                    (Get-TestRule -Property @{Name = 'Duplicate Rule'; Protocol = 'UDP'})
                )
            }

            It 'should throw naming the duplicate rule' {
                {Get-FirewallRuleDefinition -RuleFile $firstFile, $secondFile} |
                    Should -Throw -ExpectedMessage '*RuleNames: Duplicate Rule'
            }
        }

        Context 'When a rule file is not valid JSON' {
            BeforeAll {
                $ruleFile = Join-Path $TestDrive 'NotJson.json'
                Set-Content -Path $ruleFile -Value '{ this is not json'
            }

            It 'should throw naming the rule file' {
                {Get-FirewallRuleDefinition -RuleFile $ruleFile} |
                    Should -Throw -ExpectedMessage "Unable to parse rule file '$ruleFile'*"
            }
        }

        Context 'When a rule file does not exist' {
            BeforeAll {
                $ruleFile = Join-Path $TestDrive 'DoesNotExist.json'
            }

            It 'should throw naming the rule file' {
                {Get-FirewallRuleDefinition -RuleFile $ruleFile} |
                    Should -Throw -ExpectedMessage "Unable to parse rule file '$ruleFile'*"
            }
        }

        Context 'When a dynamic keyword address file is not valid JSON' {
            BeforeAll {
                $badDkaFile = Join-Path $TestDrive 'NotJsonKeywords.json'
                Set-Content -Path $badDkaFile -Value '{ this is not json'
                $ruleFile = Export-TestJsonFile -FileName 'BadDkaFileRules.json' -InputObject @(Get-TestRule)
            }

            It 'should throw naming the dynamic keyword address file' {
                {Get-FirewallRuleDefinition -RuleFile $ruleFile -DynamicKeywordAddressFile $badDkaFile} |
                    Should -Throw -ExpectedMessage "Unable to parse dynamic keyword address file '$badDkaFile'*"
            }
        }

        Context 'When a dynamic keyword address name is defined more than once' {
            BeforeAll {
                $duplicateDkaFile = Export-TestJsonFile -FileName 'DuplicateKeywords.json' -InputObject @(
                    @{
                        Name    = 'ExampleCom'
                        Id      = 'aaaaaaaa-0000-4000-8000-000000000001'
                        Keyword = 'www.example.com'
                    }
                )
                $ruleFile = Export-TestJsonFile -FileName 'DuplicateDkaRules.json' -InputObject @(Get-TestRule)
                $getRuleSplat = @{
                    RuleFile                  = $ruleFile
                    DynamicKeywordAddressFile = $dkaFile, $duplicateDkaFile
                }
            }

            It 'should throw naming the duplicate dynamic keyword address' {
                {Get-FirewallRuleDefinition @getRuleSplat} |
                    Should -Throw -ExpectedMessage 'Dynamic keyword address ExampleCom is defined more than once'
            }
        }
    }
}
