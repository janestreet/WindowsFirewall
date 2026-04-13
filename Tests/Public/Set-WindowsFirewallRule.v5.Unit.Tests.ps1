#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)\\Tests\b.*', '$1\$1.psd1'
    $moduleName   = $manifestPath -replace '.*\\|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'Set-WindowsFirewallRule' {
        BeforeAll {
            Mock Write-FirewallConfigResults {}
            Mock Get-NetFirewallRule          { @() }
            Mock Get-NetIPsecRule             { @() }
            Mock New-NetFirewallRule          {}
            Mock Set-NetFirewallRule          {}
            Mock Remove-NetFirewallRule       {}
            Mock Disable-NetFirewallRule      {}
        }

        Context 'Administrator check' {
            It 'throws when the caller is not a member of the Administrators group' {
                # This test is only meaningful when running as a non-admin user.
                # The function checks for SID S-1-5-32-544 (local Administrators group).
                $currentGroups = ([System.Security.Principal.WindowsIdentity]::GetCurrent().groups).value
                if ($currentGroups -notcontains 'S-1-5-32-544') {
                    { Set-WindowsFirewallRule -RuleFile 'C:\dummy.json' } |
                        Should -Throw 'This function must be run as Administrator'
                }
                else {
                    Set-ItResult -Skipped -Because 'Test is running as Administrator'
                }
            }
        }

        Context 'File validation (requires admin)' {
            BeforeAll {
                # Mock the admin SID check by patching WindowsIdentity
                # We mock Get-Content so that even if admin, an invalid JSON won't proceed
                Mock Test-Path { $false }
            }

            It 'throws when a rule file does not exist' {
                $currentGroups = ([System.Security.Principal.WindowsIdentity]::GetCurrent().groups).value
                if ($currentGroups -contains 'S-1-5-32-544') {
                    { Set-WindowsFirewallRule -RuleFile 'C:\nonexistent\rules.json' } |
                        Should -Throw
                }
                else {
                    Set-ItResult -Skipped -Because 'Test requires Administrator to reach file validation'
                }
            }
        }

        Context 'Rule processing (requires admin)' {
            BeforeAll {
                $script:ruleJson = @(
                    [pscustomobject]@{
                        Name          = 'Allow_HTTPS'
                        DisplayName   = 'Allow HTTPS'
                        Description   = ''
                        Enabled       = 'True'
                        Group         = 'WebTraffic'
                        Profile       = 'Domain'
                        LocalAddress  = 'Any'
                        LocalPort     = '443'
                        RemoteAddress = 'Any'
                        RemotePort    = 'Any'
                        Protocol      = 'TCP'
                        Action        = 'Allow'
                        Direction     = 'Inbound'
                    }
                ) | ConvertTo-Json

                Mock Test-Path       { $true }
                Mock Get-Content     { $script:ruleJson }
                Mock Get-WindowsFirewallRule { $null }
                Mock Get-NetFirewallRule     { @() }
            }

            It 'calls Write-FirewallConfigResults after processing' {
                $currentGroups = ([System.Security.Principal.WindowsIdentity]::GetCurrent().groups).value
                if ($currentGroups -contains 'S-1-5-32-544') {
                    Set-WindowsFirewallRule -RuleFile 'C:\rules\BaselineRules.json' -Test
                    Should -Invoke Write-FirewallConfigResults -Times 1
                }
                else {
                    Set-ItResult -Skipped -Because 'Test requires Administrator'
                }
            }

            It 'does not produce console output when Write-FirewallConfigResults is mocked' {
                $currentGroups = ([System.Security.Principal.WindowsIdentity]::GetCurrent().groups).value
                if ($currentGroups -contains 'S-1-5-32-544') {
                    $output = Set-WindowsFirewallRule -RuleFile 'C:\rules\BaselineRules.json' `
                        -Test 6>&1 4>&1 3>&1
                    $output | Should -BeNullOrEmpty
                }
                else {
                    Set-ItResult -Skipped -Because 'Test requires Administrator'
                }
            }
        }

        Context 'Duplicate rule name detection (requires admin)' {
            BeforeAll {
                $script:duplicateJson = @(
                    [pscustomobject]@{
                        Name = 'Allow_Dupe'; Protocol = 'TCP'; LocalPort = '80'
                        RemotePort = 'Any'; Action = 'Allow'; Direction = 'Inbound'
                        Enabled = 'True'; Group = 'G1'; Profile = 'Domain'
                        LocalAddress = 'Any'; RemoteAddress = 'Any'
                    },
                    [pscustomobject]@{
                        Name = 'Allow_Dupe'; Protocol = 'TCP'; LocalPort = '443'
                        RemotePort = 'Any'; Action = 'Allow'; Direction = 'Inbound'
                        Enabled = 'True'; Group = 'G1'; Profile = 'Domain'
                        LocalAddress = 'Any'; RemoteAddress = 'Any'
                    }
                ) | ConvertTo-Json

                Mock Test-Path   { $true }
                Mock Get-Content { $script:duplicateJson }
            }

            It 'throws when two rules in the same file share a name' {
                $currentGroups = ([System.Security.Principal.WindowsIdentity]::GetCurrent().groups).value
                if ($currentGroups -contains 'S-1-5-32-544') {
                    { Set-WindowsFirewallRule -RuleFile 'C:\rules\Dupes.json' } |
                        Should -Throw
                }
                else {
                    Set-ItResult -Skipped -Because 'Test requires Administrator'
                }
            }
        }
    }
}
