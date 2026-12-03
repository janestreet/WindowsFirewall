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
    Describe 'Expand-WindowsFirewallEnvironmentPath' {
        BeforeAll {
            [Environment]::SetEnvironmentVariable('WF_TEST_ROOT', 'C:\Contoso')
            [Environment]::SetEnvironmentVariable('WF_TEST_SUBDIR', 'App')
            [Environment]::SetEnvironmentVariable('WF_TEST_ROOT(x86)', 'C:\Contoso (x86)')
        }

        AfterAll {
            [Environment]::SetEnvironmentVariable('WF_TEST_ROOT', $null)
            [Environment]::SetEnvironmentVariable('WF_TEST_SUBDIR', $null)
            [Environment]::SetEnvironmentVariable('WF_TEST_ROOT(x86)', $null)
        }

        Context 'When a path contains environment variable tokens' {
            It 'should expand <Path> to <Expected>' -ForEach @(
                @{Path = '$env:WF_TEST_ROOT\bin'; Expected = 'C:\Contoso\bin'}
                @{Path = '${env:WF_TEST_ROOT}\bin'; Expected = 'C:\Contoso\bin'}
                @{Path = '${env:WF_TEST_ROOT(x86)}\bin'; Expected = 'C:\Contoso (x86)\bin'}
                @{Path = '$env:WF_TEST_ROOT\$env:WF_TEST_SUBDIR'; Expected = 'C:\Contoso\App'}
                @{Path = '$Env:WF_TEST_ROOT\bin'; Expected = 'C:\Contoso\bin'}
                @{Path = '$ENV:WF_TEST_ROOT\bin'; Expected = 'C:\Contoso\bin'}
                @{Path = '${ENV:WF_TEST_ROOT}\bin'; Expected = 'C:\Contoso\bin'}
            ) {
                Expand-WindowsFirewallEnvironmentPath -Path $Path | Should -BeExactly $Expected
            }
        }

        Context 'When a path contains no environment variable tokens' {
            It 'should return the path unchanged' {
                Expand-WindowsFirewallEnvironmentPath -Path 'C:\Program Files\Contoso' |
                    Should -BeExactly 'C:\Program Files\Contoso'
            }
        }

        Context 'When multiple paths are passed' {
            BeforeAll {
                $paths = @('$env:WF_TEST_ROOT\one', '${env:WF_TEST_ROOT}\two')
                $result = Expand-WindowsFirewallEnvironmentPath -Path $paths
            }

            It 'should expand every path in order' {
                $result | Should -Be @('C:\Contoso\one', 'C:\Contoso\two')
            }
        }

        Context 'When paths are passed through the pipeline' {
            BeforeAll {
                $result = '$env:WF_TEST_ROOT\one', '$env:WF_TEST_ROOT\two' | Expand-WindowsFirewallEnvironmentPath
            }

            It 'should expand every path in order' {
                $result | Should -Be @('C:\Contoso\one', 'C:\Contoso\two')
            }
        }

        Context 'When a path references an undefined environment variable' {
            It 'should throw' {
                $expectedMessage = '*Environment variable WF_TEST_UNDEFINED_VARIABLE is not defined*'
                {Expand-WindowsFirewallEnvironmentPath -Path '$env:WF_TEST_UNDEFINED_VARIABLE\bin'} |
                    Should -Throw -ExpectedMessage $expectedMessage
            }
        }
    }
}
