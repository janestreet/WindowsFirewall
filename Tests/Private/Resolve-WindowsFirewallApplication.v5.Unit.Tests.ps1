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
    Describe 'Resolve-WindowsFirewallApplication' {
        Context 'When an AppxPackage application targets a program' {
            BeforeAll {
                Mock Get-AppxPackage {
                    [pscustomobject]@{
                        Version         = '1.0.0'
                        InstallLocation = 'C:\Program Files\WindowsApps\Contoso.App_1.0.0'
                        PackageFullName = 'Contoso.App_1.0.0_x64__abc123'
                    }
                }
                Mock Test-Path {$true}
                $application = @{
                    Type                   = 'AppxPackage'
                    Target                 = 'Program'
                    PackageName            = 'Contoso.App'
                    ExecutableRelativePath = 'app\ContosoApp.exe'
                }
                $result = Resolve-WindowsFirewallApplication -Application $application -RuleName 'Test Rule'
            }

            It 'should return the executable path inside the package install location' {
                $expectedProgram = 'C:\Program Files\WindowsApps\Contoso.App_1.0.0\app\ContosoApp.exe'
                $result.Program | Should -BeExactly $expectedProgram
            }

            It 'should not return a Package' {
                $result.Package | Should -BeNullOrEmpty
            }

            It 'should look up the package for all users' {
                Should -Invoke Get-AppxPackage -Exactly -Scope Context -ParameterFilter {
                    $Name -eq 'Contoso.App' -and $AllUsers
                }
            }
        }

        Context 'When multiple versions of an AppxPackage are installed' {
            BeforeAll {
                Mock Get-AppxPackage {
                    [pscustomobject]@{
                        Version         = '1.0.0'
                        InstallLocation = 'C:\Program Files\WindowsApps\Contoso.App_1.0.0'
                        PackageFullName = 'Contoso.App_1.0.0_x64__abc123'
                    }
                    [pscustomobject]@{
                        Version         = '2.0.0'
                        InstallLocation = 'C:\Program Files\WindowsApps\Contoso.App_2.0.0'
                        PackageFullName = 'Contoso.App_2.0.0_x64__abc123'
                    }
                }
                Mock Test-Path {$true}
                $application = @{
                    Type                   = 'AppxPackage'
                    Target                 = 'Program'
                    PackageName            = 'Contoso.App'
                    ExecutableRelativePath = 'app\ContosoApp.exe'
                }
                $result = Resolve-WindowsFirewallApplication -Application $application -RuleName 'Test Rule'
            }

            It 'should return the executable path from the newest version' {
                $expectedProgram = 'C:\Program Files\WindowsApps\Contoso.App_2.0.0\app\ContosoApp.exe'
                $result.Program | Should -BeExactly $expectedProgram
            }
        }

        Context 'When the installed AppxPackage versions sort differently as text' {
            BeforeAll {
                # Get-AppxPackage returns Version as a string, where '1.9.0.0' sorts above '1.10.0.0'
                Mock Get-AppxPackage {
                    [pscustomobject]@{
                        Version         = '1.9.0.0'
                        InstallLocation = 'C:\Program Files\WindowsApps\Contoso.App_1.9.0.0'
                        PackageFullName = 'Contoso.App_1.9.0.0_x64__abc123'
                    }
                    [pscustomobject]@{
                        Version         = '1.10.0.0'
                        InstallLocation = 'C:\Program Files\WindowsApps\Contoso.App_1.10.0.0'
                        PackageFullName = 'Contoso.App_1.10.0.0_x64__abc123'
                    }
                }
                Mock Test-Path {$true}
                $application = @{
                    Type                   = 'AppxPackage'
                    Target                 = 'Program'
                    PackageName            = 'Contoso.App'
                    ExecutableRelativePath = 'app\ContosoApp.exe'
                }
                $result = Resolve-WindowsFirewallApplication -Application $application -RuleName 'Test Rule'
            }

            It 'should return the executable path from the highest version' {
                $result.Program | Should -BeLike '*Contoso.App_1.10.0.0*ContosoApp.exe'
            }
        }

        Context 'When the newest AppxPackage version has no InstallLocation' {
            BeforeAll {
                Mock Get-AppxPackage {
                    [pscustomobject]@{
                        Version         = '1.0.0'
                        InstallLocation = 'C:\Program Files\WindowsApps\Contoso.App_1.0.0'
                        PackageFullName = 'Contoso.App_1.0.0_x64__abc123'
                    }
                    [pscustomobject]@{
                        Version         = '2.0.0'
                        InstallLocation = ''
                        PackageFullName = 'Contoso.App_2.0.0_x64__abc123'
                    }
                }
                Mock Test-Path {$true}
                $application = @{
                    Type                   = 'AppxPackage'
                    Target                 = 'Program'
                    PackageName            = 'Contoso.App'
                    ExecutableRelativePath = 'app\ContosoApp.exe'
                }
                $result = Resolve-WindowsFirewallApplication -Application $application -RuleName 'Test Rule'
            }

            It 'should return the executable path from the newest version with an InstallLocation' {
                $expectedProgram = 'C:\Program Files\WindowsApps\Contoso.App_1.0.0\app\ContosoApp.exe'
                $result.Program | Should -BeExactly $expectedProgram
            }
        }

        Context 'When no AppxPackage version has an InstallLocation' {
            BeforeAll {
                Mock Get-AppxPackage {
                    [pscustomobject]@{
                        Version         = '2.0.0'
                        InstallLocation = ''
                        PackageFullName = 'Contoso.App_2.0.0_x64__abc123'
                    }
                    [pscustomobject]@{
                        Version         = '1.0.0'
                        InstallLocation = $null
                        PackageFullName = 'Contoso.App_1.0.0_x64__abc123'
                    }
                }
                $application = @{
                    Type                   = 'AppxPackage'
                    Target                 = 'Program'
                    PackageName            = 'Contoso.App'
                    ExecutableRelativePath = 'app\ContosoApp.exe'
                }
                $resolveSplat = @{
                    Application = $application
                    RuleName    = 'Test Rule'
                }
            }

            It 'should throw a missing application exception' {
                {Resolve-WindowsFirewallApplication @resolveSplat} |
                    Should -Throw -ExceptionType ([WindowsFirewallMissingApplicationException])
            }

            It 'should name the registered packages in the error' {
                $expectedMessage = ('AppxPackage Contoso.App has no InstallLocation: ' +
                    'Contoso.App_2.0.0_x64__abc123, Contoso.App_1.0.0_x64__abc123')
                {Resolve-WindowsFirewallApplication @resolveSplat} |
                    Should -Throw -ExpectedMessage $expectedMessage
            }
        }

        Context 'When the AppxPackage is not installed' {
            BeforeAll {
                Mock Get-AppxPackage {}
                $application = @{
                    Type                   = 'AppxPackage'
                    Target                 = 'Program'
                    PackageName            = 'Contoso.App'
                    ExecutableRelativePath = 'app\ContosoApp.exe'
                    WhenMissing            = 'Skip'
                }
                $resolveSplat = @{
                    Application = $application
                    RuleName    = 'Test Rule'
                }
            }

            It 'should throw that the package was not found' {
                {Resolve-WindowsFirewallApplication @resolveSplat} |
                    Should -Throw -ExpectedMessage 'AppxPackage Contoso.App was not found'
            }

            It 'should throw a missing application exception' {
                {Resolve-WindowsFirewallApplication @resolveSplat} |
                    Should -Throw -ExceptionType ([WindowsFirewallMissingApplicationException])
            }

            It 'should carry the WhenMissing setting on the exception' {
                $errorRecord = {Resolve-WindowsFirewallApplication @resolveSplat} | Should -Throw -PassThru
                $errorRecord.Exception.WhenMissing | Should -Be 'Skip'
            }

            It 'should carry the rule name on the exception' {
                $errorRecord = {Resolve-WindowsFirewallApplication @resolveSplat} | Should -Throw -PassThru
                $errorRecord.Exception.RuleName | Should -BeExactly 'Test Rule'
            }
        }

        Context 'When WhenMissing is not specified' {
            BeforeAll {
                Mock Get-AppxPackage {}
                $application = @{
                    Type                   = 'AppxPackage'
                    Target                 = 'Program'
                    PackageName            = 'Contoso.App'
                    ExecutableRelativePath = 'app\ContosoApp.exe'
                }
            }

            It 'should default WhenMissing to Fail' {
                $errorRecord = {Resolve-WindowsFirewallApplication -Application $application} |
                    Should -Throw -PassThru
                $errorRecord.Exception.WhenMissing | Should -Be 'Fail'
            }
        }

        Context 'When the AppxPackage executable does not exist' {
            BeforeAll {
                Mock Get-AppxPackage {
                    [pscustomobject]@{
                        Version         = '1.0.0'
                        InstallLocation = 'C:\Program Files\WindowsApps\Contoso.App_1.0.0'
                        PackageFullName = 'Contoso.App_1.0.0_x64__abc123'
                    }
                }
                Mock Test-Path {$false}
                $application = @{
                    Type                   = 'AppxPackage'
                    Target                 = 'Program'
                    PackageName            = 'Contoso.App'
                    ExecutableRelativePath = 'app\ContosoApp.exe'
                }
                $resolveSplat = @{
                    Application = $application
                    RuleName    = 'Test Rule'
                }
            }

            It 'should throw that the executable was not found' {
                $expectedMessage = ('AppxPackage executable was not found at ' +
                    'C:\Program Files\WindowsApps\Contoso.App_1.0.0\app\ContosoApp.exe')
                {Resolve-WindowsFirewallApplication @resolveSplat} |
                    Should -Throw -ExpectedMessage $expectedMessage
            }

            It 'should throw a missing application exception' {
                {Resolve-WindowsFirewallApplication @resolveSplat} |
                    Should -Throw -ExceptionType ([WindowsFirewallMissingApplicationException])
            }
        }

        Context 'When an AppxPackage application targets a package' {
            BeforeAll {
                Mock Get-AppxPackage {}
                Mock ConvertTo-WindowsFirewallPackageSid {'S-1-15-2-1-2-3-4-5-6-7'}
                $application = @{
                    Type              = 'AppxPackage'
                    Target            = 'Package'
                    PackageFamilyName = 'Contoso.App_abc123'
                }
                $result = Resolve-WindowsFirewallApplication -Application $application -RuleName 'Test Rule'
            }

            It 'should return the package SID' {
                $result.Package | Should -BeExactly 'S-1-15-2-1-2-3-4-5-6-7'
            }

            It 'should derive the package SID from the package family name' {
                Should -Invoke ConvertTo-WindowsFirewallPackageSid -Exactly -Scope Context -ParameterFilter {
                    $PackageFamilyName -eq 'Contoso.App_abc123'
                }
            }

            It 'should not return a Program' {
                $result.Program | Should -BeNullOrEmpty
            }

            It 'should not look up installed packages' {
                Should -Invoke Get-AppxPackage -Times 0 -Scope Context
            }
        }

        Context 'When the package SID of an AppxPackage application cannot be derived' {
            BeforeAll {
                Mock ConvertTo-WindowsFirewallPackageSid {throw 'Unable to derive the package SID'}
                $application = @{
                    Type              = 'AppxPackage'
                    Target            = 'Package'
                    PackageFamilyName = 'Contoso.App_abc123'
                }
            }

            It 'should throw a config exception' {
                {Resolve-WindowsFirewallApplication -Application $application -RuleName 'Test Rule'} |
                    Should -Throw -ExceptionType ([WindowsFirewallApplicationConfigException])
            }
        }

        Context 'When an ExeSearch application matches a directory pattern' {
            BeforeAll {
                $appRoot = New-Item -Path (Join-Path $TestDrive 'PatternRoot') -ItemType Directory
                $matchingDir = New-Item -Path (Join-Path $appRoot.FullName 'contoso-1.0.0') -ItemType Directory
                $otherDir = New-Item -Path (Join-Path $appRoot.FullName 'other') -ItemType Directory
                $matchingExe = New-Item -Path (Join-Path $matchingDir.FullName 'contoso.exe') -ItemType File
                $otherExe = New-Item -Path (Join-Path $otherDir.FullName 'contoso.exe') -ItemType File
                $matchingExe.CreationTime = Get-Date -Year 2024 -Month 1 -Day 1
                $otherExe.CreationTime = Get-Date -Year 2024 -Month 2 -Day 1
                $env:WF_TEST_PATTERN_ROOT = $appRoot.FullName
                $application = @{
                    Type                 = 'ExeSearch'
                    ExecutableName       = 'contoso.exe'
                    RootDirs             = @('$env:WF_TEST_PATTERN_ROOT')
                    Depth                = 2
                    DirectoryNamePattern = '^contoso-'
                }
                $result = Resolve-WindowsFirewallApplication -Application $application -RuleName 'Test Rule'
            }

            AfterAll {
                Remove-Item -Path 'Env:\WF_TEST_PATTERN_ROOT'
            }

            It 'should return the executable in the matching directory' {
                $result.Program | Should -BeExactly $matchingExe.FullName
            }
        }

        Context 'When an ExeSearch application finds multiple versions' {
            BeforeAll {
                $appRoot = New-Item -Path (Join-Path $TestDrive 'VersionRoot') -ItemType Directory
                $oldDir = New-Item -Path (Join-Path $appRoot.FullName 'contoso-1.0.0') -ItemType Directory
                $newDir = New-Item -Path (Join-Path $appRoot.FullName 'contoso-2.0.0') -ItemType Directory
                $oldExe = New-Item -Path (Join-Path $oldDir.FullName 'contoso.exe') -ItemType File
                $newExe = New-Item -Path (Join-Path $newDir.FullName 'contoso.exe') -ItemType File
                $oldExe.CreationTime = Get-Date -Year 2024 -Month 1 -Day 1
                $newExe.CreationTime = Get-Date -Year 2024 -Month 2 -Day 1
                $env:WF_TEST_VERSION_ROOT = $appRoot.FullName
                $application = @{
                    Type           = 'ExeSearch'
                    ExecutableName = 'contoso.exe'
                    RootDirs       = @('${env:WF_TEST_VERSION_ROOT}')
                    Depth          = 2
                }
                $result = Resolve-WindowsFirewallApplication -Application $application -RuleName 'Test Rule'
            }

            AfterAll {
                Remove-Item -Path 'Env:\WF_TEST_VERSION_ROOT'
            }

            It 'should return the executable with the newest CreationTime' {
                $result.Program | Should -BeExactly $newExe.FullName
            }
        }

        Context 'When an ExeSearch executable is deeper than Depth' {
            BeforeAll {
                $appRoot = New-Item -Path (Join-Path $TestDrive 'DepthRoot') -ItemType Directory
                $appDir = New-Item -Path (Join-Path $appRoot.FullName 'contoso') -ItemType Directory
                New-Item -Path (Join-Path $appDir.FullName 'contoso.exe') -ItemType File > $null
                $env:WF_TEST_DEPTH_ROOT = $appRoot.FullName
                $application = @{
                    Type           = 'ExeSearch'
                    ExecutableName = 'contoso.exe'
                    RootDirs       = @('$env:WF_TEST_DEPTH_ROOT')
                    Depth          = 0
                }
                $resolveSplat = @{
                    Application = $application
                    RuleName    = 'Test Rule'
                }
            }

            AfterAll {
                Remove-Item -Path 'Env:\WF_TEST_DEPTH_ROOT'
            }

            It 'should throw that the executable was not found' {
                {Resolve-WindowsFirewallApplication @resolveSplat} |
                    Should -Throw -ExpectedMessage 'contoso.exe was not found in *'
            }
        }

        Context 'When an ExeSearch executable is not found' {
            BeforeAll {
                $appRoot = New-Item -Path (Join-Path $TestDrive 'EmptyRoot') -ItemType Directory
                $env:WF_TEST_EMPTY_ROOT = $appRoot.FullName
                $application = @{
                    Type           = 'ExeSearch'
                    ExecutableName = 'missing.exe'
                    RootDirs       = @('$env:WF_TEST_EMPTY_ROOT')
                }
                $resolveSplat = @{
                    Application = $application
                    RuleName    = 'Test Rule'
                }
            }

            AfterAll {
                Remove-Item -Path 'Env:\WF_TEST_EMPTY_ROOT'
            }

            It 'should throw a missing application exception' {
                {Resolve-WindowsFirewallApplication @resolveSplat} |
                    Should -Throw -ExceptionType ([WindowsFirewallMissingApplicationException])
            }

            It 'should name the searched directories in the error' {
                $expectedMessage = "missing.exe was not found in $($appRoot.FullName)"
                {Resolve-WindowsFirewallApplication @resolveSplat} |
                    Should -Throw -ExpectedMessage $expectedMessage
            }
        }

        Context 'When an ExeSearch root directory does not exist' {
            BeforeAll {
                $env:WF_TEST_MISSING_ROOT = Join-Path $TestDrive 'DoesNotExist'
                $application = @{
                    Type           = 'ExeSearch'
                    ExecutableName = 'contoso.exe'
                    RootDirs       = @('$env:WF_TEST_MISSING_ROOT')
                }
                $resolveSplat = @{
                    Application = $application
                    RuleName    = 'Test Rule'
                }
            }

            AfterAll {
                Remove-Item -Path 'Env:\WF_TEST_MISSING_ROOT'
            }

            It 'should throw a missing application exception' {
                {Resolve-WindowsFirewallApplication @resolveSplat} |
                    Should -Throw -ExceptionType ([WindowsFirewallMissingApplicationException])
            }

            It 'should name the missing directory in the error' {
                $expectedMessage = "Directory $(Join-Path $TestDrive 'DoesNotExist') does not exist"
                {Resolve-WindowsFirewallApplication @resolveSplat} |
                    Should -Throw -ExpectedMessage $expectedMessage
            }
        }

        Context 'When an ExeSearch application does not specify RootDirs or Depth' {
            BeforeAll {
                Mock Test-Path {$true}
                Mock Get-ChildItem {
                    [pscustomobject]@{
                        FullName     = 'C:\Program Files\Contoso\contoso.exe'
                        CreationTime = Get-Date -Year 2024 -Month 1 -Day 1
                    }
                }
                $application = @{
                    Type           = 'ExeSearch'
                    ExecutableName = 'contoso.exe'
                }
                $result = Resolve-WindowsFirewallApplication -Application $application -RuleName 'Test Rule'
            }

            It 'should search Program Files and Program Files (x86)' {
                Should -Invoke Get-ChildItem -Exactly -Scope Context -ParameterFilter {
                    $Path -contains $env:ProgramFiles -and $Path -contains ${env:ProgramFiles(x86)}
                }
            }

            It 'should search to a depth of 5' {
                Should -Invoke Get-ChildItem -Exactly -Scope Context -ParameterFilter {$Depth -eq 5}
            }

            It 'should return the found executable' {
                $result.Program | Should -BeExactly 'C:\Program Files\Contoso\contoso.exe'
            }
        }

        Context 'When the Application definition is invalid' {
            BeforeDiscovery {
                $invalidApplicationCases = @(
                    @{
                        Description     = 'WhenMissing is not Fail or Skip'
                        Application     = @{
                            Type           = 'ExeSearch'
                            ExecutableName = 'contoso.exe'
                            WhenMissing    = 'Ignore'
                        }
                        ExpectedMessage = 'Application WhenMissing must be Fail or Skip, not Ignore'
                    }
                    @{
                        Description     = 'Type is missing'
                        Application     = @{ExecutableName = 'contoso.exe'}
                        ExpectedMessage = 'Application requires Type'
                    }
                    @{
                        Description     = 'Type is not supported'
                        Application     = @{Type = 'Msi'}
                        ExpectedMessage = 'Unsupported application type Msi'
                    }
                    @{
                        Description     = 'an AppxPackage has no Target'
                        Application     = @{Type = 'AppxPackage'; PackageName = 'Contoso.App'}
                        ExpectedMessage = 'AppxPackage application requires Target'
                    }
                    @{
                        Description     = 'an AppxPackage Target is not supported'
                        Application     = @{Type = 'AppxPackage'; Target = 'Service'}
                        ExpectedMessage = 'Unsupported AppxPackage target Service'
                    }
                    @{
                        Description     = 'an AppxPackage program has no PackageName'
                        Application     = @{
                            Type                   = 'AppxPackage'
                            Target                 = 'Program'
                            ExecutableRelativePath = 'app\ContosoApp.exe'
                        }
                        ExpectedMessage = 'AppxPackage application with Target Program requires PackageName'
                    }
                    @{
                        Description     = 'an AppxPackage program has no ExecutableRelativePath'
                        Application     = @{Type = 'AppxPackage'; Target = 'Program'; PackageName = 'Contoso.App'}
                        ExpectedMessage = ('AppxPackage application with Target Program requires ' +
                            'ExecutableRelativePath')
                    }
                    @{
                        Description     = 'an AppxPackage package has no PackageFamilyName'
                        Application     = @{Type = 'AppxPackage'; Target = 'Package'}
                        ExpectedMessage = 'AppxPackage application with Target Package requires PackageFamilyName'
                    }
                    @{
                        Description     = 'an ExeSearch has no ExecutableName'
                        Application     = @{Type = 'ExeSearch'}
                        ExpectedMessage = 'ExeSearch application requires ExecutableName'
                    }
                    @{
                        Description     = 'an ExeSearch root uses an undefined environment variable'
                        Application     = @{
                            Type           = 'ExeSearch'
                            ExecutableName = 'contoso.exe'
                            RootDirs       = @('$env:WF_TEST_UNDEFINED_VARIABLE')
                        }
                        ExpectedMessage = '*Environment variable WF_TEST_UNDEFINED_VARIABLE is not defined*'
                    }
                )
            }

            BeforeAll {
                Mock Get-AppxPackage {}
            }

            It 'should throw a config exception when <Description>' -ForEach $invalidApplicationCases {
                {Resolve-WindowsFirewallApplication -Application $Application -RuleName 'Test Rule'} |
                    Should -Throw -ExceptionType ([WindowsFirewallApplicationConfigException])
            }

            It 'should throw the expected message when <Description>' -ForEach $invalidApplicationCases {
                {Resolve-WindowsFirewallApplication -Application $Application -RuleName 'Test Rule'} |
                    Should -Throw -ExpectedMessage $ExpectedMessage
            }
        }

        Context 'When an ExeSearch Depth is not an integer' {
            BeforeAll {
                $appRoot = New-Item -Path (Join-Path $TestDrive 'BadDepthRoot') -ItemType Directory
                $env:WF_TEST_BAD_DEPTH_ROOT = $appRoot.FullName
                $application = @{
                    Type           = 'ExeSearch'
                    ExecutableName = 'contoso.exe'
                    RootDirs       = @('$env:WF_TEST_BAD_DEPTH_ROOT')
                    Depth          = 'deep'
                }
                $resolveSplat = @{
                    Application = $application
                    RuleName    = 'Test Rule'
                }
            }

            AfterAll {
                Remove-Item -Path 'Env:\WF_TEST_BAD_DEPTH_ROOT'
            }

            It 'should throw a config exception' {
                {Resolve-WindowsFirewallApplication @resolveSplat} |
                    Should -Throw -ExceptionType ([WindowsFirewallApplicationConfigException])
            }

            It 'should name the invalid Depth in the error' {
                {Resolve-WindowsFirewallApplication @resolveSplat} |
                    Should -Throw -ExpectedMessage 'ExeSearch application Depth must be an integer, not deep'
            }
        }
    }
}
