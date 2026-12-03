#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

[Diagnostics.CodeAnalysis.SuppressMessageAttribute(
    'PSUseDeclaredVarsMoreThanAssignments', '',
    Justification = 'Pester variables assigned in BeforeAll are used by It blocks and mocks at runtime')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute(
    'PSAvoidGlobalVars', '',
    Justification = 'Mocks of native commands must set the global LASTEXITCODE that the function checks')]
param ()

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)[/\\]Tests\b.*', '$1/$1.psd1'
    $moduleName = $manifestPath -replace '.*[/\\]|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'Get-WindowsFirewallWfpFilter' {
        BeforeAll {
            # Matches the structure of real exports, where each filter repeats the key of its layer.
            # netsh appends a status line after the closing element, which has to be trimmed before parsing
            $wfpStateXml = @(
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<wfpstate>'
                '  <layers>'
                '    <item>'
                '      <layer>'
                '        <layerKey>FWPM_LAYER_ALE_AUTH_CONNECT_V4</layerKey>'
                '      </layer>'
                '      <filters>'
                '        <item>'
                '          <filterId>67890</filterId>'
                '          <layerKey>FWPM_LAYER_ALE_AUTH_CONNECT_V4</layerKey>'
                '          <displayData>'
                '            <name>Allow_Outbound_HTTPS</name>'
                '            <description>Allow outbound https</description>'
                '          </displayData>'
                '        </item>'
                '        <item>'
                '          <filterId>67890</filterId>'
                '          <layerKey>FWPM_LAYER_ALE_AUTH_CONNECT_V4</layerKey>'
                '          <displayData>'
                '            <name>Duplicate runtime ID</name>'
                '            <description>Should be ignored</description>'
                '          </displayData>'
                '        </item>'
                '      </filters>'
                '    </item>'
                '    <item>'
                '      <layer>'
                '        <layerKey>FWPM_LAYER_INBOUND_TRANSPORT_V4</layerKey>'
                '      </layer>'
                '      <filters>'
                '        <item>'
                '          <filterId>11111</filterId>'
                '          <layerKey>FWPM_LAYER_INBOUND_TRANSPORT_V4</layerKey>'
                '          <displayData>'
                '            <name>Block_Inbound_Default</name>'
                '            <description>Default inbound block</description>'
                '          </displayData>'
                '        </item>'
                '      </filters>'
                '    </item>'
                '    <item>'
                '      <layer>'
                '        <layerKey>FWPM_LAYER_OUTBOUND_TRANSPORT_V4</layerKey>'
                '      </layer>'
                '      <filters />'
                '    </item>'
                '  </layers>'
                '</wfpstate>'
                'Ok.'
                ''
            ) -join [Environment]::NewLine
        }

        AfterAll {
            $global:LASTEXITCODE = 0
        }

        Context 'When netsh exports the current WFP state' {
            BeforeAll {
                Mock netsh.exe {
                    $script:exportPath = ($args | where {$_ -like 'file=*'}) -replace '^file='
                    Set-Content -Path $script:exportPath -Value $wfpStateXml
                    $global:LASTEXITCODE = 0
                    'Data collection successful.'
                }

                $result = Get-WindowsFirewallWfpFilter
            }

            It 'should return a hashtable' {
                $result | Should -BeOfType 'hashtable'
            }

            It 'should return one entry per unique runtime filter ID' {
                $result.Count | Should -Be 2
            }

            It 'should key the lookup on the runtime filter ID' {
                $result.ContainsKey('67890') | Should -BeTrue
            }

            It 'should return <Property> for the filter' -ForEach @(
                @{Property = 'FilterId'   ; Expected = 67890}
                @{Property = 'Name'       ; Expected = 'Allow_Outbound_HTTPS'}
                @{Property = 'Description'; Expected = 'Allow outbound https'}
                @{Property = 'Layer'      ; Expected = 'FWPM_LAYER_ALE_AUTH_CONNECT_V4'}
            ) {
                $result['67890'].$Property | Should -Be $Expected
            }

            It 'should return the filter ID as a uint64' {
                $result['67890'].FilterId | Should -BeOfType 'uint64'
            }

            It 'should record the layer each filter lives at' {
                $result['11111'].Layer | Should -Be 'FWPM_LAYER_INBOUND_TRANSPORT_V4'
            }

            It 'should ask netsh to export the WFP state' {
                Should -Invoke netsh.exe -Exactly -Scope Context -ParameterFilter {
                    $args -contains 'wfp' -and $args -contains 'show' -and $args -contains 'state'
                }
            }

            It 'should export the WFP state to the temporary directory' {
                $script:exportPath | Should -BeLike "$([IO.Path]::GetTempPath())*"
            }

            It 'should remove the exported state file' {
                Test-Path $script:exportPath | Should -BeFalse
            }
        }

        Context 'When the export is truncated before the closing element' {
            BeforeAll {
                Mock netsh.exe {
                    $script:exportPath = ($args | where {$_ -like 'file=*'}) -replace '^file='
                    Set-Content -Path $script:exportPath -Value '<wfpstate><layers>'
                    $global:LASTEXITCODE = 0
                }
            }

            It 'should throw rather than parse a partial export' {
                $expected = 'The exported WFP state does not contain a closing wfpstate element'
                {Get-WindowsFirewallWfpFilter} | Should -Throw -ExpectedMessage $expected
            }

            It 'should still remove the exported state file' {
                Test-Path $script:exportPath | Should -BeFalse
            }
        }

        Context 'When netsh exits with a non-zero exit code' {
            BeforeAll {
                Mock netsh.exe {
                    $global:LASTEXITCODE = 1
                    'The requested operation requires elevation.'
                }
            }

            It 'should throw explaining the export failed' {
                {Get-WindowsFirewallWfpFilter} | Should -Throw -ExpectedMessage 'Unable to export the WFP state:*'
            }

            It 'should include the netsh exit code in the error' {
                {Get-WindowsFirewallWfpFilter} | Should -Throw -ExpectedMessage '*exited with code 1.*'
            }
        }
    }
}
