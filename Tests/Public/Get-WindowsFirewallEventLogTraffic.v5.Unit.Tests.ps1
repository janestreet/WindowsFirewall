#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

[Diagnostics.CodeAnalysis.SuppressMessageAttribute(
    'PSUseDeclaredVarsMoreThanAssignments', '',
    Justification = 'Pester variables assigned in BeforeAll are used by It blocks and mocks at runtime')]
param ()

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)[/\\]Tests\b.*', '$1/$1.psd1'
    $moduleName = $manifestPath -replace '.*[/\\]|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'Get-WindowsFirewallEventLogTraffic' {
        BeforeAll {
            # An outbound https connection permitted by an allow rule, audited at the ALE connect layer
            $allowedEventXml = @(
                '<Event>'
                '  <System><EventID>5156</EventID></System>'
                '  <EventData>'
                '    <Data Name="ProcessID">1234</Data>'
                '    <Data Name="Application">\device\harddiskvolume2\windows\system32\svchost.exe</Data>'
                '    <Data Name="Direction">%%14593</Data>'
                '    <Data Name="SourceAddress">192.0.2.10</Data>'
                '    <Data Name="SourcePort">50000</Data>'
                '    <Data Name="DestAddress">198.51.100.20</Data>'
                '    <Data Name="DestPort">443</Data>'
                '    <Data Name="Protocol">6</Data>'
                '    <Data Name="FilterRTID">67890</Data>'
                '    <Data Name="LayerName">%%14611</Data>'
                '    <Data Name="LayerRTID">48</Data>'
                '  </EventData>'
                '</Event>'
            ) -join [Environment]::NewLine

            # A packet drop, audited at a layer code the function does not map to a friendly name and
            # with a protocol number it has no friendly name for either
            $blockedEventXml = @(
                '<Event>'
                '  <System><EventID>5157</EventID></System>'
                '  <EventData>'
                '    <Data Name="ProcessID">4</Data>'
                '    <Data Name="Application">System</Data>'
                '    <Data Name="Direction">%%14593</Data>'
                '    <Data Name="SourceAddress">192.0.2.10</Data>'
                '    <Data Name="SourcePort">50001</Data>'
                '    <Data Name="DestAddress">198.51.100.20</Data>'
                '    <Data Name="DestPort">443</Data>'
                '    <Data Name="Protocol">47</Data>'
                '    <Data Name="FilterRTID">11111</Data>'
                '    <Data Name="LayerName">%%14597</Data>'
                '    <Data Name="LayerRTID">13</Data>'
                '  </EventData>'
                '</Event>'
            ) -join [Environment]::NewLine

            # A drop by a filter that is no longer in the WFP state dump
            $unknownFilterEventXml = $blockedEventXml -replace '>11111<', '>99999<'

            # The function calls ToXml() on each event, and a callable method cannot be declared in a
            # [pscustomobject] literal, so the stand in events get one added
            $allowedEvent = [pscustomobject]@{
                Id          = 5156
                TimeCreated = [datetime]::new(2026, 1, 1, 10, 0, 0)
                Xml         = $allowedEventXml
            }
            $allowedEvent | Add-Member -MemberType ScriptMethod -Name 'ToXml' -Value {$this.Xml}

            $blockedEvent = [pscustomobject]@{
                Id          = 5157
                TimeCreated = [datetime]::new(2026, 1, 1, 10, 0, 1)
                Xml         = $blockedEventXml
            }
            $blockedEvent | Add-Member -MemberType ScriptMethod -Name 'ToXml' -Value {$this.Xml}

            $unknownFilterEvent = [pscustomobject]@{
                Id          = 5157
                TimeCreated = [datetime]::new(2026, 1, 1, 10, 0, 2)
                Xml         = $unknownFilterEventXml
            }
            $unknownFilterEvent | Add-Member -MemberType ScriptMethod -Name 'ToXml' -Value {$this.Xml}

            $mockFilters = @{
                '67890' = [pscustomobject]@{
                    FilterId    = [uint64]67890
                    Name        = 'Allow_Outbound_HTTPS'
                    Description = 'Allow outbound https'
                    Layer       = 'FWPM_LAYER_ALE_AUTH_CONNECT_V4'
                }
                '11111' = [pscustomobject]@{
                    FilterId    = [uint64]11111
                    Name        = 'Block_All_Outbound'
                    Description = 'Default outbound block'
                    Layer       = 'FWPM_LAYER_OUTBOUND_TRANSPORT_V4'
                }
            }

            Mock Write-Warning {}
            Mock Test-Administrator {$true}
            Mock Resolve-DnsName {[pscustomobject]@{IPAddress = '192.0.2.99'}}
            Mock Get-NetTCPConnection {[pscustomobject]@{LocalPort = 445}}
            Mock Get-NetUDPEndpoint {[pscustomobject]@{LocalPort = 123}}
            Mock Get-WindowsFirewallWfpFilter {$mockFilters}
            Mock Get-WinEvent {$allowedEvent}

            # Reading traffic must never change the audit policy, so the setter is mocked purely to be
            # asserted against
            Mock Set-WindowsFirewallAuditPolicy {}

            # Auditing is reported as enabled by default so the "auditing is off" warning stays out of the
            # way of the contexts that are not testing it
            Mock Get-WindowsFirewallAuditPolicy {
                [pscustomobject]@{
                    Subcategory  = $Subcategory
                    AuditSuccess = $true
                    AuditFailure = $true
                }
            }

            $script:originalAuditPolicy = $null
            $script:auditingStartTime = $null
        }

        AfterAll {
            $script:originalAuditPolicy = $null
            $script:auditingStartTime = $null
        }

        Context 'When an allowed connection was audited' {
            BeforeAll {
                $result = Get-WindowsFirewallEventLogTraffic
            }

            It 'should return the audited connection' {
                $result | Should -HaveCount 1
            }

            It 'should report <Property> as <Expected>' -ForEach @(
                @{Property = 'Action'           ; Expected = 'Allowed'}
                @{Property = 'Direction'        ; Expected = 'Outbound'}
                @{Property = 'SourceAddress'    ; Expected = '192.0.2.10'}
                @{Property = 'SourcePort'       ; Expected = 50000}
                @{Property = 'DestAddress'      ; Expected = '198.51.100.20'}
                @{Property = 'DestPort'         ; Expected = 443}
                @{Property = 'Protocol'         ; Expected = 'TCP'}
                @{Property = 'ProcessId'        ; Expected = '1234'}
                @{Property = 'FilterId'         ; Expected = 67890}
                @{Property = 'Layer'            ; Expected = 'Connect'}
                @{Property = 'LayerRTID'        ; Expected = 48}
                @{Property = 'FilterName'       ; Expected = 'Allow_Outbound_HTTPS'}
                @{Property = 'FilterDescription'; Expected = 'Allow outbound https'}
            ) {
                $result.$Property | Should -Be $Expected
            }

            It 'should report when the event was logged' {
                $result.Timestamp | Should -Be ([datetime]::new(2026, 1, 1, 10, 0, 0))
            }

            It 'should tag the output so the module format file applies' {
                $result.PSTypeNames | Should -Contain 'WindowsFirewallTrafficEvent'
            }

            It 'should look up the filters in the current WFP state' {
                Should -Invoke Get-WindowsFirewallWfpFilter -Exactly -Scope Context
            }

            It 'should query the Security event log' {
                Should -Invoke Get-WinEvent -Exactly -Scope Context -ParameterFilter {
                    $FilterXml.OuterXml -like '*Path="Security"*'
                }
            }

            It 'should query the event log for <Name> events' -ForEach @(
                @{Name = 'allowed connection'; EventId = 5156}
                @{Name = 'dropped packet'    ; EventId = 5152}
                @{Name = 'blocked connection'; EventId = 5157}
            ) {
                $eventFilter = "*EventID=$EventId*"
                Should -Invoke Get-WinEvent -Exactly -Scope Context -ParameterFilter {
                    $FilterXml.OuterXml -like $eventFilter
                }
            }

            It 'should not change the audit policy' {
                Should -Invoke Set-WindowsFirewallAuditPolicy -Times 0 -Scope Context
            }

            It 'should not warn' {
                Should -Invoke Write-Warning -Times 0 -Scope Context
            }
        }

        Context 'When only allowed traffic is requested' {
            BeforeAll {
                Get-WindowsFirewallEventLogTraffic -Action Allowed > $null
            }

            It 'should query the event log for connection events' {
                Should -Invoke Get-WinEvent -Exactly -Scope Context -ParameterFilter {
                    $FilterXml.OuterXml -like '*EventID=5156*'
                }
            }

            It 'should not query the event log for <_> events' -ForEach @(5152, 5157) {
                $eventFilter = "*EventID=$_*"
                Should -Invoke Get-WinEvent -Times 0 -Scope Context -ParameterFilter {
                    $FilterXml.OuterXml -like $eventFilter
                }
            }
        }

        Context 'When only blocked traffic is requested' {
            BeforeAll {
                Mock Get-WinEvent {$blockedEvent}

                Get-WindowsFirewallEventLogTraffic -Action Blocked > $null
            }

            It 'should query the event log for <_> events' -ForEach @(5152, 5157) {
                $eventFilter = "*EventID=$_*"
                Should -Invoke Get-WinEvent -Exactly -Scope Context -ParameterFilter {
                    $FilterXml.OuterXml -like $eventFilter
                }
            }

            It 'should not query the event log for connection events' {
                Should -Invoke Get-WinEvent -Times 0 -Scope Context -ParameterFilter {
                    $FilterXml.OuterXml -like '*EventID=5156*'
                }
            }
        }

        Context 'When the traffic was blocked at a layer code the function does not map' {
            BeforeAll {
                Mock Get-WinEvent {$blockedEvent}

                $result = Get-WindowsFirewallEventLogTraffic
            }

            # The layer comes from the WFP state dump rather than the layer code map, and the protocol
            # has no friendly name so the number is reported instead
            It 'should report <Property> as <Expected>' -ForEach @(
                @{Property = 'Action'    ; Expected = 'Blocked'}
                @{Property = 'Layer'     ; Expected = 'FWPM_LAYER_OUTBOUND_TRANSPORT_V4'}
                @{Property = 'Protocol'  ; Expected = '47'}
                @{Property = 'FilterName'; Expected = 'Block_All_Outbound'}
            ) {
                $result.$Property | Should -Be $Expected
            }
        }

        Context 'When the filter that handled the traffic is not in the WFP state dump' {
            BeforeAll {
                Mock Get-WinEvent {$unknownFilterEvent}

                $result = Get-WindowsFirewallEventLogTraffic
            }

            It 'should report <Property> as <Expected>' -ForEach @(
                @{Property = 'Layer'   ; Expected = '%%14597'}
                @{Property = 'FilterId'; Expected = 99999}
            ) {
                $result.$Property | Should -Be $Expected
            }

            It 'should leave the filter name empty' {
                $result.FilterName | Should -BeNullOrEmpty
            }
        }

        Context 'When several events were audited out of order' {
            BeforeAll {
                Mock Get-WinEvent {$blockedEvent, $allowedEvent}

                $result = Get-WindowsFirewallEventLogTraffic
            }

            It 'should return every audited event' {
                $result | Should -HaveCount 2
            }

            It 'should sort the events oldest first' {
                $result[0].Action | Should -Be 'Allowed'
            }
        }

        Context 'When auditing is not enabled' {
            BeforeAll {
                $script:originalAuditPolicy = $null

                Mock Get-WindowsFirewallAuditPolicy {
                    [pscustomobject]@{
                        Subcategory  = $Subcategory
                        AuditSuccess = $false
                        AuditFailure = $false
                    }
                }

                Get-WindowsFirewallEventLogTraffic > $null
            }

            It 'should check the audit policy for <_>' -ForEach @(
                'Filtering Platform Connection'
                'Filtering Platform Packet Drop'
            ) {
                $subcategoryName = $_
                Should -Invoke Get-WindowsFirewallAuditPolicy -Exactly -Scope Context -ParameterFilter {
                    $Subcategory -eq $subcategoryName
                }
            }

            It 'should warn that tracing needs to be started first' {
                Should -Invoke Write-Warning -Exactly -Scope Context -ParameterFilter {
                    $Message -like 'Filtering Platform auditing is not fully*'
                }
            }
        }

        Context 'When auditing was enabled outside this session' {
            BeforeAll {
                $script:originalAuditPolicy = $null

                Get-WindowsFirewallEventLogTraffic > $null
            }

            It 'should not warn that auditing is disabled' {
                Should -Invoke Write-Warning -Times 0 -Scope Context -ParameterFilter {
                    $Message -like 'Filtering Platform auditing is not fully*'
                }
            }
        }

        Context 'When auditing was started in this session' {
            BeforeAll {
                $script:originalAuditPolicy = [pscustomobject]@{
                    Subcategory  = 'Filtering Platform Connection'
                    AuditSuccess = $false
                    AuditFailure = $false
                }

                Get-WindowsFirewallEventLogTraffic > $null
            }

            AfterAll {
                $script:originalAuditPolicy = $null
            }

            It 'should not query the audit policy' {
                Should -Invoke Get-WindowsFirewallAuditPolicy -Times 0 -Scope Context
            }
        }

        Context 'When a hostname is supplied that the traffic was not to or from' {
            BeforeAll {
                $result = Get-WindowsFirewallEventLogTraffic -RemoteAddress 'fileserver01'
            }

            It 'should resolve the hostname' {
                Should -Invoke Resolve-DnsName -Exactly -Scope Context -ParameterFilter {
                    $Name -eq 'fileserver01'
                }
            }

            It 'should drop traffic that is not to or from the resolved address' {
                $result | Should -BeNullOrEmpty
            }

            It 'should warn that nothing matching was audited' {
                Should -Invoke Write-Warning -Exactly -Scope Context -ParameterFilter {
                    $Message -like 'No traffic matching the requested addresses*'
                }
            }
        }

        Context 'When a hostname is supplied that the traffic was to or from' {
            BeforeAll {
                Mock Resolve-DnsName {[pscustomobject]@{IPAddress = '198.51.100.20'}}

                $result = Get-WindowsFirewallEventLogTraffic -RemoteAddress 'fileserver01'
            }

            It 'should return the matching traffic' {
                $result | Should -HaveCount 1
            }
        }

        Context 'When an IP address is supplied' {
            BeforeAll {
                $result = Get-WindowsFirewallEventLogTraffic -RemoteAddress '198.51.100.20'
            }

            It 'should not try to resolve it' {
                Should -Invoke Resolve-DnsName -Times 0 -Scope Context
            }

            It 'should return the matching traffic' {
                $result | Should -HaveCount 1
            }
        }

        Context 'When a hostname cannot be resolved' {
            BeforeAll {
                Mock Resolve-DnsName {}
            }

            It 'should throw naming the host it could not resolve' {
                {Get-WindowsFirewallEventLogTraffic -RemoteAddress 'missing.example.com'} |
                    Should -Throw -ExpectedMessage 'Unable to resolve host missing.example.com'
            }

            It 'should not query the event log' {
                Should -Invoke Get-WinEvent -Times 0 -Scope Context
            }
        }

        Context 'When the caller is not a local administrator' {
            BeforeAll {
                Mock Test-Administrator {$false}
            }

            It 'should throw explaining administrator rights are needed' {
                $expected = 'You must be a local administrator to read Filtering Platform events'
                {Get-WindowsFirewallEventLogTraffic} | Should -Throw -ExpectedMessage $expected
            }

            It 'should not query the event log' {
                Should -Invoke Get-WinEvent -Times 0 -Scope Context
            }
        }

        Context 'When no Filtering Platform events were audited' {
            BeforeAll {
                Mock Get-WinEvent {}

                $result = Get-WindowsFirewallEventLogTraffic
            }

            It 'should return nothing' {
                $result | Should -BeNullOrEmpty
            }

            It 'should warn that no events were found' {
                Should -Invoke Write-Warning -Exactly -Scope Context -ParameterFilter {
                    $Message -like 'No Filtering Platform events were found*'
                }
            }
        }

        Context 'When the audited traffic does not match the requested port' {
            BeforeAll {
                $result = Get-WindowsFirewallEventLogTraffic -Port 8080
            }

            It 'should return nothing' {
                $result | Should -BeNullOrEmpty
            }

            It 'should warn that nothing matching was audited' {
                Should -Invoke Write-Warning -Exactly -Scope Context -ParameterFilter {
                    $Message -like 'No traffic matching the requested addresses*'
                }
            }
        }

        Context 'When the audited traffic matches the requested port' {
            BeforeAll {
                $result = Get-WindowsFirewallEventLogTraffic -Port 443
            }

            It 'should return the matching traffic' {
                $result | Should -HaveCount 1
            }
        }

        Context 'When inbound traffic to the requested port was audited' {
            BeforeAll {
                # Inbound events record the local port in SourcePort and the remote port in DestPort
                $inboundEventXml = $allowedEventXml -replace '%%14593', '%%14592' -replace
                    '"SourcePort">50000<', '"SourcePort">445<' -replace '"DestPort">443<', '"DestPort">50002<'
                $inboundEvent = [pscustomobject]@{
                    Id          = 5156
                    TimeCreated = [datetime]::new(2026, 1, 1, 10, 0, 3)
                    Xml         = $inboundEventXml
                }
                $inboundEvent | Add-Member -MemberType ScriptMethod -Name 'ToXml' -Value {$this.Xml}
                Mock Get-WinEvent {@($allowedEvent, $inboundEvent)}
            }

            It 'should match the local port of inbound traffic' {
                $result = Get-WindowsFirewallEventLogTraffic -Port 445
                $result | Should -HaveCount 1
                $result.Direction | Should -BeExactly 'Inbound'
            }

            It 'should not match the remote port of inbound traffic' {
                Get-WindowsFirewallEventLogTraffic -Port 50002 | Should -BeNullOrEmpty
            }

            It 'should still match the remote port of outbound traffic' {
                $result = Get-WindowsFirewallEventLogTraffic -Port 443
                $result | Should -HaveCount 1
                $result.Direction | Should -BeExactly 'Outbound'
            }
        }

        Context 'When the audited traffic does not match the requested protocol' {
            BeforeAll {
                $result = Get-WindowsFirewallEventLogTraffic -Protocol UDP
            }

            It 'should return nothing' {
                $result | Should -BeNullOrEmpty
            }
        }

        Context 'When the audited traffic does not match the requested direction' {
            BeforeAll {
                $result = Get-WindowsFirewallEventLogTraffic -Direction Inbound
            }

            It 'should return nothing' {
                $result | Should -BeNullOrEmpty
            }
        }

        Context 'When inbound TCP traffic is requested for a port nothing is listening on' {
            BeforeAll {
                Mock Get-NetTCPConnection {}

                Get-WindowsFirewallEventLogTraffic -Direction Inbound -Port 445 > $null
            }

            It 'should check for a TCP listener on the port' {
                Should -Invoke Get-NetTCPConnection -Exactly -Scope Context -ParameterFilter {
                    $LocalPort -contains 445 -and $State -contains 'Listen'
                }
            }

            It 'should warn that the firewall cannot have recorded a decision' {
                Should -Invoke Write-Warning -Exactly -Scope Context -ParameterFilter {
                    $Message -like 'Nothing is listening on port 445*'
                }
            }
        }

        Context 'When inbound TCP traffic is requested for a port that is listening' {
            BeforeAll {
                Get-WindowsFirewallEventLogTraffic -Direction Inbound -Port 445 > $null
            }

            It 'should not warn that nothing is listening' {
                Should -Invoke Write-Warning -Times 0 -Scope Context -ParameterFilter {
                    $Message -like 'Nothing is listening on port*'
                }
            }
        }

        Context 'When inbound UDP traffic is requested for a port' {
            BeforeAll {
                Mock Get-NetUDPEndpoint {}

                Get-WindowsFirewallEventLogTraffic -Direction Inbound -Protocol UDP -Port 123 > $null
            }

            It 'should check for a UDP endpoint on the port' {
                Should -Invoke Get-NetUDPEndpoint -Exactly -Scope Context -ParameterFilter {
                    $LocalPort -contains 123
                }
            }

            It 'should not check for a TCP listener' {
                Should -Invoke Get-NetTCPConnection -Times 0 -Scope Context
            }

            It 'should warn that the firewall cannot have recorded a decision' {
                Should -Invoke Write-Warning -Exactly -Scope Context -ParameterFilter {
                    $Message -like 'Nothing is listening on port 123*'
                }
            }
        }

        Context 'When inbound ICMP traffic is requested' {
            BeforeAll {
                Get-WindowsFirewallEventLogTraffic -Direction Inbound -Protocol ICMP -Port 445 > $null
            }

            It 'should not check for a <_>' -ForEach @('Get-NetTCPConnection', 'Get-NetUDPEndpoint') {
                Should -Invoke $_ -Times 0 -Scope Context
            }
        }

        Context 'When tracing was started in this session' {
            BeforeAll {
                $script:auditingStartTime = (Get-Date).AddHours(-5)

                Get-WindowsFirewallEventLogTraffic > $null
            }

            AfterAll {
                $script:auditingStartTime = $null
            }

            It 'should search back to when tracing was started' {
                Should -Invoke Get-WinEvent -Exactly -Scope Context -ParameterFilter {
                    # Pull the lookback in milliseconds out of the event log query
                    $lookback = [regex]::Match($FilterXml.OuterXml, 'SystemTime\) &lt;= (\d+)')
                    [long]$lookback.Groups[1].Value -gt 14400000
                }
            }
        }

        Context 'When tracing was not started in this session' {
            BeforeAll {
                $script:auditingStartTime = $null

                Get-WindowsFirewallEventLogTraffic > $null
            }

            It 'should fall back to searching the last hour' {
                Should -Invoke Get-WinEvent -Exactly -Scope Context -ParameterFilter {
                    $lookback = [regex]::Match($FilterXml.OuterXml, 'SystemTime\) &lt;= (\d+)')
                    [long]$lookback.Groups[1].Value -gt 3600000 -and
                    [long]$lookback.Groups[1].Value -lt 7200000
                }
            }
        }

        Context 'When a search start time is supplied' {
            BeforeAll {
                # Tracing was started a minute ago, so a long lookback can only come from -From
                $script:auditingStartTime = (Get-Date).AddMinutes(-1)

                Get-WindowsFirewallEventLogTraffic -From (Get-Date).AddHours(-3) > $null
            }

            AfterAll {
                $script:auditingStartTime = $null
            }

            It 'should search back to the requested time rather than when tracing started' {
                Should -Invoke Get-WinEvent -Exactly -Scope Context -ParameterFilter {
                    $lookback = [regex]::Match($FilterXml.OuterXml, 'SystemTime\) &lt;= (\d+)')
                    [long]$lookback.Groups[1].Value -gt 7200000
                }
            }
        }

        Context 'When checking the parameters' {
            BeforeAll {
                $command = Get-Command Get-WindowsFirewallEventLogTraffic
            }

            It 'should be exported by the module' {
                (Get-Module 'WindowsFirewall').ExportedFunctions.Keys |
                    Should -Contain 'Get-WindowsFirewallEventLogTraffic'
            }

            It 'should not require <_>' -ForEach @(
                'Action'
                'Direction'
                'RemoteAddress'
                'Port'
                'Protocol'
                'From'
            ) {
                $command | Should -HaveParameter $_ -Mandatory:$false
            }

            It 'should reject an action it cannot report on' {
                {Get-WindowsFirewallEventLogTraffic -Action 'Ignored'} | Should -Throw
            }

            It 'should reject a direction it cannot report on' {
                {Get-WindowsFirewallEventLogTraffic -Direction 'Sideways'} | Should -Throw
            }

            It 'should reject a protocol it cannot report on' {
                {Get-WindowsFirewallEventLogTraffic -Protocol 'SCTP'} | Should -Throw
            }

            It 'should reject port <_> as outside the valid range' -ForEach @(0, 70000) {
                $invalidPort = $_
                {Get-WindowsFirewallEventLogTraffic -Port $invalidPort} | Should -Throw
            }
        }
    }
}
