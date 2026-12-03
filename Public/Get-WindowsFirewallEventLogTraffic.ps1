function Get-WindowsFirewallEventLogTraffic {
    <#
    .SYNOPSIS
        Gets audited traffic along with the Windows Firewall filter that allowed or blocked it
    .DESCRIPTION
        Queries the Security event log for Filtering Platform events covering allowed (event ID 5156) and
        blocked (event IDs 5152 and 5157) traffic, then correlates each event's runtime filter ID against
        the current WFP state so the filter responsible for the decision is named.

        These events are only written while Filtering Platform auditing is enabled, so run
        Start-WindowsFirewallAuditLogging first, generate the traffic you want to trace, then run this.
        Results default to events logged since tracing was started.

        Note that inbound traffic is only evaluated against firewall rules once a socket is listening on
        the port. Without a listener the traffic is discarded before the firewall records a decision, so
        no event is written for it at all
    .EXAMPLE
        Get-WindowsFirewallEventLogTraffic

        Return all traffic audited since auditing was started
    .EXAMPLE
        Get-WindowsFirewallEventLogTraffic -RemoteAddress fileserver01 -Port 445 -Action Blocked

        Show blocked traffic to or from fileserver01 on port 445 and the filter that blocked it
    .EXAMPLE
        Get-WindowsFirewallEventLogTraffic -Direction Outbound -Protocol UDP -From (Get-Date).AddMinutes(-5)

        Show outbound UDP traffic audited in the last 5 minutes
    #>
    [CmdletBinding()]
    param (
        # Whether to return blocked traffic, allowed traffic or both
        [ValidateSet('Allowed', 'Blocked')]
        [string[]]
        $Action = @('Allowed','Blocked'),

        # Only return traffic in this direction
        [ValidateSet('Inbound', 'Outbound')]
        [string]
        $Direction,

        # Only return traffic to or from these IP addresses or hostnames
        [string[]]
        $RemoteAddress,

        # Only return traffic to these service ports. Filtering Platform events record the local port of
        # inbound traffic in SourcePort and the remote port of outbound traffic in DestPort
        [ValidateRange(1, 65535)]
        [int[]]
        $Port,

        # Only return traffic using these protocols
        [ValidateSet('TCP', 'UDP', 'ICMP')]
        [string[]]
        $Protocol,

        # Only return traffic audited at or after this time. Defaults to when tracing was started, or the
        # last hour if tracing was not started in this session
        [datetime]
        $From
    )

    $ErrorActionPreference = 'Stop'
    if (-not (Test-Administrator)) {
        throw 'You must be a local administrator to read Filtering Platform events'
    }

    $searchStart = if ($PSBoundParameters.ContainsKey('From')) {
        $From
    }
    elseif ($script:auditingStartTime) {
        $script:auditingStartTime
    }
    else {
        (Get-Date).AddHours(-1)
    }

    # Nothing is logged while auditing is disabled, which is the usual reason for getting no results
    if (-not $script:originalAuditPolicy) {
        $currentPolicy = @($script:filteringPlatformAuditSubcategories | Get-WindowsFirewallAuditPolicy)
        if ($currentPolicy | where {-not $_.AuditSuccess -and -not $_.AuditFailure}) {
            Write-Warning -Message ('Filtering Platform auditing is not fully enabled. Run ' +
                'Start-WindowsFirewallAuditLogging before generating the traffic you want to trace')
        }
    }

    # Inbound rules are only evaluated once a socket is listening, so without one the traffic is
    # discarded before the firewall records an allow or block decision to audit
    if ($Direction -eq 'Inbound' -and $Protocol -notcontains 'ICMP') {
        foreach ($listenPort in $Port) {
            $listening = if ($Protocol -contains 'UDP') {
                Get-NetUDPEndpoint -LocalPort $listenPort -ErrorAction SilentlyContinue
            }
            else {
                Get-NetTCPConnection -LocalPort $listenPort -State Listen -ErrorAction SilentlyContinue
            }
            if (-not $listening) {
                Write-Warning -Message ("Nothing is listening on port $listenPort, so the firewall cannot " +
                    'have recorded whether inbound traffic to it was allowed or blocked')
            }
        }
    }

    $remoteIPs = foreach ($address in $RemoteAddress) {
        $parsedIP = $null
        if ([ipaddress]::TryParse($address, [ref]$parsedIP)) {
            $address
        }
        else {
            $resolveParams = @{
                Name         = $address
                QuickTimeout = $true
                ErrorAction  = 'SilentlyContinue'
            }
            $resolvedIPs = (Resolve-DnsName @resolveParams).IPAddress
            if (-not $resolvedIPs) {
                throw "Unable to resolve host $address"
            }
            Write-Verbose -Message "Resolved $address -> $($resolvedIPs -join ', ')"
            $resolvedIPs
        }
    }

    $eventIds = @(
        switch ($Action) {
            'Allowed' {5156}
            'Blocked' {@(5152,5157)}
        }
    )

    # Dump the WFP state so the filter each event names can be resolved to a rule
    $filtersById = Get-WindowsFirewallWfpFilter

    # Query the Security log for Filtering Platform events raised since the search start time, with a
    # small buffer to avoid clock precision issues
    $eventIdFilter = ($eventIds | foreach {"EventID=$_"}) -join ' or '
    $lookbackMs = [long]((Get-Date) - $searchStart).TotalMilliseconds + 1000
    $filterXml = ('<QueryList><Query Id="0" Path="Security"><Select Path="Security">' +
        "*[System[($eventIdFilter) and TimeCreated[timediff(@SystemTime) &lt;= $lookbackMs]]]" +
        '</Select></Query></QueryList>')
    $events = Get-WinEvent -FilterXml $filterXml -ErrorAction SilentlyContinue

    if (-not $events) {
        Write-Warning -Message ('No Filtering Platform events were found. If you expected results, confirm ' +
            'tracing was running when the traffic was generated')
        return
    }

    $directionByCode = @{
        '%%14592' = 'Inbound'
        '%%14593' = 'Outbound'
    }
    $protocolByNumber = @{
        1  = 'ICMP'
        6  = 'TCP'
        17 = 'UDP'
    }
    $layerByCode = @{
        '%%14608' = 'Resource Assignment'
        '%%14609' = 'Listen'
        '%%14610' = 'Receive/Accept'
        '%%14611' = 'Connect'
        '%%14612' = 'Flow Established'
    }

    $connections = foreach ($winEvent in $events) {
        $eventXml = [xml]$winEvent.ToXml()
        $data = @{}
        foreach ($node in $eventXml.Event.EventData.Data) {
            $data[$node.Name] = $node.'#text'
        }

        $filterId = [uint64]$data['FilterRTID']
        $protocolNumber = [int]$data['Protocol']
        $protocolName = if ($protocolByNumber.ContainsKey($protocolNumber)) {
            $protocolByNumber[$protocolNumber]
        }
        else {
            "$protocolNumber"
        }
        $layerName = if ($layerByCode.ContainsKey($data['LayerName'])) {
            $layerByCode[$data['LayerName']]
        }
        elseif ($filtersById["$filterId"].Layer) {
            # Packet drop events fire at layers whose codes are not in the map above, so name the
            # layer from the WFP state dump, which records the layer each filter lives at
            $filtersById["$filterId"].Layer
        }
        else {
            $data['LayerName']
        }

        [pscustomobject]@{
            PSTypeName          = 'WindowsFirewallTrafficEvent'
            Timestamp           = $winEvent.TimeCreated
            Action              = if ($winEvent.Id -eq 5156) {'Allowed'} else {'Blocked'}
            Direction           = $directionByCode[$data['Direction']]
            SourceAddress       = $data['SourceAddress']
            SourcePort          = [int]$data['SourcePort']
            DestAddress         = $data['DestAddress']
            DestPort            = [int]$data['DestPort']
            Protocol            = $protocolName
            Application         = $data['Application']
            ProcessId           = $data['ProcessID']
            FilterId            = $filterId
            FilterName          = $filtersById["$filterId"].Name
            FilterDescription   = $filtersById["$filterId"].Description
            Layer               = $layerName
            LayerRTID           = [int]$data['LayerRTID']
        }
    }

    # Apply any traffic filters the caller supplied
    if ($Protocol) {
        $connections = $connections | where Protocol -in $Protocol
    }
    if ($Direction) {
        $connections = $connections | where Direction -eq $Direction
    }
    if ($Port) {
        $connections = $connections | where {
            $servicePort = if ($_.Direction -eq 'Inbound') {$_.SourcePort} else {$_.DestPort}
            $servicePort -in $Port
        }
    }
    if ($remoteIPs) {
        $connections = $connections | where {($_.SourceAddress -in $remoteIPs) -or
            ($_.DestAddress -in $remoteIPs)}
    }
    $connections = @($connections)

    if (-not $connections) {
        Write-Warning -Message ('No traffic matching the requested addresses, ports and protocols was ' +
            'audited. Confirm it was generated while tracing was running')
        return
    }
    $connections | sort Timestamp
}
