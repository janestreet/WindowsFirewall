function Test-WindowsFirewallHealthProbe {
    <#
    .SYNOPSIS
        Tests Windows firewall health by checking for dropped traffic from known probe IPs
    .DESCRIPTION
        Parses the local Windows Firewall log to detect unexpected dropped traffic from specified
        probe IP addresses. If drops are detected, creates a temporary allow rule for the probe IP
        as a first response. If a temporary rule already exists and drops continue, falls back to
        disabling the inbound default-deny action on the specified profile.

        Designed to be used as an automated health check to catch cases where the firewall is
        unexpectedly blocking traffic from known infrastructure.
    .EXAMPLE
        Test-WindowsFirewallHealthProbe -ProbeIP '10.0.0.1'
        Check whether the firewall is dropping traffic from 10.0.0.1 on port 443 (default)
    .EXAMPLE
        Test-WindowsFirewallHealthProbe -ProbeIP '10.0.0.1','10.0.0.2' -Port 5985 -NetworkProfile Domain
        Check for dropped WinRM traffic from multiple probe IPs on the Domain profile
    .EXAMPLE
        Test-WindowsFirewallHealthProbe -ProbeIP '10.0.0.1' -Confirm:$false
        Disable the firewall or create a temp rule without prompting for confirmation
    #>

    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param (
        # One or more IP addresses to monitor for dropped inbound traffic
        [Parameter(Mandatory)]
        [string[]]
        $ProbeIP,

        # The TCP port to check for dropped traffic in the firewall log
        [int]
        $Port = 443,

        # The firewall profile to evaluate and remediate
        [ValidateSet('Domain', 'Private', 'Public')]
        [string]
        $NetworkProfile = 'Domain'
    )

    $lastBootTime = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    # Skip the check if the machine just rebooted, since we expectedly may see a higher number of DROP packets
    if ($lastBootTime -gt (Get-Date).AddHours(-2)) {
        # As when the log has just flushed, there is no evidence the firewall is unhealthy
        Write-Warning -Message "Skipping run due to recent reboot at $lastBootTime"
        $true
    }
    else {
        # Assume firewall is healthy unless we have proof otherwise
        $firewallHealthy = $true
        $currentState = (Get-NetFirewallProfile $NetworkProfile -PolicyStore ActiveStore).DefaultInboundAction
        $logPath = Join-Path $env:SystemRoot 'system32\logfiles\firewall\pfirewall.log'
        $previousLogPath = Join-Path $env:SystemRoot 'system32\logfiles\firewall\pfirewall.log.old'

        $lastFlushTime = (Get-ChildItem $previousLogPath -ErrorAction SilentlyContinue).LastWriteTime

        # If the log has recently flushed, we don't have enough data to make an informed decision
        if ($lastFlushTime -gt (Get-Date).AddMinutes(-10)) {
            Write-Warning -Message ("Log file has flushed at $(Get-Date($lastFlushTime) -Format 'hh:mm:ss tt')" +
                                    ', skipping run')
        }
        elseif ($currentState -eq 'Block') {
            try {
                # Log fields are: date time action protocol src-ip dst-ip src-port dst-port ... path. Match on
                # the fields, since the port number can also appear in an address or the source port
                $blockedTraffic = Get-Content $logPath -Tail 100000 | where {
                    $fields = $_ -split '\s+'
                    $fields[3] -eq 'TCP' -and $fields[7] -eq "$Port" -and $fields -contains 'RECEIVE'
                }
            }
            catch {
                Write-Error -Message "Unable to read windows firewall log file: $_"
                throw
            }

            # Sort in descending order because we only care about the most recent results
            $logEntries = $blockedTraffic | foreach {
                try {
                    $fields = $_ -split '\s+'
                    [pscustomobject]@{
                        Timestamp   = Get-Date ("$($fields[0]) $($fields[1])")
                        Action      = $fields[2]
                        SourceIP    = $fields[4]
                        DestPort    = $fields[7]
                    }
                }
                catch {
                    Write-Warning "Unable to parse log entry: $_"
                }
            } | sort Timestamp -Descending

            # Filter to only traffic from probe IPs in the last 10 minutes
            $logEntriesFiltered = $logEntries | where {($_.SourceIP -in $ProbeIP) -and
                                                        ($_.Timestamp -gt (Get-Date).AddMinutes(-10))}

            # We have some log entries, at least 5 drops and haven't seen any allows in the last 10 minutes
            if ($logEntriesFiltered.Count -ge 5 -and $logEntriesFiltered.Action -notcontains 'ALLOW') {
                $firewallHealthy = $false
                $mostRecentBlock = $logEntriesFiltered | where Action -eq 'DROP' | select -First 1
            }
        }

        $tempRuleName = "Allow_HealthCheck_${Port}_Temp"
        $tempRuleExists = (Get-NetFirewallRule -Name $tempRuleName -ErrorAction SilentlyContinue)

        if (-not $firewallHealthy) {
            if ($tempRuleExists -and
                $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Disabling $NetworkProfile Windows Firewall inbound")) {
                Write-Output "Disabling $NetworkProfile firewall inbound due to dropped traffic from $($mostRecentBlock.SourceIP)"
                Set-NetFirewallProfile -Name $NetworkProfile -DefaultInboundAction Allow -PolicyStore PersistentStore
            }
            elseif (-not $tempRuleExists -and
                    $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Creating temp rule to allow probe IP')) {
                Write-Output "Creating temp allow rule due to dropped traffic from $($mostRecentBlock.SourceIP)"
                $tempRuleSplat = @{
                    Name          = "HealthCheck_$Port"
                    Hours         = 24
                    Port          = $Port
                    Protocol      = 'TCP'
                    RemoteAddress = $mostRecentBlock.SourceIP
                    Confirm       = $false
                }
                New-WindowsFirewallTempRule @tempRuleSplat
            }
        }
        $firewallHealthy
    }
}
