function Set-FirewallService {
    <#
    .SYNOPSIS
        Ensures the specified service is running with the correct startup type
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param (
        # Windows Firewall Service Name
        [Parameter(Mandatory)]
        [string]
        $ServiceName,

        # Service StartUp Type
        [Parameter(Mandatory)]
        [string]
        $StartupType,

        # If true, report changes without applying them
        [switch]
        $Test,

        # Results collection to append to
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.List[pscustomobject]]
        $ResultList
    )

    $svcStatus = Get-Service $ServiceName | select Status, StartType
    $needsChange = -not (($svcStatus.Status -eq 'Running') -and ($svcStatus.StartType -eq $StartupType))

    if (-not $needsChange) {
        $newFirewallConfigSplat = @{
            ItemName          = "Service: $ServiceName"
            Action            = 'NoChange'
            AlreadyConfigured = $true
            Configured        = $true
            ResultList        = $ResultList
        }
        New-FirewallConfigResult @newFirewallConfigSplat
    }
    elseif ($Test) {
        $changes = @{}
        if ($svcStatus.Status -ne 'Running') {
            $changes['Status'] = @{ From = "$($svcStatus.Status)"; To = 'Running' }
        }
        if ($svcStatus.StartType -ne $StartupType) {
            $changes['StartupType'] = @{ From = "$($svcStatus.StartType)"; To = $StartupType }
        }
        $newFirewallConfigSplat = @{
            ItemName          = "Service: $ServiceName"
            Action            = 'Update'
            Changes           = $changes
            Configured        = $false
            ResultList        = $ResultList
        }
        New-FirewallConfigResult @newFirewallConfigSplat
    }
    elseif ($PSCmdlet.ShouldProcess("Starting $ServiceName")) {
        try {
            $changes = @{}
            if ($svcStatus.Status -ne 'Running') {
                $changes['Status'] = @{ From = "$($svcStatus.Status)"; To = 'Running' }
            }
            if ($svcStatus.StartType -ne $StartupType) {
                $changes['StartupType'] = @{ From = "$($svcStatus.StartType)"; To = $StartupType }
            }
            Start-Service $ServiceName
            Set-Service $ServiceName -StartupType $StartupType
            $newFirewallConfigSplat = @{
                ItemName          = "Service: $ServiceName"
                Action            = 'Update'
                Changes           = $changes
                Configured        = $true
                ResultList        = $ResultList
            }
            New-FirewallConfigResult @newFirewallConfigSplat
        }
        catch {
            $newFirewallConfigSplat = @{
                ItemName          = "Service: $ServiceName"
                Action            = 'Error'
                ErrorMessage      = $_
                ResultList        = $ResultList
            }
            New-FirewallConfigResult @newFirewallConfigSplat
        }
    }
}
