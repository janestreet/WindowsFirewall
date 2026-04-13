function New-WindowsFirewallTempRule {
    <#
        .SYNOPSIS
        Create a temporary windows firewall rule
        .DESCRIPTION
        The firewall rule specified will be created on the system this cmdlet is executed on. The rule description
        will contain the expiration date, calculated by adding the duration specified by the expiry param
        to the current date
        .EXAMPLE
        $tempRule = @{
            Name          = 'Excel'
            Hours         = 4
            Port          = 8888
            AppPath       = 'C:\Program Files\Microsoft Office\Excel.exe'
            Direction     = 'Outbound'
            Protocol      = 'TCP'
            RemoteAddress = '192.168.1.127'
        }
        New-WindowsFirewallTempRule @tempRule
        This will create a temporary outbound firewall rule for 'C:\Program Files\Microsoft Office\Excel.exe'
        which will expire in 4 hours, and only permit connections to 192.168.1.127
        .EXAMPLE
        New-WindowsFirewallTempRule -Template SMB -RemoteAddress 192.168.1.20
        Create a local temp rule to allow SMB inbound from 192.168.1.20
    #>
    [CmdletBinding(ConfirmImpact = 'High', SupportsShouldProcess)]
    param (
        # A short name for the firewall rule, like TempExcel_TCP
        [Parameter(Mandatory)]
        [string]
        $Name,

        # Hours until expiry, default being 8
        [int]
        $Hours = 8,

        # Port the app needs for communication
        [string]
        $Port,

        # Path to the application
        [string]
        $AppPath,

        # Direction of the traffic that is currently being blocked Inbound or Outbound
        [ValidateSet ('Inbound', 'Outbound')]
        [string]
        $Direction = 'Inbound',

        # Protocol to use
        [Parameter()]
        [FirewallProtocol]
        $Protocol = 'TCP',

        # Remote address to associate with rule
        [Parameter(Mandatory)]
        [ipaddress]
        $RemoteAddress
    )

    begin {
        $ErrorActionPreference = 'Stop'
        if ($Protocol -in @('TCP', 'UDP') -and -not $PSBoundParameters.ContainsKey('Port')) {
            throw "You specified $Protocol but did not include a port number.  Please specify one"
        }
    }

    process {
        # Calculate the expiry date and convert it into a decent format
        $expiryDate = (Get-Date).AddHours($Hours)
        $ruleName = "Allow_${Name}_Temp"

        # Sort out what direction the rule is for
        if ($Protocol -eq 'IGMP') {
            $localPort = 'Any'
            $remotePort = 'Any'
        }
        elseif ($Direction -eq 'Outbound') {
            $localPort = 'Any'
            $remotePort = $Port
        }
        else {
            $localPort = $Port
            $remotePort = 'Any'
        }

        # Check if we have a actual application path
        if ($AppPath -and -not (Test-Path $AppPath)) {
            throw "Invalid application path detected $AppPath"
        }

        $hashedRule = [pscustomobject]@{
            Profile       = 'Any'
            Action        = 'Allow'
            Enabled       = $true
            Direction     = $Direction
            LocalAddress  = 'Any'
            Name          = $ruleName
            RemoteAddress = $RemoteAddress.IPAddressToString
            RemotePort    = $remotePort
            Protocol      = $Protocol
            LocalPort     = $localPort
            Group         = 'TemporaryRules'
            Program       = $AppPath
            Description   = ("Temporary rule created by $env:Username, " +
                "expiry@$($expiryDate.ToString('yyyy-MM-dd HH:mm'))")
        }

        if ($PSCmdlet.ShouldProcess('Creating Temporary Firewall Rule ' + $hashedRule.Name, $hashedRule.Action)) {
            New-WindowsFirewallRule -FirewallRule $hashedRule
        }
    }
}
