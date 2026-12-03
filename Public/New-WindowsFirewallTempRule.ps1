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
        $blockRule = @{
            Name          = 'BlockSMB'
            Action        = 'Block'
            Protocol      = 'TCP'
            Port          = 445
            RemoteAddress = '192.168.1.30'
        }
        New-WindowsFirewallTempRule @blockRule
        Create a temp rule to block SMB from 192.168.1.30. The command will warn and require typing
        yes before creating the block rule.
        .EXAMPLE
        $tempRule = @{
            Name       = 'Example'
            Direction  = 'Outbound'
            Port       = 443
            Protocol   = 'TCP'
            RemoteFQDN = 'www.example.com'
        }
        New-WindowsFirewallTempRule @tempRule
        Create a temp rule to allow HTTPS access to www.example.com, using a dynamic keyword address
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

        # Whether to allow or block the matching traffic
        [ValidateSet('Allow', 'Block')]
        [string]
        $Action = 'Allow',

        # Protocol to use
        [FirewallProtocol]
        $Protocol = 'TCP',

        # Remote address to associate with rule. Defaults to any address
        [ipaddress]
        $RemoteAddress,

        # Remote fully qualified domain name(s) to associate with an outbound rule, via dynamic keyword
        # addresses. Wildcards such as *.example.com are supported
        [ValidateNotNullOrEmpty()]
        [string[]]
        $RemoteFQDN
    )

    begin {
        $ErrorActionPreference = 'Stop'
        if ($Protocol -in @('TCP', 'UDP') -and -not $PSBoundParameters.ContainsKey('Port')) {
            throw "You specified $Protocol but did not include a port number.  Please specify one"
        }

        # Otherwise a Port would be dropped, and a block rule would cover every port
        if ($Protocol -notin @('TCP', 'UDP') -and $Port -and $Port -ne 'Any') {
            throw "Port can only be used with TCP or UDP, not $Protocol"
        }

        if ($Action -eq 'Block' -and -not $RemoteAddress -and -not $RemoteFQDN -and $Protocol -eq 'Any' -and
            (-not $Port -or $Port -eq 'Any') -and -not $AppPath) {
            throw ('Specified block rule would block all traffic.  Please try again and specify Port, ' +
                'Protocol and/or RemoteAddress')
        }

        if ($RemoteFQDN -and $Direction -ne 'Outbound') {
            throw 'RemoteFQDN can only be used with outbound temporary firewall rules'
        }

        if ($RemoteFQDN -and -not (Test-DynamicKeywordAddressSupport)) {
            throw 'RemoteFQDN requires dynamic keyword addresses, which are not supported on this OS version'
        }
    }

    process {
        # Calculate the expiry date. It is written to the description in the format that
        # ConvertFrom-WindowsFirewallExpiryDescription parses
        $expiryDate = (Get-Date).AddHours($Hours)
        $ruleName = "${Action}_${Name}_Temp"

        # Sort out what direction the rule is for. Ports only apply to TCP and UDP
        if ($Protocol -notin @('TCP', 'UDP')) {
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

        $remoteIP = if ($RemoteAddress) {
            $RemoteAddress.IPAddressToString
        }
        else {
            'Any'
        }

        if ($PSCmdlet.ShouldProcess("Creating Temporary Firewall Rule $ruleName", $Action)) {
            if ($Action -eq 'Block') {
                Write-Warning -Message ('Make sure you know what you are doing. Block firewall rules can ' +
                    'interrupt access to this computer.')
                $blockConfirmation = Read-Host -Prompt 'Type yes to create this block firewall rule'
                if ($blockConfirmation -cne 'yes') {
                    throw 'Block firewall rule creation cancelled'
                }
            }

            # Create any dynamic keyword addresses specified that don't already exist
            $remoteDKAs = @()
            if ($RemoteFQDN) {
                $remoteDKAs = @(Get-WindowsFirewallDynamicKeywordAddress -Keyword $RemoteFQDN)
                $dkasToCreate = $RemoteFQDN | where {$_ -notin $remoteDKAs.Keyword} | select -Unique
                $newDKAs = @($dkasToCreate | foreach {
                    $newDKA = [DynamicKeywordAddress]@{
                        Id      = (New-Guid).Guid
                        Keyword = $_
                    }
                    New-WindowsFirewallDynamicKeywordAddress -DynamicKeywordAddress $newDKA -Confirm:$false > $null
                    $newDKA
                })
                $remoteDKAs = @($remoteDKAs) + $newDKAs
            }

            $hashedRule = [pscustomobject]@{
                Profile                       = 'Any'
                Action                        = $Action
                Enabled                       = $true
                Direction                     = $Direction
                LocalAddress                  = 'Any'
                Name                          = $ruleName
                RemoteAddress                 = $remoteIP
                RemoteDynamicKeywordAddresses = $remoteDKAs
                RemotePort                    = $remotePort
                Protocol                      = $Protocol
                ICMPType                      = if ($Protocol -eq 'ICMPv4') {'Any'}
                LocalPort                     = $localPort
                Group                         = 'TemporaryRules'
                Program                       = $AppPath
                Description                   = ("Temporary rule created by $env:Username, " +
                    "expiry@$($expiryDate.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture))")
            }

            New-WindowsFirewallRule -FirewallRule $hashedRule -Confirm:$false
        }
    }
}
