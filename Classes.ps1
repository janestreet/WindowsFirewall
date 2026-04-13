#region enums
enum FirewallProtocol {
    Any     = 0
    ICMPv4  = 1
    IGMP    = 2
    TCP     = 6
    UDP     = 17
}
#end region enums

# Base class for all firewall-type rules (IPsec rules, Standard Rules, Secure Rules)
class WindowsFirewallBase {
    [ValidateNotNullOrEmpty()]
    # Name of rule
    [string]
    $Name

    # Display name of rule
    [string]
    $DisplayName

    # Rule description, will contain expiration date for temporary firewall rules
    [string]
    $Description

    # Enables the rule on creation
    [Microsoft.PowerShell.Cmdletization.GeneratedTypes.NetSecurity.Enabled]
    $Enabled

    # Group to associate rule with
    [string]
    $Group

    # Profile associated with rule
    [ValidateSet('Any', 'Domain', 'NotApplicable', 'Private', 'Public')]
    [string]
    $Profile

    # IP address to associate rule with
    [ValidateNotNullOrEmpty()]
    [string[]]
    $LocalAddress

    # Local machine port
    [string[]]
    $LocalPort

    # Remote machine IP address
    [ValidateNotNullOrEmpty()]
    [string[]]
    $RemoteAddress

    # Remote machine port
    [string[]]
    $RemotePort

    # Network traffic protocol
    [FirewallProtocol]
    $Protocol

    # Specifies the name of the Application with a unique Application Policy Id tagged
    [string]
    $PolicyAppId

    WindowsFirewallBase ($ruleObject) {
        # Convert CIDR formatted IPs into IP/Mask notation for consistency
        $remoteAddressesFormatted = $ruleObject.RemoteAddress | foreach {
            if ($_ -match '\/\d{1,2}$') {
                $convertedIp = Get-DottedDecimalNotation -Cidr $_
                "$($convertedIp.Subnet)/$($convertedIp.Mask)"
            }
            else {
                $_
            }
        }

        $this.Name = $ruleObject.Name
        $this.Description = $ruleObject.Description
        $this.Group = $ruleObject.Group
        $this.Profile = $ruleObject.Profile
        $this.Enabled = $ruleObject.Enabled.ToString()
        $this.LocalAddress = $ruleObject.LocalAddress
        $this.LocalPort = $ruleObject.LocalPort
        $this.RemoteAddress = $remoteAddressesFormatted | sort
        $this.RemotePort = $ruleObject.RemotePort
        $this.Protocol = [FirewallProtocol]($ruleObject.Protocol)

        if ($ruleObject.DisplayName) {
            $this.DisplayName = $ruleObject.DisplayName
        }
        else {
            $this.DisplayName = $ruleObject.Name
        }
    }
}

class WindowsFirewallRule : WindowsFirewallBase {
    # Action to take on traffic
    [ValidateSet('Allow', 'Block', 'NotConfigured')]
    [string]
    $Action

    # Direction of traffic flow
    [ValidateSet('Inbound', 'Outbound')]
    [string]
    $Direction

    # Specifies the ICMP type codes
    [string]
    $ICMPType

    # Windows service to associate with the rule
    [string]
    $Service

    # Specifies the path and file name of the program for which the rule allows traffic
    [string]
    $Program

    WindowsFirewallRule ($ruleObject) : base ($ruleObject) {
         # Ensure invalid rule objects aren't represented
         if ($ruleObject.Protocol -in @('UDP', 'TCP')) {
            if (-not ($ruleObject.RemotePort -and $ruleObject.LocalPort)) {
                throw "Protocol $($ruleObject.Protocol) requires a RemotePort and LocalPort"
            }
            $this.ICMPType = 'Any'
        }
        if ($ruleObject.Protocol -eq 'ICMPv4') {
            if (-not $ruleObject.ICMPType) {
                throw 'Protocol ICMPv4 requires an ICMPType'
            }
            $this.ICMPType = $ruleObject.ICMPType
        }
        if ($ruleObject.Protocol -in @('IGMP',2)) {
            $this.ICMPType = 'Any'
        }

        $this.Action = $ruleObject.Action
        $this.Direction = $ruleObject.Direction

        if ($ruleObject.Service) {
            $this.Service = $ruleObject.Service
        }
        else {
            $this.Service = 'Any'
        }
        # A program path was specified
        $this.Program = if ($ruleObject.Program -match '\*\\.*\.exe$') {
            $applicationExe = Split-Path $ruleObject.Program -Leaf
            $rootDir = ($ruleObject.Program -split '\*')[0]
            Get-WindowsFirewallAppPath -Application $applicationExe -RootDir $rootDir
        }
        elseif ($ruleObject.Program) {
            $ruleObject.Program
        }
        else {
            'Any'
        }
    }

    [string] ToVectorString(){
        $vectorString = ("$($this.Name):$($this.Group):$($this.Action.Substring(0,1)):$($this.Enabled):" +
                            "$($this.LocalAddress -join '/'):$($this.LocalPort -join '/'):" +
                            "$($this.RemoteAddress -join '/'):$($this.RemotePort -join '/'):" +
                            "$($this.Profile):$($this.Program -join '/'):$($this.PolicyAppId)" +
                            "$($this.Protocol):$($this.Service):$($this.GetTimeRemaining())")
        return $vectorString
    }

    [string] GetTimeRemaining() {
        if ($this.Group -eq 'TemporaryRules') {
            $expiryDate = Get-WindowsFirewallRuleExpiration -Name $this.Name
            return "$([Math]::Ceiling(($expiryDate -(Get-Date)).TotalHours))h"
        }
        else {
            return 'N/A'
        }
    }
}

# Secure firewall rules require a matching connection security rule and can apply to users and/or computers
class SecureFirewallRule : WindowsFirewallRule {
    # Local user(s) the rule should apply to in SDDL form
    [string]
    $LocalUser

    # Remote user(s) the rule should apply to in SDDL form
    [string]
    $RemoteUser

    # Remote machine(s) the rule should apply to in SDDL form
    [string]
    $RemoteMachine

    # Type of authentication
    [ValidateSet('Required', 'NoEncap')]
    [string]
    $Authentication = 'NoEncap'

    # Type of encryption
    [ValidateSet('NotRequired', 'Required', 'Dynamic')]
    [string]
    $Encryption = 'NotRequired'

    # Set to true to override deny rules
    [boolean]
    $OverrideBlockRules = $False

    SecureFirewallRule($ruleObject) : base($ruleObject) {
        $this.LocalUser = if ($ruleObject.LocalUser) {
            $ruleObject.LocalUser
        }
        else {
            'Any'
        }

        $this.RemoteUser = if ($ruleObject.RemoteUser) {
            $ruleObject.RemoteUser
        }
        else {
            'Any'
        }

        $this.RemoteMachine = if ($ruleObject.RemoteMachine) {
            $ruleObject.RemoteMachine
        }
        else {
            'Any'
        }

        if ($ruleObject.Authentication) {
            $this.Authentication = $ruleObject.Authentication
        }

        if ($ruleObject.Encryption) {
            $this.Encryption = $ruleObject.Encryption
        }

        if ($ruleObject.OverrideBlockRules) {
            $this.OverrideBlockRules = $ruleObject.OverrideBlockRules
        }
    }
}

class ConnectionSecurityRule : WindowsFirewallBase {
    # Enforcement level of matching inbound traffic
    [ValidateSet('Request', 'Require', 'None')]
    [string]$InboundSecurity

    # Enforcement level of matching outbound traffic
    [ValidateSet('Request', 'Require', 'None')]
    [string]$OutboundSecurity

    # Authentication method to use for connection security rule
    [ValidateSet('Default', 'ComputerAndUser', 'ComputerOnly', 'UserOnly')]
    hidden
    [string]$AuthenticationMethod

    # This will be determined based on the Authentication Method
    [string]$Phase1AuthSet

    # This will be determined based on the Authentication Method
    [string]$Phase2AuthSet

    ConnectionSecurityRule ($ruleObject) : base ($ruleObject) {
        $this.InboundSecurity = $ruleObject.InboundSecurity
        $this.OutboundSecurity = $ruleObject.OutboundSecurity
        $this.AuthenticationMethod = $ruleObject.AuthenticationMethod

        # Based on the requested Authentication Method, we will set the matching Phase1/2 Authsets
        $this.Phase1AuthSet = if ($ruleObject.Phase1AuthSet) {
            $ruleObject.Phase1AuthSet
        }
        elseif ($ruleObject.AuthenticationMethod -in @('ComputerAndUser', 'ComputerOnly')) {
            'ComputerKerberos'
        }
        elseif ($ruleObject.AuthenticationMethod -eq 'Default') {
            'Default'
        }
        else {
            'Anonymous'
        }

        $this.Phase2AuthSet = if ($ruleObject.Phase2AuthSet) {
            $ruleObject.Phase2AuthSet
        }
        elseif ($ruleObject.AuthenticationMethod -in @('ComputerAndUser', 'UserOnly')) {
            'UserKerberos'
        }
        elseif ($ruleObject.AuthenticationMethod -eq 'Default') {
            'Default'
        }
        else {
            'EmptySet'
        }
    }

    [string] ToVectorString() {
        $vectorString = ("$($this.Name):$($this.Group):$($this.Enabled):" +
                            "$($this.LocalAddress -join '/'):$($this.LocalPort -join '/'):" +
                            "$($this.RemoteAddress -join '/'):$($this.RemotePort -join '/'):" +
                            "$($this.InboundSecurity -join '/'):$($this.OutboundSecurity -join '/'):" +
                            "$($this.AuthenticationMethod):$($this.Profile):" +
                            "$($this.PolicyAppId):$($this.Protocol)")
        return $vectorString
    }
}
#endregion class
