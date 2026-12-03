#region enums
enum FirewallProtocol {
    Any     = 0
    ICMPv4  = 1
    IGMP    = 2
    TCP     = 6
    UDP     = 17
}

enum WindowsFirewallWhenMissing {
    Fail
    Skip
}
#endregion enums

#region classes
# Exception for invalid firewall Application rule definitions
class WindowsFirewallApplicationConfigException : System.Exception {
    [string]
    $RuleName

    WindowsFirewallApplicationConfigException ([string] $Message, [string] $RuleName) : base($Message) {
        $this.RuleName = $RuleName
    }
}

# Exception for firewall Application rules whose target application is not installed
class WindowsFirewallMissingApplicationException : System.Exception {
    [string]
    $RuleName

    [WindowsFirewallWhenMissing]
    $WhenMissing

    WindowsFirewallMissingApplicationException (
        [string] $Message,
        [string] $RuleName,
        [WindowsFirewallWhenMissing] $WhenMissing
    ) : base($Message) {
        $this.RuleName = $RuleName
        $this.WhenMissing = $WhenMissing
    }
}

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
        $this.PolicyAppId = $ruleObject.PolicyAppId

        if ($ruleObject.DisplayName) {
            $this.DisplayName = $ruleObject.DisplayName
        }
        else {
            $this.DisplayName = $ruleObject.Name
        }
    }
}

# A dynamic keyword address, which lets a firewall rule match the addresses a domain name resolves to
class DynamicKeywordAddress {
    [ValidateNotNullOrEmpty()]
    [guid]
    $Id

    [string]
    $Keyword

    DynamicKeywordAddress ($addressObject) {
        $this.Id = [guid]$addressObject.Id
        $this.Keyword = $addressObject.Keyword
    }

    [string] ToVectorString(){
        $vectorString = ("$($this.Id):$($this.Keyword)")
        return $vectorString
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

    # Remote dynamic keyword addresses
    [DynamicKeywordAddress[]]
    $RemoteDynamicKeywordAddresses

    # Windows service to associate with the rule
    [string]
    $Service

    # Specifies the path and file name of the program for which the rule allows traffic
    [string]
    $Program

    # Package (AppContainer) SID, S-1-15-2-..., for which the rule allows traffic, as New-NetFirewallRule
    # -Package takes and Get-WindowsFirewallRule returns. To give a package family name, use an Application
    # with Type AppxPackage and Target Package instead, which converts it to the SID
    [string]
    $Package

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
        $applicationIdentityCount = 0
        if ($ruleObject.Program -and $ruleObject.Program -ne 'Any') {
            $applicationIdentityCount++
        }
        if ($ruleObject.Package -and $ruleObject.Package -ne 'Any') {
            $applicationIdentityCount++
        }
        if ($ruleObject.Application) {
            $applicationIdentityCount++
        }
        if ($applicationIdentityCount -gt 1) {
            throw "$($ruleObject.Name) must specify only one of Program, Package, or Application"
        }

        $this.Program = 'Any'
        if ($ruleObject.Application) {
            $resolveApplicationParams = @{
                Application = $ruleObject.Application
                RuleName    = $ruleObject.Name
            }
            $resolvedApplication = Resolve-WindowsFirewallApplication @resolveApplicationParams
            if ($resolvedApplication.Program) {
                $this.Program = $resolvedApplication.Program
            }
            if ($resolvedApplication.Package) {
                $this.Package = $resolvedApplication.Package
            }
        }
        elseif ($ruleObject.Program -and $ruleObject.Program -ne 'Any') {
            $this.Program = $ruleObject.Program
        }
        elseif ($ruleObject.Package -and $ruleObject.Package -ne 'Any') {
            $this.Package = $ruleObject.Package
        }

        if ($ruleObject.RemoteDynamicKeywordAddresses) {
            $this.RemoteDynamicKeywordAddresses = $ruleObject.RemoteDynamicKeywordAddresses
        }
    }

    [string] ToVectorString(){
        $vectorString = ("$($this.Name):$($this.Group):$($this.Action.Substring(0,1)):$($this.Enabled):" +
                            "$($this.LocalAddress -join '/'):$($this.LocalPort -join '/'):" +
                            "$($this.RemoteAddress -join '/'):$($this.RemotePort -join '/'):" +
                            "$($this.Profile):$($this.Program -join '/'):$($this.Package):" +
                            "$($this.PolicyAppId):$($this.Protocol):$($this.Service):$($this.GetTimeRemaining())")
        return $vectorString
    }

    [string] GetTimeRemaining() {
        if ($this.Group -eq 'TemporaryRules') {
            # Read the expiry from the description rather than querying the rule, which may not exist yet
            $expiryParams = @{
                Description = $this.Description
                RuleName    = $this.Name
            }
            $expiryDate = ConvertFrom-WindowsFirewallExpiryDescription @expiryParams
            return "$([Math]::Ceiling(($expiryDate - (Get-Date)).TotalHours))h"
        }
        else {
            return 'N/A'
        }
    }

    [string] GetDKAVector() {
        return ($this.RemoteDynamicKeywordAddresses.Id | sort) -join ','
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
#endregion classes
