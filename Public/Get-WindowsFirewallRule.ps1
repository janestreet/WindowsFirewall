function Get-WindowsFirewallRule {
    <#
    .SYNOPSIS
        Retrieves all properties of a Windows Firewall rule
    .DESCRIPTION
        Wraps Get-NetFirewallRule or Get-NetIPsecRule to get all properties of a rule
    .EXAMPLE
        Get-WindowsFirewallRule -Name $Name
        Get all the properties of the specified rule
    .EXAMPLE
        Get-NetFirewallRule -Enabled:'True' | Get-WindowsFirewallRule
        Get all properties of all rules processed via pipeline input
    .EXAMPLE
        Get-WindowsFirewallRule -Direction Inbound -Enabled
        Retrieve settings for all inbound enabled firewall rules
    .EXAMPLE
        Get-WindowsFirewallRule -Type ConnectionSecurity
        Retrieve settings for all connection security rules
    #>
    [CmdletBinding(DefaultParameterSetName = 'AllFirewallRules')]
    param (
        # Windows Firewall rule name
        [Parameter(ParameterSetName = 'SpecificRule', ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [string[]]
        $Name,

        # Retrieve enabled rules only
        [Parameter(ParameterSetName = 'AllFirewallRules')]
        [Parameter(ParameterSetName = 'AllConnectionSecurityRules')]
        [switch]
        $Enabled,

        # Filter rules by direction
        [Parameter(ParameterSetName = 'AllFirewallRules')]
        [ValidateSet('Inbound', 'Outbound')]
        [string]
        $Direction,

        # Filter rules by group
        [Parameter(ParameterSetName = 'AllFirewallRules')]
        [Parameter(ParameterSetName = 'AllConnectionSecurityRules')]
        [string]
        $Group,

        # Type of rules to retrieve
        [Parameter(ParameterSetName = 'AllFirewallRules')]
        [Parameter(ParameterSetName = 'AllConnectionSecurityRules')]
        [ValidateSet('Firewall', 'ConnectionSecurity')]
        [string]
        $Type = 'Firewall',

        # Switch to specify if we want to convert SDDL to usernames for easier readability
        [Parameter(ParameterSetName='SpecificRule')]
        [Parameter(ParameterSetName='AllFirewallRules')]
        [switch]
        $ConvertSDDL
    )

    begin {
        if ($Type -eq 'ConnectionSecurity' -and $Direction) {
            throw 'Direction does not apply to connection security rules'
        }
    }

    process {
        if ($Name) {
            # We use SilentlyContinue here because we want to fall back to Get-NetIPsecRule
            $currentSettings = Get-NetFirewallRule -Name $Name -ErrorAction SilentlyContinue
            if (-not $currentSettings) {
                $currentSettings = Get-NetIPsecRule -Name $Name -ErrorAction SilentlyContinue
            }
            if ($currentSettings) {
                $addressFilter = $currentSettings | Get-NetFirewallAddressFilter
                $portFilter = $currentSettings | Get-NetFirewallPortFilter
                $ruleOutput = [pscustomobject]@{
                    Name          = $currentSettings.Name
                    Group         = $currentSettings.Group
                    Profile       = $currentSettings.Profile
                    Enabled       = $currentSettings.Enabled
                    LocalAddress  = $addressFilter.LocalAddress
                    RemoteAddress = $addressFilter.RemoteAddress
                    Protocol      = $portFilter.Protocol
                    LocalPort     = $portFilter.LocalPort
                    RemotePort    = $portFilter.RemotePort
                    DisplayName   = $currentSettings.DisplayName
                    Description   = $currentSettings.Description
                    PolicyAppId   = $currentSettings.PolicyAppId
                }
                if ($currentSettings.CimClass.CimClassName -eq 'MSFT_NetFirewallRule') {
                    # It's a firewall rule, let's get some additional settings
                    $appFilter = $currentSettings | Get-NetFirewallApplicationFilter
                    $serviceFilter = $currentSettings | Get-NetFirewallServiceFilter
                    $secureSettings = $currentSettings | Get-NetFirewallSecurityFilter
                    $additionalProperties = @{
                        Action    = $currentSettings.Action
                        Direction = $currentSettings.Direction
                        Program   = $appFilter.Program
                        Package   = $appFilter.Package
                        Service   = $serviceFilter.Service
                        ICMPType  = $portFilter.IcmpType
                    }
                    if ($secureSettings.Authentication -ne 'NotRequired') {
                        # This is a secure firewall rule, retrieve additional properties
                        $sddlToConvert = @('LocalUser', 'RemoteUser', 'RemoteMachine')
                        $additionalProperties += @{
                            Authentication     = $secureSettings.Authentication
                            Encryption         = $secureSettings.Encryption
                            OverrideBlockRules = $secureSettings.OverrideBlockRules
                            LocalUser          = $secureSettings.LocalUser
                            RemoteUser         = $secureSettings.RemoteUser
                            RemoteMachine      = $secureSettings.RemoteMachine
                        }
                        $sddlToConvert | foreach {
                            if ($ConvertSDDL -and $secureSettings.$_ -ne 'Any') {
                                $secureFirewallPerms = $secureSettings.$($_) |
                                ConvertFrom-SecureFirewallSddlString
                                $additionalProperties[$_] = $secureFirewallPerms.Allowed
                                # Only add exception property if we have denied objects
                                if ($secureFirewallPerms.Denied) {
                                    $additionalProperties["$($_)Exception"] = $secureFirewallPerms.Denied
                                }
                            }
                            else {
                                $additionalProperties[$_] = $secureSettings.$($_)
                            }
                        }
                    }
                }
                else {
                    $authnMethod = switch ("$($currentSettings.Phase1AuthSet):$($currentSettings.Phase2AuthSet)") {
                        'ComputerKerberos:UserKerberos' { 'ComputerAndUser' }
                        'ComputerKerberos:EmptySet' { 'ComputerOnly' }
                        'Anonymous:UserKerberos' { 'UserOnly' }
                        default { 'Default' }
                    }
                    $additionalProperties = @{
                        Mode                 = $currentSettings.Mode
                        InboundSecurity      = $currentSettings.InboundSecurity
                        OutboundSecurity     = $currentSettings.OutboundSecurity
                        AuthenticationMethod = $authnMethod
                        Phase1AuthSet        = $currentSettings.Phase1AuthSet
                        Phase2AuthSet        = $currentSettings.Phase2AuthSet
                    }
                }
                $additionalProperties.Keys | foreach {
                    $ruleOutput | Add-Member -MemberType NoteProperty -Name $_ -Value $additionalProperties[$_]
                }
                $ruleOutput
            }
        }
        else {
            $ruleSplat = @{}
            if ($Enabled) {
                $ruleSplat['Enabled'] = 'True'
            }
            if ($Direction) {
                $ruleSplat['Direction'] = $Direction
            }
            if ($Group) {
                $ruleSplat['Group'] = $Group
            }
            if ($Type -eq 'Firewall') {
                $rules = Get-NetFirewallRule @ruleSplat
            }
            else {
                $rules = Get-NetIPsecRule @ruleSplat
            }
            $rules | Get-WindowsFirewallRule
        }
    }
}