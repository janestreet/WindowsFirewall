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
        $ConvertSDDL,

        # Prefetched rule/filter state keyed as built by the bulk parameter sets. When supplied, current
        # state is looked up in memory instead of issuing several CIM queries per rule
        [Parameter(ParameterSetName='SpecificRule')]
        [hashtable]
        $Prefetched,

        # Action to search
        [Parameter(ParameterSetName = 'AllFirewallRules')]
        [ValidateSet('Allow','Block')]
        [string]
        $Action
    )

    begin {
        if ($Type -eq 'ConnectionSecurity' -and $Direction) {
            throw 'Direction does not apply to connection security rules'
        }

        # Get-NetIPsecRule has no -Action, so catch it here rather than letting it fail on binding
        if ($Type -eq 'ConnectionSecurity' -and $Action) {
            throw 'Action does not apply to connection security rules'
        }

        $dynamicKeywordsSupported = Test-DynamicKeywordAddressSupport
    }

    process {
        if ($Name) {
            if ($Prefetched) {
                $currentSettings = foreach ($ruleName in $Name) {
                    $Prefetched.Rules[$ruleName]
                }
            }
            else {
                # We use SilentlyContinue here because we want to fall back to Get-NetIPsecRule
                $currentSettings = Get-NetFirewallRule -Name $Name -ErrorAction SilentlyContinue
                if (-not $currentSettings) {
                    $currentSettings = Get-NetIPsecRule -Name $Name -ErrorAction SilentlyContinue
                }
            }
            if ($currentSettings) {
                $addressFilter = if ($Prefetched) {
                    $Prefetched.AddressFilters[$currentSettings.InstanceID]
                }
                else {
                    $currentSettings | Get-NetFirewallAddressFilter
                }
                $portFilter = if ($Prefetched) {
                    $Prefetched.PortFilters[$currentSettings.InstanceID]
                }
                else {
                    $currentSettings | Get-NetFirewallPortFilter
                }
                # Rules only expose RemoteDynamicKeywordAddresses on OS versions that support them.
                # IPsec rules have no RemoteDynamicKeywordAddresses property; filter out the resulting
                # $null so it is not passed to Get-NetFirewallDynamicKeywordAddress
                $remoteDynamicKeywordAddresses = if ($dynamicKeywordsSupported) {
                    $currentSettings.RemoteDynamicKeywordAddresses | where {$_} | foreach {
                        $dka = if ($Prefetched) {
                            $Prefetched.DynamicKeywordAddresses[$_]
                        }
                        else {
                            Get-NetFirewallDynamicKeywordAddress -Id $_ -ErrorAction SilentlyContinue
                        }
                        [pscustomobject]@{Id = $_; Keyword = $dka.Keyword}
                    }
                }
                $ruleOutput = [pscustomobject]@{
                    Name                          = $currentSettings.Name
                    InstanceID                    = $currentSettings.InstanceID
                    Group                         = $currentSettings.Group
                    Profile                       = $currentSettings.Profile
                    Enabled                       = $currentSettings.Enabled
                    LocalAddress                  = $addressFilter.LocalAddress
                    RemoteAddress                 = $addressFilter.RemoteAddress
                    RemoteDynamicKeywordAddresses = $remoteDynamicKeywordAddresses
                    Protocol                      = $portFilter.Protocol
                    LocalPort                     = $portFilter.LocalPort
                    RemotePort                    = $portFilter.RemotePort
                    DisplayName                   = $currentSettings.DisplayName
                    Description                   = $currentSettings.Description
                    PolicyAppId                   = $currentSettings.PolicyAppId
                }
                if ($currentSettings.CimClass.CimClassName -eq 'MSFT_NetFirewallRule') {
                    # It's a firewall rule, let's get some additional settings
                    $appFilter = if ($Prefetched) {
                        $Prefetched.ApplicationFilters[$currentSettings.InstanceID]
                    }
                    else {
                        $currentSettings | Get-NetFirewallApplicationFilter
                    }
                    $serviceFilter = if ($Prefetched) {
                        $Prefetched.ServiceFilters[$currentSettings.InstanceID]
                    }
                    else {
                        $currentSettings | Get-NetFirewallServiceFilter
                    }
                    $secureSettings = if ($Prefetched) {
                        $Prefetched.SecurityFilters[$currentSettings.InstanceID]
                    }
                    else {
                        $currentSettings | Get-NetFirewallSecurityFilter
                    }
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
                        'ComputerKerberos:UserKerberos' {'ComputerAndUser'}
                        'ComputerKerberos:EmptySet' {'ComputerOnly'}
                        'Anonymous:UserKerberos' {'UserOnly'}
                        default {'Default'}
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
            if ($Action) {
                $ruleSplat['Action'] = $Action
            }
            if ($Type -eq 'Firewall') {
                $rules = Get-NetFirewallRule @ruleSplat
            }
            else {
                $rules = Get-NetIPsecRule @ruleSplat
            }
            # Fetch the associated filter objects in bulk and join them to their parent rules in
            # memory via InstanceID. Querying the filters per rule costs several CIM round trips
            # per rule, which dominates runtime on hosts with many rules
            $prefetchedState = @{
                Rules                   = @{}
                AddressFilters          = @{}
                PortFilters             = @{}
                ApplicationFilters      = @{}
                ServiceFilters          = @{}
                SecurityFilters         = @{}
                DynamicKeywordAddresses = @{}
            }
            $rules | foreach {$prefetchedState.Rules[$_.Name] = $_}
            Get-NetFirewallAddressFilter -All | foreach {
                $prefetchedState.AddressFilters[$_.InstanceID] = $_
            }
            Get-NetFirewallPortFilter -All | foreach {
                $prefetchedState.PortFilters[$_.InstanceID] = $_
            }
            if ($Type -eq 'Firewall') {
                Get-NetFirewallApplicationFilter -All | foreach {
                    $prefetchedState.ApplicationFilters[$_.InstanceID] = $_
                }
                Get-NetFirewallServiceFilter -All | foreach {
                    $prefetchedState.ServiceFilters[$_.InstanceID] = $_
                }
                Get-NetFirewallSecurityFilter -All | foreach {
                    $prefetchedState.SecurityFilters[$_.InstanceID] = $_
                }
                # Only prefetch dynamic keyword addresses on OS versions that support them
                if ($dynamicKeywordsSupported) {
                    Get-NetFirewallDynamicKeywordAddress -ErrorAction SilentlyContinue | foreach {
                        $prefetchedState.DynamicKeywordAddresses[$_.Id] = $_
                    }
                }
            }
            $rules | Get-WindowsFirewallRule -Prefetched $prefetchedState -ConvertSDDL:$ConvertSDDL
        }
    }
}
