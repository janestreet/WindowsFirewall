function New-FirewallConfigResult {
    <#
    .SYNOPSIS
        Creates a standardised result object for a firewall configuration operation
    .DESCRIPTION
        Produces a pscustomobject that captures what happened (or would happen) to a single
        firewall item during a configuration run. Used by Set-WindowsFirewallRule and
        Set-WindowsFirewallProfile to collect results for formatted output.
    #>
    [CmdletBinding()]
    param (
        # The item name (rule name, service name, profile name, etc.)
        [Parameter(Mandatory)]
        [string]
        $ItemName,

        # The action that was taken or would be taken
        [Parameter(Mandatory)]
        [ValidateSet('NoChange', 'Create', 'Update', 'Recreate', 'Disable', 'Remove', 'Error')]
        [string]
        $Action,

        # Whether the item was already in the desired state before the run
        [bool]
        $AlreadyConfigured = $false,

        # Whether the item is now in the desired state after the run
        [bool]
        $Configured = $false,

        # A hashtable describing property-level changes: @{ PropertyName = @{ From = ...; To = ... } }
        [hashtable]
        $Changes = @{},

        # An error message if something went wrong
        [string]
        $ErrorMessage,

        # The results list to append to (passed by reference from the calling function)
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.List[pscustomobject]]
        $ResultList
    )

    $result = [pscustomobject]@{
        ComputerName      = $env:COMPUTERNAME
        ItemName          = $ItemName
        Action            = $Action
        AlreadyConfigured = $AlreadyConfigured
        Configured        = $Configured
        Changes           = $Changes
        Error             = $ErrorMessage
    }

    $ResultList.Add($result)
}
