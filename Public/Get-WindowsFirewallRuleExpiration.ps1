function Get-WindowsFirewallRuleExpiration {
    <#
    .SYNOPSIS
        Get the expiration date of a temp firewall rule
    .DESCRIPTION
        Gets the expiration of a temporary firewall rule.  Works by retrieving the description of the rule and
        using regex to extract a datetime object
    .EXAMPLE
        Get-WindowsFirewallRuleExpiration -Name 'Inbound_Allow_SMB_Temp'
        Get the expiration date of the rule specified by the Name parameter
    #>
    [CmdletBinding()]
    param (
        # Name of the rule to retrieve expiration for
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [string]
        $Name
    )

    process {
        $description = (Get-NetFirewallRule $Name).Description
        ConvertFrom-WindowsFirewallExpiryDescription -Description $description -RuleName $Name
    }
}
