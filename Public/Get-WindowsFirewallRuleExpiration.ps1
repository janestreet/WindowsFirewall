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
        # Regex match using positive lookbehind to accurately pull our expiration date and time
        if ($description -match '(?<=expiry@)\d{4}-\d{2}-\d{2}\s\d{2}:\d{2}(?=$)') {
            Get-Date ($Matches[0])
        }
        else {
            throw "Unable to parse date from $Name"
        }
    }
}
