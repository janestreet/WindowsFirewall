function Get-WindowsFirewallRuleSddlString {
    <#
    .SYNOPSIS
        Generates an SDDL string for use with secure firewall rules
    .DESCRIPTION
        Windows secure firewall rules require an SDDL string.  This function takes allowed and denied SIDS
        and builds the applicable SDDL.
    .EXAMPLE
        Get-WindowsFirewallRuleSddlString -AllowedSamAccountName S-1-2-3-4 -DeniedSamAccountName S-2-3-4-5
        Build an SDDL string to allow S-1-2-3-4 and deny S-2-3-4-5
    #>
    [CmdletBinding()]
    param(
        # A list of allowed SID(s)
        [System.Security.Principal.SecurityIdentifier[]]
        $AllowedSamAccountName,

        # A list of denied SIDs(s)
        [System.Security.Principal.SecurityIdentifier[]]
        $DeniedSamAccountName
    )

    # We have actual usernames to convert, otherwise we will return Any
    if ($AllowedSamAccountName -and $AllowedSamAccountName -notcontains 'Any') {
        $sddlString = 'O:LSD:'

        foreach ($SID in $DeniedSamAccountName) {
            $sddlString += "(D;;CC;;;$($SID))"
        }
        foreach ($SID in $AllowedSamAccountName) {
            $sddlString += "(A;;CC;;;$($SID))"
        }
        $sddlString
    }
    else {
        'Any'
    }
}
