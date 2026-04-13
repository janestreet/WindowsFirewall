function ConvertFrom-SecureFirewallSddlString {
    <#
    .SYNOPSIS
        Converts secure windows firewall rule objects from SDDL to human readable format
    .EXAMPLE
        $firewallRuleSddl | ConvertFrom-SecureFirewallSddlString
        Parses SDDL in 'O:LSD' format and returns pscustomobject containing allowed and denied AD objects
    #>
    [CmdletBinding()]
    param (
        # List of SDDLs we want to convert
        [Parameter(Mandatory, ValueFromPipeline)]
        [string]
        $SddlString
    )

    process {
        $convertedSddl = ($SddlString | ConvertFrom-SddlString).DiscretionaryAcl
        $allowed = @()
        $denied = @()

        foreach ($sddl in $convertedSddl) {
            if ($sddl -match '(.+): (AccessAllowed|AccessDenied)') {
                $principal = $matches[1]
                $access = $matches[2]

                if ($access -eq 'AccessAllowed') {
                    $allowed += $principal
                }
                else {
                    $denied += $principal
                }
            }
        }

        $output = [pscustomobject]@{
            Allowed = if ($allowed) {$allowed} else {'Any'}
            Denied  = if ($denied) {$denied}
        }
        $output
    }
}
