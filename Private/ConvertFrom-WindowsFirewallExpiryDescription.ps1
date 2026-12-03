function ConvertFrom-WindowsFirewallExpiryDescription {
    <#
    .SYNOPSIS
        Gets the expiry date from the description of a temporary firewall rule
    .DESCRIPTION
        New-WindowsFirewallTempRule ends the description of each temporary rule with expiry@yyyy-MM-dd HH:mm.
        This function parses that marker and returns the expiry date, and throws if the description has none
    .EXAMPLE
        ConvertFrom-WindowsFirewallExpiryDescription -Description 'Temporary rule, expiry@2030-01-01 00:00'

        Returns midnight on 1 January 2030
    #>
    [CmdletBinding()]
    [OutputType([datetime])]
    param (
        # Description of the temporary firewall rule
        [Parameter(Mandatory)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]
        $Description,

        # Name of the rule, used in the error message
        [Parameter(Mandatory)]
        [string]
        $RuleName
    )

    # Positive lookbehind so that only the date and time after the expiry@ marker are matched
    $expiryDate = [datetime]::MinValue
    $isParsed = $Description -match '(?<=expiry@)\d{4}-\d{2}-\d{2} \d{2}:\d{2}$' -and
        [datetime]::TryParseExact($Matches[0], 'yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture,
            [System.Globalization.DateTimeStyles]::None, [ref]$expiryDate)
    if (-not $isParsed) {
        throw "Unable to parse date from $RuleName"
    }

    $expiryDate
}
