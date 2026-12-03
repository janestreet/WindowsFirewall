function Get-WindowsFirewallDynamicKeywordAddress {
    <#
    .SYNOPSIS
        Gets Windows firewall dynamic keyword addresses
    .DESCRIPTION
        Wraps Get-NetFirewallDynamicKeywordAddress. On OS versions that do not support dynamic keyword
        addresses (e.g. Windows Server 2019) it writes a warning and returns nothing.
    .EXAMPLE
        Get-WindowsFirewallDynamicKeywordAddress

        Get all properties of all configured dynamic keyword addresses
    .EXAMPLE
        Get-WindowsFirewallDynamicKeywordAddress -Id $Id

        Get all properties of the specified dynamic keyword address
    .EXAMPLE
        Get-WindowsFirewallDynamicKeywordAddress -Keyword '*.example.com'

        Get the dynamic keyword address for the specified keyword
    #>
    [CmdletBinding(DefaultParameterSetName = 'Id')]
    param (
        # Windows firewall dynamic keyword address Id
        [Parameter(ValueFromPipeline, ValueFromPipelineByPropertyName, ParameterSetName = 'Id')]
        [guid]
        $Id,

        # Keyword
        [Parameter(Mandatory, ValueFromPipelineByPropertyName, ParameterSetName = 'Keyword')]
        [string[]]
        $Keyword
    )

    begin {
        $dynamicKeywordsSupported = Test-DynamicKeywordAddressSupport
        if (-not $dynamicKeywordsSupported) {
            Write-Warning -Message 'Dynamic keyword addresses are not supported on this OS version'
        }

        $selectProps = @(@{n = 'Id'; e = {([guid]$_.Id)}}, 'Keyword', 'Addresses')

        # Fetched on first use, since Keyword can be bound from the pipeline after begin has run
        $allDKAs = $null
    }

    process {
        if (-not $dynamicKeywordsSupported) {
            return
        }

        if ($Id) {
            Get-NetFirewallDynamicKeywordAddress -Id ($Id).ToString('B') | select $selectProps
        }
        elseif ($Keyword) {
            if ($null -eq $allDKAs) {
                $allDKAs = @(Get-NetFirewallDynamicKeywordAddress)
            }
            $allDKAs | where Keyword -in $Keyword | select $selectProps
        }
        else {
            Get-NetFirewallDynamicKeywordAddress | select $selectProps
        }
    }
}
