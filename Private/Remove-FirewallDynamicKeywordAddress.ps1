function Remove-FirewallDynamicKeywordAddress {
    <#
    .SYNOPSIS
        Removes a single dynamic keyword address that is not in the expected set
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param (
        # Id of the dynamic keyword address to remove
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)]
        [guid]
        $Id,

        # Keyword of the dynamic keyword address, used for reporting
        [Parameter(ValueFromPipelineByPropertyName)]
        [string]
        $Keyword,

        # If true, report changes without applying them
        [switch]
        $Test,

        # Results collection to append to
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.List[pscustomobject]]
        $ResultList
    )

    process {
        $itemName = "DynamicKeywordAddress: $Keyword ($Id)"

        if ($Test) {
            $newFirewallConfigSplat = @{
                ItemName   = $itemName
                Action     = 'Remove'
                Configured = $false
                ResultList = $ResultList
            }
            New-FirewallConfigResult @newFirewallConfigSplat
        }
        elseif ($PSCmdlet.ShouldProcess($Id, 'Remove dynamic keyword address')) {
            try {
                # Force is needed since rules that are no longer expected may still reference the address
                Remove-WindowsFirewallDynamicKeywordAddress -Id $Id -Force -Confirm:$false
                $newFirewallConfigSplat = @{
                    ItemName   = $itemName
                    Action     = 'Remove'
                    Configured = $true
                    ResultList = $ResultList
                }
                New-FirewallConfigResult @newFirewallConfigSplat
            }
            catch {
                $newFirewallConfigSplat = @{
                    ItemName     = $itemName
                    Action       = 'Error'
                    ErrorMessage = $_
                    ResultList   = $ResultList
                }
                New-FirewallConfigResult @newFirewallConfigSplat
            }
        }
    }
}
