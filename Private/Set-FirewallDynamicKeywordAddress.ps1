function Set-FirewallDynamicKeywordAddress {
    <#
    .SYNOPSIS
        Evaluates a single dynamic keyword address against its expected state and creates or recreates it
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param (
        # The expected dynamic keyword address
        [Parameter(Mandatory)]
        [DynamicKeywordAddress]
        $ExpectedDynamicKeywordAddress,

        # The dynamic keyword address currently on the host with the same Id, if any
        [AllowNull()]
        [object]
        $CurrentDynamicKeywordAddress,

        # If true, report changes without applying them
        [switch]
        $Test,

        # Results collection to append to
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.List[pscustomobject]]
        $ResultList
    )

    $expected = $ExpectedDynamicKeywordAddress
    $itemName = "DynamicKeywordAddress: $($expected.Keyword) ($($expected.Id))"

    if ($CurrentDynamicKeywordAddress -and $CurrentDynamicKeywordAddress.Keyword -eq $expected.Keyword) {
        $newFirewallConfigSplat = @{
            ItemName          = $itemName
            Action            = 'NoChange'
            AlreadyConfigured = $true
            Configured        = $true
            ResultList        = $ResultList
        }
        New-FirewallConfigResult @newFirewallConfigSplat
        return
    }

    # A dynamic keyword address's keyword can't be changed in place, so it is removed and created again
    $action = if ($CurrentDynamicKeywordAddress) {'Recreate'} else {'Create'}
    $changes = if ($CurrentDynamicKeywordAddress) {
        @{Keyword = @{From = $CurrentDynamicKeywordAddress.Keyword; To = $expected.Keyword}}
    }
    else {
        @{}
    }

    if ($Test) {
        $newFirewallConfigSplat = @{
            ItemName   = $itemName
            Action     = $action
            Changes    = $changes
            Configured = $false
            ResultList = $ResultList
        }
        New-FirewallConfigResult @newFirewallConfigSplat
    }
    elseif ($PSCmdlet.ShouldProcess($expected.Id, "$action dynamic keyword address")) {
        try {
            if ($CurrentDynamicKeywordAddress) {
                Remove-WindowsFirewallDynamicKeywordAddress -Id $expected.Id -Force -Confirm:$false
            }
            New-WindowsFirewallDynamicKeywordAddress -DynamicKeywordAddress $expected > $null
            $newFirewallConfigSplat = @{
                ItemName   = $itemName
                Action     = $action
                Changes    = $changes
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
