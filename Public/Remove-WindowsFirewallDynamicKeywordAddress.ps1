function Remove-WindowsFirewallDynamicKeywordAddress {
    <#
    .SYNOPSIS
        Removes a dynamic keyword address from the local system
    .DESCRIPTION
        Wraps Remove-NetFirewallDynamicKeywordAddress, first checking that no enabled firewall rule references
        the specified dynamic keyword address. If any rule references the address, the function throws and the
        address is not removed, unless -Force is specified.
    .EXAMPLE
        Remove-WindowsFirewallDynamicKeywordAddress -Id $Id

        Removes the dynamic keyword address with the specified Id if not referenced by a firewall rule
    .EXAMPLE
        Remove-WindowsFirewallDynamicKeywordAddress -Id $Id -Force

        Removes the dynamic keyword address with the specified Id, even if firewall rules reference it
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param (
        # Windows firewall dynamic keyword address Id
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [guid]
        $Id,

        # Remove the dynamic keyword address even if it is referenced by one or more firewall rules
        [switch]
        $Force
    )

    begin {
        $ErrorActionPreference = 'Stop'
    }

    process {
        $keywordExists = Get-WindowsFirewallDynamicKeywordAddress -Id $Id

        if (-not $keywordExists) {
            Write-Warning -Message "Dynamic keyword address $Id does not exist"
            return
        }

        if (-not $Force.IsPresent) {
            $rulesUsingAddress = Get-NetFirewallRule -ErrorAction SilentlyContinue -Enabled:'True' |
                where {$_.RemoteDynamicKeywordAddresses | where {[guid]$_ -eq $Id}}

            if ($rulesUsingAddress) {
                $ruleNames = ($rulesUsingAddress.Name | sort) -join ', '
                $message = ("Cannot remove dynamic keyword address $Id because it is " +
                    "in use by the following firewall rule(s): $ruleNames")
                if ($WhatIfPreference) {
                    Write-Warning -Message "$message. Skipping (rerun with -Force to override)."
                    return
                }
                throw $message
            }
        }

        if ($PSCmdlet.ShouldProcess($Id, 'Remove dynamic keyword address')) {
            # The NetSecurity cmdlets don't see this module's ErrorActionPreference, so failures are made
            # terminating explicitly rather than reported as removed
            Remove-NetFirewallDynamicKeywordAddress -Id $Id.ToString('B') -ErrorAction 'Stop'
        }
    }
}
