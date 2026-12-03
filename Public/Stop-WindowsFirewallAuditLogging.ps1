function Stop-WindowsFirewallAuditLogging {
    <#
    .SYNOPSIS
        Restores the audit policy that was in place before audit logging was started
    .DESCRIPTION
        Restores the Filtering Platform audit policy captured by Start-WindowsFirewallAuditLogging. That
        snapshot is held in the module for the current session, so if it was started from a different
        session there is nothing to restore from and both subcategories are disabled instead
    .EXAMPLE
        Stop-WindowsFirewallAuditLogging

        Restore the audit policy to its previous state
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param ()

    $ErrorActionPreference = 'Stop'

    if (-not (Test-Administrator)) {
        throw 'You must be a local administrator to change the audit policy'
    }

    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Restore the previous audit policy')) {
        return
    }

    if ($script:originalAuditPolicy) {
        $script:originalAuditPolicy | Set-WindowsFirewallAuditPolicy
    }
    else {
        Write-Warning -Message ('No existing audit policy was recorded in this session, so Filtering ' +
            'Platform auditing is being disabled rather than restored to its previous state')
        $script:filteringPlatformAuditSubcategories | foreach {
            Set-WindowsFirewallAuditPolicy -Subcategory $_
        }
    }

    $script:originalAuditPolicy = $null
    $script:auditingStartTime = $null
}
