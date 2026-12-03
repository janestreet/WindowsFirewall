function Start-WindowsFirewallAuditLogging {
    <#
    .SYNOPSIS
        Enables Filtering Platform audit logging
    .DESCRIPTION
        Snapshots the current audit policy for the Filtering Platform subcategories, then enables success
        and failure auditing so allowed and blocked traffic is written to the Security event log. Use
        Get-WindowsFirewallEventLogTraffic to read the audited traffic, and Stop-WindowsFirewallAuditLogging
        to restore the previous audit policy
    .EXAMPLE
        Start-WindowsFirewallAuditLogging

        Enable Filtering Platform auditing until Stop-WindowsFirewallAuditLogging is run
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param ()

    $ErrorActionPreference = 'Stop'

    if (-not (Test-Administrator)) {
        throw 'You must be a local administrator to change the audit policy'
    }

    # Starting twice would snapshot the already enabled auditing and lose the real pre-existing settings
    if ($script:originalAuditPolicy) {
        Write-Warning -Message ('Audit logging is already running. Run Stop-WindowsFirewallAuditLogging before ' +
            'starting it again')
        return
    }

    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Enable Filtering Platform audit logging')) {
        return
    }

    # Snapshot the current audit policy so it can be restored exactly as it was. Refuse to start if the
    # snapshot is incomplete, since we could not restore the original state afterwards
    $originalPolicies = @($script:filteringPlatformAuditSubcategories | Get-WindowsFirewallAuditPolicy)
    if ($originalPolicies.Count -ne $script:filteringPlatformAuditSubcategories.Count) {
        throw ('Unable to snapshot the current audit policy, not enabling auditing. See the preceding ' +
            'warnings for the underlying auditpol error')
    }

    try {
        foreach ($subcategory in $script:filteringPlatformAuditSubcategories) {
            Set-WindowsFirewallAuditPolicy -Subcategory $subcategory -AuditSuccess -AuditFailure
        }
    }
    catch {
        # Roll back so a failed start does not leave auditing partially enabled
        $originalPolicies | Set-WindowsFirewallAuditPolicy
        throw
    }

    $script:originalAuditPolicy = $originalPolicies
    $script:auditingStartTime = Get-Date

    Write-Warning -Message ('Filtering Platform auditing is now enabled and is very verbose. Run ' +
        'Stop-WindowsFirewallAuditLogging as soon as you have finished')
}
