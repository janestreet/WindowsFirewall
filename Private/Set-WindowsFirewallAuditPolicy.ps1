function Set-WindowsFirewallAuditPolicy {
    <#
    .SYNOPSIS
        Sets the audit policy settings for an audit subcategory
    .DESCRIPTION
        Wraps auditpol.exe to enable or disable success/failure auditing for a subcategory. Both settings
        are always written so a previously captured policy can be restored exactly
    .EXAMPLE
        Set-WindowsFirewallAuditPolicy -Subcategory 'Filtering Platform Packet Drop' -AuditSuccess

        Enables success auditing for the filtering platform packet drop subcategory
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param (
        # The audit policy subcategory to configure, like 'Filtering Platform Connection'
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [string]
        $Subcategory,

        # Whether successful events in the subcategory should be audited
        [Parameter(ValueFromPipelineByPropertyName)]
        [switch]
        $AuditSuccess,

        # Whether failed events in the subcategory should be audited
        [Parameter(ValueFromPipelineByPropertyName)]
        [switch]
        $AuditFailure
    )

    process {
        $successSetting = if ($AuditSuccess) {'enable'} else {'disable'}
        $failureSetting = if ($AuditFailure) {'enable'} else {'disable'}

        $action = "Set audit policy to success:$successSetting failure:$failureSetting"
        if ($PSCmdlet.ShouldProcess($Subcategory, $action)) {
            Write-Verbose -Message "Setting '$Subcategory' to success:$successSetting failure:$failureSetting"
            $auditpolArgs = '/set', "/subcategory:$Subcategory", "/success:$successSetting",
                "/failure:$failureSetting"
            $output = & auditpol.exe @auditpolArgs
            if ($LASTEXITCODE -ne 0) {
                throw ("Unable to set the audit policy for subcategory '$Subcategory': auditpol exited with " +
                    "code $LASTEXITCODE. $output")
            }
        }
    }
}
