function Get-WindowsFirewallAuditPolicy {
    <#
    .SYNOPSIS
        Gets the current audit policy settings for an audit subcategory
    .DESCRIPTION
        Wraps auditpol.exe to retrieve the current success/failure audit settings for a subcategory so they
        can be restored later
    .EXAMPLE
        Get-WindowsFirewallAuditPolicy -Subcategory 'Filtering Platform Packet Drop'
    #>
    [CmdletBinding()]
    param (
        # The audit policy subcategory to retrieve, like 'Filtering Platform Connection'
        [Parameter(Mandatory, ValueFromPipeline)]
        [string]
        $Subcategory
    )

    process {
        $output = & auditpol.exe /get "/subcategory:$Subcategory" /r
        if ($LASTEXITCODE -ne 0) {
            Write-Warning -Message ("Unable to get the audit policy for subcategory '$Subcategory': " +
                "auditpol exited with code $LASTEXITCODE. $output")
            return
        }

        $policy = $output | where {$_} | ConvertFrom-Csv

        [pscustomobject]@{
            Subcategory  = $Subcategory
            AuditSuccess = $policy.'Inclusion Setting' -match 'Success'
            AuditFailure = $policy.'Inclusion Setting' -match 'Failure'
        }
    }
}
