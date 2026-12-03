function New-WindowsFirewallDynamicKeywordAddress {
    <#
    .SYNOPSIS
        Creates a dynamic keyword address to be used with a Windows firewall rule
    .DESCRIPTION
        The dynamic keyword address specified will be created on the system this cmdlet is executed on, with
        AutoResolve enabled so Windows resolves the keyword to addresses as DNS lookups for it are made
    .EXAMPLE
        New-WindowsFirewallDynamicKeywordAddress -DynamicKeywordAddress @{
            Id      = (New-Guid).Guid
            Keyword = '*.example.com'
        }

        Create a dynamic keyword address for *.example.com
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param (
        # Dynamic keyword address(es) to add
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [DynamicKeywordAddress[]]
        $DynamicKeywordAddress
    )

    begin {
        $ErrorActionPreference = 'Stop'
    }

    process {
        foreach ($address in $DynamicKeywordAddress) {
            # The NetSecurity cmdlets don't see this module's ErrorActionPreference, so failures are made
            # terminating explicitly rather than reported as created
            $dynamicKeywordSplat = @{
                AutoResolve = $true
                ErrorAction = 'Stop'
            }
            $keywordExistsSplat = @{
                Id          = $address.Id.ToString('B')
                ErrorAction = 'SilentlyContinue'
            }
            $keywordExists = Get-NetFirewallDynamicKeywordAddress @keywordExistsSplat

            if (-not $keywordExists -and
                ($PSCmdlet.ShouldProcess($address.Id, 'Create new dynamic keyword address'))) {
                $address.PSObject.Properties | where {$_.MemberType -eq 'Property'} |
                    foreach {
                        if ($_.Name -eq 'Id') {
                            # The native cmdlet expects the Id in registry format, e.g. {xxxxxxxx-...}
                            $dynamicKeywordSplat[$_.Name] = $_.Value.ToString('B')
                        }
                        elseif ($_.Value) {
                            $dynamicKeywordSplat[$_.Name] = $_.Value
                        }
                    }
                New-NetFirewallDynamicKeywordAddress @dynamicKeywordSplat
            }
            elseif ($keywordExists) {
                Write-Warning -Message "Dynamic keyword address $($address.Id) already exists."
            }
        }
    }
}
