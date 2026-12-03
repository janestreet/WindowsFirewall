function Remove-FirewallRule {
    <#
    .SYNOPSIS
        Removes a single firewall rule by name
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param (
        # Name of firewall rule to remove
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)]
        [string]
        $Name,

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
        $rule = Get-NetFirewallRule -Name $Name -ErrorAction 'SilentlyContinue'
        if (-not $rule) {
            $newFirewallConfigSplat = @{
                ItemName          = $Name
                Action            = 'NoChange'
                Configured        = $true
                AlreadyConfigured = $true
                ResultList        = $ResultList
            }
            New-FirewallConfigResult @newFirewallConfigSplat
        }
        elseif ($Test) {
            $newFirewallConfigSplat = @{
                ItemName          = $Name
                Action            = 'Remove'
                Configured        = $false
                ResultList        = $ResultList
            }
            New-FirewallConfigResult @newFirewallConfigSplat
        }
        elseif ($PSCmdlet.ShouldProcess($Name, 'Remove firewall rule')) {
            try {
                $newFirewallConfigSplat = @{
                    ItemName          = $Name
                    Action            = 'Remove'
                    Configured        = $true
                    ResultList        = $ResultList
                }
                $rule | Remove-NetFirewallRule
                New-FirewallConfigResult @newFirewallConfigSplat
            }
            catch {
                $newFirewallConfigSplat = @{
                    ItemName          = $Name
                    Action            = 'Error'
                    ErrorMessage      = $_
                    ResultList        = $ResultList
                }
                New-FirewallConfigResult @newFirewallConfigSplat
            }
        }
    }
}
