function Disable-FirewallRule {
    <#
    .SYNOPSIS
        Disables a single firewall rule by InstanceId
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param (
        # Unique ID of the rule
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)]
        [string]
        $InstanceId,

        # All currently enabled inbound rules (passed from caller to avoid repeated queries)
        [Parameter(Mandatory)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]]
        $AllInboundRules,

        # All currently enabled outbound rules (passed from caller to avoid repeated queries)
        [Parameter(Mandatory)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]]
        $AllOutboundRules,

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
        $matchingRule = @($AllInboundRules) + @($AllOutboundRules) | where InstanceId -eq $InstanceId
        $ruleEnabled = $matchingRule.Enabled
        $displayName = if ($matchingRule.Name) { $matchingRule.Name } else { $InstanceId }

        if ($ruleEnabled -eq 'False') {
            $newFirewallConfigSplat = @{
                ItemName          = $displayName
                Action            = 'NoChange'
                AlreadyConfigured = $true
                Configured        = $true
                ResultList        = $ResultList
            }
            New-FirewallConfigResult @newFirewallConfigSplat
        }
        elseif ($Test) {
            $newFirewallConfigSplat = @{
                ItemName          = $displayName
                Action            = 'Disable'
                Configured        = $false
                ResultList        = $ResultList
            }
            New-FirewallConfigResult @newFirewallConfigSplat
        }
        elseif ($PSCmdlet.ShouldProcess($InstanceId, 'Disable firewall rule')) {
            try {
                $newFirewallConfigSplat = @{
                    ItemName          = $displayName
                    Action            = 'Disable'
                    Configured        = $true
                    ResultList        = $ResultList
                }
                Disable-NetFirewallRule -ID $InstanceId -ErrorAction 'Continue'
                New-FirewallConfigResult @newFirewallConfigSplat
            }
            catch {
                $newFirewallConfigSplat = @{
                    ItemName          = $displayName
                    Action            = 'Error'
                    ErrorMessage      = $_
                    ResultList        = $ResultList
                }
                New-FirewallConfigResult @newFirewallConfigSplat
            }
        }
    }
}
