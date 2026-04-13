function Set-FirewallProfile {
    <#
    .SYNOPSIS
        Configures a single firewall profile against the desired settings
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param (
        # Network profile to configure
        [Parameter(Mandatory)]
        [ValidateSet('Domain', 'Private', 'Public')]
        [string]
        $NetworkProfile,

        # Settings to configure firewall profile with
        [Parameter(Mandatory)]
        [pscustomobject]
        $Settings,

        # If true, report changes without applying them
        [switch]
        $Test,

        # Results collection to append to
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.List[pscustomobject]]
        $ResultList
    )

    $settingsToRetrieve = @('Enabled', 'DefaultInboundAction', 'DefaultOutboundAction',
                            'AllowLocalFirewallRules', 'NotifyOnListen', 'LogBlocked', 'LogAllowed',
                            'LogFileName', 'LogMaxSizeKilobytes')
    $currentSettings = Get-NetFirewallProfile $NetworkProfile -PolicyStore 'ActiveStore' |
                        select $settingsToRetrieve

    $compareParams = @{
        ReferenceObject  = @($currentSettings.PSObject.Properties.GetEnumerator())
        DifferenceObject = @($Settings.PSObject.Properties.GetEnumerator())
        Property         = @('Name', 'Value')
    }

    $policyDiff = compare @compareParams | where SideIndicator -eq '=>' |
        foreach { $hash = @{} } { $hash[$_.Name] = $_.Value } { $hash }

    # Build a changes hashtable for reporting
    $currentProps = @{}
    $currentSettings.PSObject.Properties | foreach { $currentProps[$_.Name] = $_.Value }

    $propertyChanges = @{}
    if ($policyDiff.Count -gt 0) {
        foreach ($key in $policyDiff.Keys) {
            $propertyChanges[$key] = @{
                From = $currentProps[$key]
                To   = $policyDiff[$key]
            }
        }
    }

    if ($policyDiff.Count -gt 0) {
        # We always want to push our settings into the PersistentStore
        $policyDiff.Add('PolicyStore', 'PersistentStore')
        # Show the changes
        $ruleChanges = ($policyDiff.Keys | where { $_ -notin @('Name', 'PolicyStore') } | foreach {
            "$($_):$($policyDiff[$_])"
        }) -join ', '
        Write-Verbose -Message "Updating $NetworkProfile to $ruleChanges"

        if ($Test) {
            $newFirewallConfigSplat = @{
                ItemName          = "Profile: $NetworkProfile"
                Action            = 'Update'
                Changes           = $propertyChanges
                Configured        = $false
                ResultList        = $ResultList
            }
            New-FirewallConfigResult @newFirewallConfigSplat
        }
        elseif ($PSCmdlet.ShouldProcess('Updating firewall profile settings')) {
            try {
                Set-NetFirewallProfile @policyDiff
                $newFirewallConfigSplat = @{
                    ItemName          = "Profile: $NetworkProfile"
                    Action            = 'Update'
                    Changes           = $propertyChanges
                    Configured        = $true
                    ResultList        = $ResultList
                }
                New-FirewallConfigResult @newFirewallConfigSplat
            }
            catch {
                $newFirewallConfigSplat = @{
                    ItemName          = "Profile: $NetworkProfile"
                    Action            = 'Error'
                    ErrorMessage      = $_
                    ResultList        = $ResultList
                }
                New-FirewallConfigResult @newFirewallConfigSplat
            }
        }
    }
    else {
        Write-Verbose -Message "$NetworkProfile settings are already configured"
        $newFirewallConfigSplat = @{
            ItemName          = "Profile: $NetworkProfile"
            Action            = 'NoChange'
            AlreadyConfigured = $true
            Configured        = $true
            ResultList        = $ResultList
        }
        New-FirewallConfigResult @newFirewallConfigSplat
    }
}
