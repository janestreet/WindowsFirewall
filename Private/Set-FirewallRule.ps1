function Set-FirewallRule {
    <#
    .SYNOPSIS
        Evaluates a single firewall rule against its expected state and creates, updates, or recreates it
    #>
    [CmdletBinding(DefaultParameterSetName = 'Firewall', SupportsShouldProcess)]
    param (
        # Windows Firewall Rule Vector String
        [Parameter(Mandatory)]
        [string]
        $Vector,

        # Windows Firewall expected rule definition
        [Parameter(Mandatory, ParameterSetName = 'Firewall')]
        [WindowsFirewallRule]
        $ExpectedRuleDef,

        # Windows Secure Firewall expected rule definition
        [Parameter(Mandatory, ParameterSetName = 'SecureFirewall')]
        [SecureFirewallRule]
        $ExpectedRuleDefSecure,

        # Current state of the rule, as returned by Get-WindowsFirewallRule. When the caller has already
        # fetched all rules in bulk, passing the rule here avoids querying it again
        [AllowNull()]
        [object]
        $CurrentRule,

        # If true, report changes without applying them
        [switch]
        $Test,

        # Results collection to append to
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.List[pscustomobject]]
        $ResultList
    )

    $ruleName = ($Vector -split ':')[0]
    $currentRuleState = if ($PSBoundParameters.ContainsKey('CurrentRule')) {
        $CurrentRule
    }
    else {
        Get-WindowsFirewallRule -Name $ruleName
    }
    if ($PSCmdlet.ParameterSetName -eq 'Firewall') {
        $expectedState = $ExpectedRuleDef
        $currentState = [WindowsFirewallRule]($currentRuleState)
        $ruleType = 'FirewallRule'
    }
    else {
        $expectedState = $ExpectedRuleDefSecure
        $currentState = [SecureFirewallRule]($currentRuleState)
        $ruleType = 'SecureFirewallRule'
    }

    if ($currentState) {
        $hash = @{ Name = $ruleName }
        $propertyChanges = @{}
        $compareParams = @{
            'ReferenceObject'  = @($currentState.PSObject.Properties.GetEnumerator())
            'DifferenceObject' = @($expectedState.PSObject.Properties.GetEnumerator())
            'Property'         = @('Name', 'Value')
        }

        $diffs = compare @compareParams | where SideIndicator -eq '=>'
        $currentProps = @{}
        $currentState.PSObject.Properties | foreach { $currentProps[$_.Name] = $_.Value }

        $diffs | foreach {
            if ($_.Name -eq 'RemoteDynamicKeywordAddresses') {
                # Compared by Id below, since the objects themselves never compare as equal
                return
            }
            if ($_.Name -eq 'DisplayName') {
                $hash['NewDisplayName'] = $_.Value
            }
            else {
                $hash[$_.Name] = $_.Value
            }
            $propertyChanges[$_.Name] = @{
                From = $currentProps[$_.Name]
                To   = $_.Value
            }
        }

        $recreateRule = $false
        if ($currentState.GetDKAVector() -ne $expectedState.GetDKAVector()) {
            $expectedDKAIds = @($expectedState.RemoteDynamicKeywordAddresses | where {$_} |
                foreach {$_.Id.ToString('B')})
            if ($expectedDKAIds) {
                $hash['RemoteDynamicKeywordAddresses'] = $expectedDKAIds
            }
            else {
                # Set-NetFirewallRule is not known to clear every address, so the rule is recreated without them
                $recreateRule = $true
            }
            $propertyChanges['RemoteDynamicKeywordAddresses'] = @{
                From = $currentState.GetDKAVector()
                To   = $expectedState.GetDKAVector()
            }
        }

        $ruleUpdates = if ($hash.Count -gt 1 -or $recreateRule) {$hash}
    }

    if (-not ($currentState -and -not $ruleUpdates)) {
        if ($ruleUpdates -and ($ruleUpdates.ContainsKey('Group') -or $recreateRule)) {
            if ($Test) {
                $newFirewallConfigSplat = @{
                    ItemName          = $ruleName
                    Action            = 'Recreate'
                    Changes           = $propertyChanges
                    Configured        = $false
                    ResultList        = $ResultList
                }
                New-FirewallConfigResult @newFirewallConfigSplat
            }
            elseif ($PSCmdlet.ShouldProcess($ruleName, 'Recreate firewall rule')) {
                try {
                    Remove-NetFirewallRule -Name $ruleUpdates.Name
                    $newRuleSplat = @{
                        $ruleType = $expectedState
                    }
                    New-WindowsFirewallRule @newRuleSplat
                    $newFirewallConfigSplat = @{
                        ItemName          = $ruleName
                        Action            = 'Recreate'
                        Changes           = $propertyChanges
                        Configured        = $true
                        ResultList        = $ResultList
                    }
                    New-FirewallConfigResult @newFirewallConfigSplat
                }
                catch {
                    $newFirewallConfigSplat = @{
                        ItemName          = $ruleName
                        Action            = 'Error'
                        ErrorMessage      = $_
                        ResultList        = $ResultList
                    }
                    New-FirewallConfigResult @newFirewallConfigSplat
                }
            }
        }
        elseif ($ruleUpdates) {
            if ($Test) {
                $newFirewallConfigSplat = @{
                    ItemName          = $ruleName
                    Action            = 'Update'
                    Changes           = $propertyChanges
                    Configured        = $false
                    ResultList        = $ResultList
                }
                New-FirewallConfigResult @newFirewallConfigSplat
            }
            elseif ($PSCmdlet.ShouldProcess($ruleName, 'Update existing firewall rule')) {
                try {
                    Set-NetFirewallRule @ruleUpdates
                    $newFirewallConfigSplat = @{
                        ItemName          = $ruleName
                        Action            = 'Update'
                        Changes           = $propertyChanges
                        Configured        = $true
                        ResultList        = $ResultList
                    }
                    New-FirewallConfigResult @newFirewallConfigSplat
                }
                catch {
                    $newFirewallConfigSplat = @{
                        ItemName          = $ruleName
                        Action            = 'Error'
                        ErrorMessage      = $_
                        ResultList        = $ResultList
                    }
                    New-FirewallConfigResult @newFirewallConfigSplat
                }
            }
        }
        else {
            if ($Test) {
                $newFirewallConfigSplat = @{
                    ItemName          = $ruleName
                    Action            = 'Create'
                    Configured        = $false
                    ResultList        = $ResultList
                }
                New-FirewallConfigResult @newFirewallConfigSplat
            }
            elseif ($PSCmdlet.ShouldProcess($ruleName, 'Add new firewall rule')) {
                try {
                    $newRuleSplat = @{
                        $ruleType = $expectedState
                    }
                    New-WindowsFirewallRule @newRuleSplat
                    $newFirewallConfigSplat = @{
                        ItemName          = $ruleName
                        Action            = 'Create'
                        Configured        = $true
                        ResultList        = $ResultList
                    }
                    New-FirewallConfigResult @newFirewallConfigSplat
                }
                catch {
                    $newFirewallConfigSplat = @{
                        ItemName          = $ruleName
                        Action            = 'Error'
                        ErrorMessage      = $_
                        ResultList        = $ResultList
                    }
                    New-FirewallConfigResult @newFirewallConfigSplat
                }
            }
        }
    }
    else {
        $newFirewallConfigSplat = @{
            ItemName          = $ruleName
            Action            = 'NoChange'
            AlreadyConfigured = $true
            Configured        = $true
            ResultList        = $ResultList
        }
        New-FirewallConfigResult @newFirewallConfigSplat
    }
}
