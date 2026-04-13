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
    if ($PSCmdlet.ParameterSetName -eq 'Firewall') {
        $expectedState = $ExpectedRuleDef
        $currentState = [WindowsFirewallRule](Get-WindowsFirewallRule -Name $ruleName)
        $ruleType = 'FirewallRule'
    }
    else {
        $expectedState = $ExpectedRuleDefSecure
        $currentState = [SecureFirewallRule](Get-WindowsFirewallRule -Name $ruleName)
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
        $ruleUpdates = if ($hash.Count -gt 1) { $hash }
    }

    if (-not ($currentState -and -not $ruleUpdates)) {
        if ($ruleUpdates -and $ruleUpdates.ContainsKey('Group')) {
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
            elseif ($PSCmdlet.ShouldProcess($ruleName, 'Recreate firewall rule with new group')) {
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
