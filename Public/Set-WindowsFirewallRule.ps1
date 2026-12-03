function Set-WindowsFirewallRule {
    <#
    .SYNOPSIS
        Configures Windows firewall rules based on the specified rule files
    .DESCRIPTION
        Applies the desired firewall rules from one or more JSON rule files. Creates missing rules,
        updates rules that have drifted, and disables rules that are not in the expected set.
        Dynamic keyword addresses referenced by the rules are created, and ones no longer referenced are
        removed. Use -Additive to only apply the specified rules, leaving all other rules and dynamic
        keyword addresses untouched. Use -Test to preview changes without applying them.
    .EXAMPLE
        Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json'
        Apply rules from a single JSON file
    .EXAMPLE
        Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json','C:\Rules\AppRules.json'
        Apply rules from multiple JSON files
    .EXAMPLE
        $ruleSplat = @{
            RuleFile                  = 'C:\Rules\BaselineRules.json', 'C:\Rules\DynamicRules.json'
            DynamicKeywordAddressFile = 'C:\Rules\DynamicKeywordAddresses.json'
        }
        Set-WindowsFirewallRule @ruleSplat
        Apply rules that reference dynamic keyword addresses by name
    .EXAMPLE
        Set-WindowsFirewallRule -RuleFile 'C:\Rules\AppRules.json' -Additive
        Apply rules from AppRules.json without disabling any other rules
    .EXAMPLE
        Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json' -Test
        Preview what changes would be made without applying them
    #>
    [CmdletBinding()]
    param (
        # Path(s) to JSON rule file(s) to apply. Ex. @('C:\Rules\BaselineRules.json','C:\Rules\AppRules.json')
        [Parameter(Mandatory)]
        [string[]]
        $RuleFile,

        # Path(s) to JSON file(s) of dynamic keyword address definitions, each with a Name, Id and Keyword.
        # Rules reference these by Name in their RemoteKeywordAddress property
        [string[]]
        $DynamicKeywordAddressFile,

        # Only apply the specified rules, leaving all other rules and dynamic keyword addresses untouched
        [switch]
        $Additive,

        # If specified, evaluate rules and report what changes would be made without applying them
        [switch]
        $Test
    )

    $ErrorActionPreference = 'Stop'

    if (-not (Test-Administrator)) {
        throw 'This function must be run as Administrator'
    }

    # Validate that all rule files exist before proceeding
    $missingFiles = @(@($RuleFile) + @($DynamicKeywordAddressFile) | where {
        $_ -and -not (Test-Path -Path $_ -PathType Leaf)
    })
    if ($missingFiles.Count -gt 0) {
        throw "The following rule file(s) were not found: $($missingFiles -join ', ')"
    }

    # Collects all results produced during the run
    $results = [System.Collections.Generic.List[pscustomobject]]::new()

    # Parse rules from the provided JSON files
    $definitionSplat = @{
        RuleFile                  = $RuleFile
        DynamicKeywordAddressFile = $DynamicKeywordAddressFile
    }
    $expectedRules = @(Get-FirewallRuleDefinition @definitionSplat)

    # Fetch all current rules in bulk, which is much faster than querying each rule individually
    $allCurrentRules = @(Get-WindowsFirewallRule)
    $allCurrentRulesByName = @{}
    $allCurrentRules | foreach {$allCurrentRulesByName[$_.Name] = $_}
    $allEnabledRules = @($allCurrentRules | where Enabled -eq 'True')

    # Dynamic keyword addresses are not supported on older OS versions (e.g. Windows Server 2019)
    $dynamicKeywordsSupported = Test-DynamicKeywordAddressSupport
    $allDKAs = if ($dynamicKeywordsSupported) {@(Get-WindowsFirewallDynamicKeywordAddress)} else {@()}
    $allDKAsById = @{}
    $allDKAs | foreach {$allDKAsById[$_.Id.Guid] = $_}

    # Dynamic keyword addresses of temporary rules that could not be processed, which must not be pruned
    $retainedDKAIds = [System.Collections.Generic.List[guid]]::new()

    if (-not $Additive) {
        # Handle temporary rules - keep unexpired ones, remove expired ones
        $now = Get-Date
        $tempRules = @(Get-NetFirewallRule -Group 'TemporaryRules' -ErrorAction SilentlyContinue)
        $unexpiredTempRules = [System.Collections.Generic.List[WindowsFirewallRule]]::new()
        foreach ($tempRule in $tempRules) {
            try {
                $expiry = Get-WindowsFirewallRuleExpiration -Name $tempRule.Name
                if ($expiry -gt $now) {
                    $unexpiredTempRules.Add([WindowsFirewallRule]($allCurrentRulesByName[$tempRule.Name]))
                }
                else {
                    Remove-FirewallRule -Name $tempRule.Name -Test:$Test -ResultList $results
                }
            }
            catch {
                # Report the rule and leave it as it is, rather than stopping the run. Temporary rules are never
                # disabled, and its dynamic keyword addresses are kept out of the pruning pass below
                $allCurrentRulesByName[$tempRule.Name].RemoteDynamicKeywordAddresses | where {$_.Id} | foreach {
                    $retainedDKAIds.Add([guid]$_.Id)
                }
                $errorResultSplat = @{
                    ItemName     = $tempRule.Name
                    Action       = 'Error'
                    ErrorMessage = "Unable to process temporary rule: $_"
                    ResultList   = $results
                }
                New-FirewallConfigResult @errorResultSplat
            }
        }
        $expectedRules = @($expectedRules) + @($unexpiredTempRules)
    }

    # Dynamic keyword addresses must exist before the rules that reference them are created
    # Get-FirewallRuleDefinition already leaves out rules needing them when they are not supported
    $expectedDKAs = if ($dynamicKeywordsSupported) {
        @($expectedRules.RemoteDynamicKeywordAddresses | where {$null -ne $_.Id} | sort Id -Unique)
    }
    else {
        @()
    }
    $expectedDKAs | foreach {
        $setDKASplat = @{
            ExpectedDynamicKeywordAddress = $_
            CurrentDynamicKeywordAddress  = $allDKAsById[$_.Id.Guid]
            Test                          = $Test
            ResultList                    = $results
        }
        Set-FirewallDynamicKeywordAddress @setDKASplat
    }

    foreach ($expectedRule in $expectedRules) {
        # A failure is reported against the rule it happened for, and the remaining rules are still applied
        try {
            $setRuleSplat = @{
                Vector      = $expectedRule.ToVectorString()
                CurrentRule = $allCurrentRulesByName[$expectedRule.Name]
                Test        = $Test
                ResultList  = $results
            }
            if ($expectedRule -is [SecureFirewallRule]) {
                $setRuleSplat['ExpectedRuleDefSecure'] = $expectedRule
            }
            else {
                $setRuleSplat['ExpectedRuleDef'] = $expectedRule
            }
            Set-FirewallRule @setRuleSplat
        }
        catch {
            $errorResultSplat = @{
                ItemName     = $expectedRule.Name
                Action       = 'Error'
                ErrorMessage = "$_"
                ResultList   = $results
            }
            New-FirewallConfigResult @errorResultSplat
        }
    }

    if (-not $Additive) {
        $rulesToDisable = $allEnabledRules | where {
            ($_.Name -notin $expectedRules.Name) -and ($_.Group -ne 'TemporaryRules')
        }

        $allInboundRules = @($allEnabledRules | where Direction -eq 'Inbound')
        $allOutboundRules = @($allEnabledRules | where Direction -eq 'Outbound')
        $rulesToDisable | foreach {
            $disableRuleSplat = @{
                InstanceId       = $_.InstanceID
                AllInboundRules  = $allInboundRules
                AllOutboundRules = $allOutboundRules
                Test             = $Test
                ResultList       = $results
            }
            Disable-FirewallRule @disableRuleSplat
        }

        $allDKAs | where {$_.Id -notin $expectedDKAs.Id -and $_.Id -notin $retainedDKAIds} | foreach {
            Remove-FirewallDynamicKeywordAddress -Id $_.Id -Keyword $_.Keyword -Test:$Test -ResultList $results
        }
    }

    # Display the formatted summary to the console
    Write-FirewallConfigResults -Results $results -Title 'Firewall Rules' -TestMode:$Test
}
