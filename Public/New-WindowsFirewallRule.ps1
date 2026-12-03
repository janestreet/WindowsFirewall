function New-WindowsFirewallRule {
    <#
        .SYNOPSIS
        Create a firewall or connection security rule on the local system
        .DESCRIPTION
        The firewall or connection security rule specified will be created on the system this cmdlet is executed
        on. Throws if a firewall rule references dynamic keyword addresses that have not been created yet
        .EXAMPLE
        New-WindowsFirewallRule -FirewallRule $myRuleToApply
        This will create a firewall rule definition with the values provided. It will then apply this rule to the
        machine the cmdlets are execute on.
        .EXAMPLE
        New-WindowsFirewallRule -ConnectionSecurityRule $myRuleToApply
        This will create a connection security rule definition with the values provided. It will then apply this
        rule to the machine the cmdlets are execute on.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium', DefaultParameterSetName = 'FirewallRule')]
    param (
        # A firewall rule defined in the form of a WindowsFirewallRule object.
        [Parameter(ValueFromPipeline, ParameterSetName = 'FirewallRule')]
        [WindowsFirewallRule[]]
        $FirewallRule,

        # A connection security rule in the form of a ConnectionSecurityRule object.
        [Parameter(ValueFromPipeline, ParameterSetName = 'ConnectionSecurityRule')]
        [ConnectionSecurityRule[]]
        $ConnectionSecurityRule,

        # A secure firewall rule in the form of a SecureFirewallRule object.
        [Parameter(ValueFromPipeline, ParameterSetName = 'SecureFirewallRule')]
        [SecureFirewallRule[]]
        $SecureFirewallRule
    )

    begin {
        $ErrorActionPreference = 'Stop'
        $dynamicKeywordsSupported = Test-DynamicKeywordAddressSupport
    }

    process {
        $rulesToCreate = if ($PSCmdlet.ParameterSetName -eq 'FirewallRule') {
            $FirewallRule
        }
        elseif ($PSCmdlet.ParameterSetName -eq 'ConnectionSecurityRule') {
            $ConnectionSecurityRule
        }
        else {
            $SecureFirewallRule
        }

        foreach ($rule in $rulesToCreate) {
            $newRuleSplat = @{}
            $ruleExists = Get-WindowsFirewallRule -Name $rule.Name -ErrorAction SilentlyContinue
            # Check type of rule and use netipsec

            if (-not $ruleExists) {
                if ($rule.RemoteDynamicKeywordAddresses -and -not $dynamicKeywordsSupported) {
                    Write-Warning -Message ("Cannot create $($rule.Name) since dynamic keyword addresses " +
                        'are not supported on this OS version')
                    continue
                }
                $rule.PSObject.Properties | where {$_.MemberType -eq 'Property'} | foreach {
                    if ($_.Value -and $_.Name -eq 'Protocol') {
                        $newRuleSplat[$_.Name] = [int]($_.Value)
                    }
                    elseif ($_.Value -and $_.Name -eq 'RemoteDynamicKeywordAddresses') {
                        $formattedIds = @($_.Value | foreach {$_.Id.ToString('B')})
                        $missingDKAs = @($formattedIds | where {
                            -not (Get-NetFirewallDynamicKeywordAddress -Id $_ -ErrorAction SilentlyContinue)
                        })
                        if ($missingDKAs) {
                            throw ("Cannot create $($rule.Name) since dynamic keyword address(es) " +
                                "$($missingDKAs -join ',') have not been created")
                        }
                        $newRuleSplat['RemoteDynamicKeywordAddresses'] = $formattedIds
                    }
                    elseif ($_.Value) {
                        $newRuleSplat[$_.Name] = $_.Value
                    }
                }
                if ($PSCmdlet.ParameterSetName -in @('FirewallRule', 'SecureFirewallRule') -and
                    ($PSCmdlet.ShouldProcess($rule.Name, 'Create new firewall rule'))) {
                    New-NetFirewallRule @newRuleSplat
                }
                elseif ($PSCmdlet.ParameterSetName -eq 'ConnectionSecurityRule' -and
                        ($PSCmdlet.ShouldProcess($rule.Name, 'Create new connection security rule'))) {
                    New-NetIPsecRule @newRuleSplat
                }
            }
            else {
                Write-Warning -Message "Firewall or connection security rule $($rule.Name) already exists."
            }
        }
    }
}
