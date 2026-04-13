function Set-WindowsFirewallRule {
    <#
    .SYNOPSIS
        Configures Windows firewall rules based on the specified rule files
    .DESCRIPTION
        Applies the desired firewall rules from one or more JSON rule files. Creates missing rules,
        updates rules that have drifted, and disables rules that are not in the expected set.
        Use -Test to preview changes without applying them.
    .EXAMPLE
        Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json'
        Apply rules from a single JSON file
    .EXAMPLE
        Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json','C:\Rules\AppRules.json'
        Apply rules from multiple JSON files
    .EXAMPLE
        Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json' -Test
        Preview what changes would be made without applying them
    .EXAMPLE
        Set-WindowsFirewallRule -RuleFile 'C:\Rules\BaselineRules.json' -Test | Where-Object Action -ne 'NoChange'
        Show only rules that would require changes
    #>
    [CmdletBinding()]
    param (
        # Path(s) to JSON rule file(s) to apply. Ex. @('C:\Rules\BaselineRules.json','C:\Rules\AppRules.json')
        [Parameter(Mandatory)]
        [string[]]
        $RuleFile,

        # If specified, evaluate rules and report what changes would be made without applying them
        [switch]
        $Test
    )

    $ErrorActionPreference = 'Stop'

    $runningUserGroups = ([System.Security.Principal.WindowsIdentity]::GetCurrent().groups).value
    if ($runningUserGroups -notcontains 'S-1-5-32-544') {
        throw 'This function must be run as Administrator'
    }

    # Validate that all rule files exist before proceeding
    $missingFiles = @($RuleFile | where { -not (Test-Path -Path $_ -PathType Leaf) })
    if ($missingFiles.Count -gt 0) {
        throw "The following rule file(s) were not found: $($missingFiles -join ', ')"
    }

    # Collects all results produced during the run
    $results = [System.Collections.Generic.List[pscustomobject]]::new()

    # Parse rules from the provided JSON files
    $expectedRules = @(foreach ($file in $RuleFile) {
        try {
            $ruleObject = Get-Content -Path $file -Raw | ConvertFrom-Json
            $fileName = [System.IO.Path]::GetFileNameWithoutExtension($file)

            foreach ($rule in $ruleObject) {
                if ($fileName -match '-Secure') {
                    [SecureFirewallRule]$rule
                }
                else {
                    try {
                        [WindowsFirewallRule]$rule
                    }
                    catch {
                        Write-Warning -Message "Unable to create rule object from ${file}: $($_)"
                    }
                }
            }
        }
        catch {
            throw "Unable to parse rule file '${file}': $_"
        }
    })

    # Check for duplicate rule names across all provided files
    $duplicateNames = $expectedRules | group -Property Name | where Count -gt 1
    if ($duplicateNames) {
        throw "Found rules with the same name across rule files. RuleNames: $($duplicateNames.Name -join ', ')"
    }

    $allInboundRules = Get-NetFirewallRule -Direction Inbound -Enabled True -ErrorAction SilentlyContinue
    $allOutboundRules = Get-NetFirewallRule -Direction Outbound -Enabled True -ErrorAction SilentlyContinue

    # Handle temporary rules - keep unexpired ones, remove expired ones
    $tempRules = Get-NetFirewallRule -Group 'TemporaryRules' -ErrorAction SilentlyContinue |
                    select Name, @{n = 'Expiry'; e = { Get-WindowsFirewallRuleExpiration $_.Name } }
    $tempRules | foreach {
        if ($_.Expiry -gt (Get-Date)) {
            $expectedRules += [WindowsFirewallRule](Get-WindowsFirewallRule -Name $_.Name)
        }
        else {
            Remove-FirewallRule -Name $_.Name -Test:$Test -ResultList $results
        }
    }

    $expectedRules | foreach {
        if ($_ -is [SecureFirewallRule]) {
            $setRuleSplat = @{
                Vector                = $_.ToVectorString()
                ExpectedRuleDefSecure = $_
                Test                  = $Test
                ResultList            = $results
            }
            Set-FirewallRule @setRuleSplat
        }
        else {
            $setRuleSplat = @{
                Vector          = $_.ToVectorString()
                ExpectedRuleDef = $_
                Test            = $Test
                ResultList      = $results
            }
            Set-FirewallRule @setRuleSplat
        }
    }

    $rulesToDisable = (@($allInboundRules) + @($allOutboundRules)) | where {
        ($_.Name -notin $expectedRules.Name) -and ($_.Group -ne 'TemporaryRules')
    }

    $rulesToDisable | foreach {
        $disableRuleSplat = @{
            InstanceId       = $_.InstanceId
            AllInboundRules  = $allInboundRules
            AllOutboundRules = $allOutboundRules
            Test             = $Test
            ResultList       = $results
        }
        Disable-FirewallRule @disableRuleSplat
    }

    # Display the formatted summary to the console
    Write-FirewallConfigResults -Results $results -Title 'Firewall Rules' -TestMode:$Test
}
