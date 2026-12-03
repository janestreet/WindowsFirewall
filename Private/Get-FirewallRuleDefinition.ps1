function Get-FirewallRuleDefinition {
    <#
    .SYNOPSIS
        Builds firewall rule objects from JSON rule files
    .DESCRIPTION
        Parses one or more JSON rule files into WindowsFirewallRule (or SecureFirewallRule, for files whose
        name contains '-Secure') objects. Rules can name dynamic keyword addresses in a RemoteKeywordAddress
        property; these names are resolved against the definitions in the dynamic keyword address files.
        Rules whose Application is missing are skipped when their WhenMissing is Skip, and rules that reference
        dynamic keyword addresses are skipped with a warning on OS versions that do not support them. A rule
        naming a dynamic keyword address that is not defined, or an invalid rule in a -Secure file, fails the
        whole rule file
    .EXAMPLE
        Get-FirewallRuleDefinition -RuleFile '.\AppRules.json' -DynamicKeywordAddressFile '.\DKAs.json'

        Returns the rules from AppRules.json, resolving dynamic keyword address names from DKAs.json
    #>
    [CmdletBinding()]
    param (
        # Path(s) to JSON rule file(s)
        [Parameter(Mandatory)]
        [string[]]
        $RuleFile,

        # Path(s) to JSON file(s) of dynamic keyword address definitions, each with a Name, Id and Keyword
        [string[]]
        $DynamicKeywordAddressFile
    )

    $ErrorActionPreference = 'Stop'

    $dynamicKeywordAddresses = @{}
    foreach ($file in $DynamicKeywordAddressFile) {
        try {
            $definitions = Get-Content -Path $file -Raw | ConvertFrom-Json
        }
        catch {
            throw "Unable to parse dynamic keyword address file '${file}': $_"
        }
        foreach ($definition in $definitions) {
            if ($dynamicKeywordAddresses.ContainsKey($definition.Name)) {
                throw "Dynamic keyword address $($definition.Name) is defined more than once"
            }
            $dynamicKeywordAddresses[$definition.Name] = $definition
        }
    }

    # Rules referencing dynamic keyword addresses cannot be created on OS versions without them (e.g. Windows
    # Server 2019), so they are left out
    $dynamicKeywordsSupported = Test-DynamicKeywordAddressSupport
    $rulesRequiringDKAs = [System.Collections.Generic.List[string]]::new()

    $rules = foreach ($file in $RuleFile) {
        try {
            $ruleObject = Get-Content -Path $file -Raw | ConvertFrom-Json
            $fileName = [System.IO.Path]::GetFileNameWithoutExtension($file)
            $ruleType = if ($fileName -match '-Secure') {[SecureFirewallRule]} else {[WindowsFirewallRule]}

            foreach ($rule in $ruleObject) {
                # An unknown name is a configuration error, such as a missing or wrong
                # -DynamicKeywordAddressFile, so it fails the whole file. Dropping just the rule would
                # disable it on the host
                $resolvedDKAs = foreach ($keyword in $rule.RemoteKeywordAddress) {
                    if (-not $dynamicKeywordAddresses.ContainsKey($keyword)) {
                        throw "$($rule.Name) references unknown dynamic keyword address $keyword"
                    }
                    [DynamicKeywordAddress]$dynamicKeywordAddresses[$keyword]
                }
                if ($rule.RemoteKeywordAddress -and -not $dynamicKeywordsSupported) {
                    $rulesRequiringDKAs.Add($rule.Name)
                    continue
                }

                try {
                    $ruleDefinition = if ($rule.RemoteKeywordAddress) {
                        $rule | select *, @{n = 'RemoteDynamicKeywordAddresses'; e = {$resolvedDKAs}}
                    }
                    else {
                        $rule
                    }
                    $ruleType::new($ruleDefinition)
                }
                catch {
                    # The class constructor's exception is wrapped by ::new, so find the original one
                    $applicationException = $_.Exception
                    while ($applicationException.InnerException) {
                        if (
                            $applicationException -is [WindowsFirewallMissingApplicationException] -or
                            $applicationException -is [WindowsFirewallApplicationConfigException]
                        ) {
                            break
                        }
                        $applicationException = $applicationException.InnerException
                    }

                    if ($applicationException -is [WindowsFirewallMissingApplicationException]) {
                        if ($applicationException.WhenMissing -eq [WindowsFirewallWhenMissing]::Skip) {
                            Write-Verbose -Message ("Skipping firewall rule $($applicationException.RuleName) " +
                                "because application is missing: $($applicationException.Message)")
                        }
                        else {
                            throw "Rule $($rule.Name): $($applicationException.Message)"
                        }
                    }
                    elseif ($applicationException -is [WindowsFirewallApplicationConfigException] -or
                            $ruleType -eq [SecureFirewallRule]) {
                        # An invalid secure rule fails the file, as dropping it would disable it on the host
                        throw "Rule $($rule.Name): $($applicationException.Message)"
                    }
                    else {
                        Write-Warning -Message "Unable to create rule object from ${file}: $($_)"
                    }
                }
            }
        }
        catch {
            throw "Unable to parse rule file '${file}': $_"
        }
    }

    if ($rulesRequiringDKAs.Count) {
        Write-Warning -Message ('Dynamic keyword addresses are not supported on this OS version, skipping ' +
            "rule(s) that require them: $($rulesRequiringDKAs -join ', ')")
    }

    # Check for duplicate rule names across all provided files
    $duplicateNames = $rules | group -Property Name | where Count -gt 1
    if ($duplicateNames) {
        throw "Found rules with the same name across rule files. RuleNames: $($duplicateNames.Name -join ', ')"
    }
    $rules
}
