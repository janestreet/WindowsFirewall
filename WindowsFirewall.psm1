# Import Required Classes and Modules
. (Join-Path $PSScriptRoot 'Classes.ps1')

# Audit policy subcategories that log the traffic Windows Filtering Platform allows and blocks
$script:filteringPlatformAuditSubcategories = @('Filtering Platform Connection', 'Filtering Platform Packet Drop')

#region FunctionImport
$paths = "$PSScriptRoot\Public","$PSScriptRoot\Private"
Get-ChildItem $paths -Recurse -Filter '*.ps1' -ErrorAction 'SilentlyContinue' | foreach {. $PSItem.FullName}
#endregion FunctionImport

#region AutoCompleters
function WindowsFirewallRuleGroup_ArgumentCompletion {
    [CmdletBinding()]
    param (
        # The command name we're in the context of
        [string]
        $CommandName,

        # The parameter name we're trying to autocomplete
        [string]
        $ParameterName,

        # The test we've been passed so far to complete on
        [string]
        $WordToComplete,

        # The command abstract syntax tree
        [System.Management.Automation.Language.CommandAst]
        $CommandAst,

        # The unfinished parameter set on the current command
        [hashtable]
        $FakeBoundParameter
    )

    $ruleGroups = if ($FakeBoundParameter['Type'] -eq 'ConnectionSecurity') {
        Get-NetIPsecRule | select -ExpandProperty DisplayGroup -Unique
    }
    else {
        Get-NetFirewallRule | select -ExpandProperty DisplayGroup -Unique
    }

    # Match against the word to complete
    $ruleGroups | where { $_ -like "*$WordToComplete*" } | foreach {
        # Pass the autocompletion results back
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
}

# Splatting for registering autocompletion
$windowsFirewallRuleGroupCompleterParams = @{
    CommandName   = 'Get-WindowsFirewallRule'
    ParameterName = 'Group'
    ScriptBlock   = ${function:WindowsFirewallRuleGroup_ArgumentCompletion}
}

# Register the autocompleter
Register-ArgumentCompleter @windowsFirewallRuleGroupCompleterParams

#endregion AutoCompleters