function Expand-WindowsFirewallEnvironmentPath {
    <#
    .SYNOPSIS
        Expands PowerShell environment variable tokens in firewall paths.
    #>
    [CmdletBinding()]
    param (
        # Path or paths that may contain $env:NAME or ${env:NAME} tokens
        [Parameter(Mandatory, ValueFromPipeline)]
        [string[]]
        $Path
    )

    process {
        foreach ($currentPath in $Path) {
            $envVariablePattern = '\$\{env:([^}]+)\}|\$env:([A-Za-z_][A-Za-z0-9_]*)'
            [regex]::Replace($currentPath, $envVariablePattern, {
                param (
                    [System.Text.RegularExpressions.Match]
                    $Match
                )

                $envVariableName = if ($Match.Groups[1].Success) {
                    $Match.Groups[1].Value
                }
                else {
                    $Match.Groups[2].Value
                }

                $envVariableValue = [Environment]::GetEnvironmentVariable($envVariableName)
                if (-not $envVariableValue) {
                    throw "Environment variable $envVariableName is not defined"
                }
                $envVariableValue
            }, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        }
    }
}
