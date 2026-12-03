function Test-Administrator {
    <#
    .SYNOPSIS
        Returns $true if the current user is a member of the local Administrators group
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param ()

    $runningUserGroups = ([System.Security.Principal.WindowsIdentity]::GetCurrent().Groups).Value
    $runningUserGroups -contains 'S-1-5-32-544'
}
