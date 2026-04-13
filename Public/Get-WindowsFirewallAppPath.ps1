function Get-WindowsFirewallAppPath {
    <#
    .SYNOPSIS
        Returns application path for specified application
    .DESCRIPTION
        Helper function to grab dynamic path to cope with apps where the path changes on version change
    .EXAMPLE
        Get-WindowsFirewallAppPath -Application Slack.exe -RootDir 'C:\Program Files'
        Returns the application path for slack
    #>
    [CmdletBinding()]
    param (
        # Name of the binary
        [Parameter(Mandatory)]
        [string]
        $Application,

        # Root directory to search
        [ValidateScript({
            if (Test-Path $_ -PathType Container) { $true }
            else { throw "Directory $_ does not exist" }
        })]
        [System.IO.DirectoryInfo]
        $RootDir
    )

    $folderToCheck = if ($RootDir) {
        $RootDir
    }
    else {
        ($env:ProgramFiles, ${env:ProgramFiles(x86)})
    }
    $appExeParams = @{
        Path        = $folderToCheck
        Recurse     = $true
        Depth       = 10
        Filter      = $Application
        ErrorAction = 'SilentlyContinue'
    }
    $appExe = Get-ChildItem @appExeParams
    $appPath = ($appExe | sort CreationTime -Descending | select -First 1).FullName

    if ($appPath) {
        $appPath
    }
    else {
        Write-Warning -Message "$Application not found in $folderToCheck, skipping rule"
    }
}
