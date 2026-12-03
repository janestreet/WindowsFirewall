function ConvertTo-WindowsFirewallPackageSid {
    <#
    .SYNOPSIS
        Converts a package family name to the package (AppContainer) SID used by firewall rules
    .DESCRIPTION
        New-NetFirewallRule -Package and Get-NetFirewallApplicationFilter identify a packaged app by its
        AppContainer SID (S-1-15-2-...), which Windows derives from the package family name. A value that is
        already a package SID is returned unchanged
    .EXAMPLE
        ConvertTo-WindowsFirewallPackageSid -PackageFamilyName 'Microsoft.WindowsCalculator_8wekyb3d8bbwe'

        Returns the package SID of the Windows Calculator package
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param (
        # Package family name, like Microsoft.WindowsCalculator_8wekyb3d8bbwe, or a package SID
        [Parameter(Mandatory, ValueFromPipeline)]
        [ValidateNotNullOrEmpty()]
        [string]
        $PackageFamilyName
    )

    begin {
        if (-not ('WindowsFirewall.AppContainerNative' -as [type])) {
            $nativeMethods = @'
[DllImport("userenv.dll", CharSet = CharSet.Unicode)]
public static extern int DeriveAppContainerSidFromAppContainerName(
    string pszAppContainerName, out IntPtr ppsidAppContainerSid);

[DllImport("advapi32.dll")]
public static extern IntPtr FreeSid(IntPtr pSid);
'@
            Add-Type -Namespace 'WindowsFirewall' -Name 'AppContainerNative' -MemberDefinition $nativeMethods
        }
    }

    process {
        if ($PackageFamilyName -match '^S-1-15-2-') {
            $PackageFamilyName
            return
        }

        $sidPointer = [IntPtr]::Zero
        $result = [WindowsFirewall.AppContainerNative]::DeriveAppContainerSidFromAppContainerName(
            $PackageFamilyName, [ref]$sidPointer)
        if ($result -ne 0) {
            throw ("Unable to derive the package SID for $PackageFamilyName (HRESULT 0x{0:X8})" -f $result)
        }

        try {
            [System.Security.Principal.SecurityIdentifier]::new($sidPointer).Value
        }
        finally {
            [WindowsFirewall.AppContainerNative]::FreeSid($sidPointer) > $null
        }
    }
}
