function Set-WindowsFirewallProfile {
    <#
    .SYNOPSIS
        Configures a Windows firewall profile (Domain, Public, or Private)
    .DESCRIPTION
        Ensures the Windows Firewall service is running and configured with the specified
        profile settings. Use -Test to preview changes without applying them.
    .EXAMPLE
        Set-WindowsFirewallProfile -NetworkProfile 'Domain' -DefaultInboundAction Allow
        Sets default inbound firewall action to Allow for the Domain profile
    .EXAMPLE
        Set-WindowsFirewallProfile -NetworkProfile 'Domain' -Test
        Preview what changes would be made without applying them
    #>
    [CmdletBinding()]
    param (
        # Network profile to configure
        [Parameter(Mandatory)]
        [ValidateSet('Domain', 'Public', 'Private')]
        [string]
        $NetworkProfile,

        # Default inbound action to set
        [ValidateSet('Allow', 'Block')]
        [string]
        $DefaultInboundAction = 'Block',

        # Default outbound action to set
        [ValidateSet('Allow', 'Block')]
        [string]
        $DefaultOutboundAction = 'Allow',

        # If specified, evaluate settings and report what changes would be made without applying them
        [switch]
        $Test
    )

    # Collects all results produced during the run
    $results = [System.Collections.Generic.List[pscustomobject]]::new()

    Set-FirewallService -ServiceName mpssvc -StartupType Automatic -Test:$Test -ResultList $results

    $firewallSettings = [pscustomobject]@{
        Enabled                 = $true
        DefaultInboundAction    = $DefaultInboundAction
        DefaultOutboundAction   = $DefaultOutboundAction
        AllowLocalFirewallRules = $true
        NotifyOnListen          = 'False'
        LogBlocked              = 'True'
        LogAllowed              = 'True'
        LogFileName             = '%systemroot%\system32\LogFiles\Firewall\pfirewall.log'
        LogMaxSizeKilobytes     = 8192
    }

    $setFirewallSplat = @{
        NetworkProfile  = $NetworkProfile
        Settings        = $firewallSettings
        Test            = $Test
        ResultList      = $results
    }
    Set-FirewallProfile @setFirewallSplat

    # Display the formatted summary to the console
    Write-FirewallConfigResults -Results $results -Title 'Firewall Profile' -TestMode:$Test
}
