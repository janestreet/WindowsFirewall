function Test-DynamicKeywordAddressSupport {
    <#
    .SYNOPSIS
        Tests whether the local OS supports Windows firewall dynamic keyword addresses
    .DESCRIPTION
        Dynamic keyword addresses are managed with the *-NetFirewallDynamicKeywordAddress cmdlets, which
        are only available on Windows 10 2004 / Windows Server 2022 and later. Older systems such as
        Windows Server 2019 do not ship these cmdlets, so any dynamic keyword address handling must be
        skipped there.
    .EXAMPLE
        Test-DynamicKeywordAddressSupport

        Returns $true when the OS supports dynamic keyword addresses, otherwise $false
    #>

    [CmdletBinding()]
    [OutputType([bool])]
    param ()

    [bool](Get-Command -Name 'Get-NetFirewallDynamicKeywordAddress' -ErrorAction SilentlyContinue)
}
