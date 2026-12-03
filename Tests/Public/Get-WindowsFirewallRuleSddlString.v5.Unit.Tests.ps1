#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)[/\\]Tests\b.*', '$1/$1.psd1'
    $moduleName   = $manifestPath -replace '.*[/\\]|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'Get-WindowsFirewallRuleSddlString' {
        It 'returns Any when no AllowedSamAccountName is provided' {
            $result = Get-WindowsFirewallRuleSddlString
            $result | Should -Be 'Any'
        }

        It 'returns a string beginning with O:LSD: when allowed SIDs are provided' {
            $allowedSid = [System.Security.Principal.SecurityIdentifier]'S-1-5-21-1-2-3-500'
            $result = Get-WindowsFirewallRuleSddlString -AllowedSamAccountName $allowedSid
            $result | Should -BeLike 'O:LSD:*'
        }

        It 'includes an Allow ACE for each allowed SID' {
            $allowedSid = [System.Security.Principal.SecurityIdentifier]'S-1-5-21-1-2-3-500'
            $result = Get-WindowsFirewallRuleSddlString -AllowedSamAccountName $allowedSid
            $result | Should -BeLike '*(A;;CC;;;S-1-5-21-1-2-3-500)*'
        }

        It 'includes a Deny ACE for each denied SID' {
            $allowedSid = [System.Security.Principal.SecurityIdentifier]'S-1-5-21-1-2-3-500'
            $deniedSid  = [System.Security.Principal.SecurityIdentifier]'S-1-5-21-1-2-3-501'
            $result = Get-WindowsFirewallRuleSddlString `
                -AllowedSamAccountName $allowedSid `
                -DeniedSamAccountName  $deniedSid
            $result | Should -BeLike '*(D;;CC;;;S-1-5-21-1-2-3-501)*'
        }

        It 'places Deny ACEs before Allow ACEs' {
            $allowedSid = [System.Security.Principal.SecurityIdentifier]'S-1-5-21-1-2-3-500'
            $deniedSid  = [System.Security.Principal.SecurityIdentifier]'S-1-5-21-1-2-3-501'
            $result = Get-WindowsFirewallRuleSddlString `
                -AllowedSamAccountName $allowedSid `
                -DeniedSamAccountName  $deniedSid
            $denyIndex  = $result.IndexOf('(D;;')
            $allowIndex = $result.IndexOf('(A;;')
            $denyIndex | Should -BeLessThan $allowIndex
        }

        It 'handles multiple allowed SIDs' {
            $sid1 = [System.Security.Principal.SecurityIdentifier]'S-1-5-21-1-2-3-500'
            $sid2 = [System.Security.Principal.SecurityIdentifier]'S-1-5-21-1-2-3-502'
            $result = Get-WindowsFirewallRuleSddlString -AllowedSamAccountName @($sid1, $sid2)
            $result | Should -BeLike '*(A;;CC;;;S-1-5-21-1-2-3-500)*'
            $result | Should -BeLike '*(A;;CC;;;S-1-5-21-1-2-3-502)*'
        }
    }
}
