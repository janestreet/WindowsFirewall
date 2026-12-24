#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

BeforeDiscovery {
    $manifestPath = $PSScriptRoot -replace '(\w+)[/\\]Tests\b.*', '$1/$1.psd1'
    $moduleName   = $manifestPath -replace '.*[/\\]|\.psd1'
    Get-Module $moduleName | Remove-Module
    Import-Module $manifestPath -Force
}

InModuleScope 'WindowsFirewall' {
    Describe 'Get-DottedDecimalNotation' {
        It 'converts a /24 CIDR to the correct subnet and mask' {
            $result = Get-DottedDecimalNotation -Cidr '192.168.1.0/24'
            $result.Subnet.ToString() | Should -Be '192.168.1.0'
            $result.Mask.ToString()   | Should -Be '255.255.255.0'
            $result.Cidr              | Should -Be '192.168.1.0/24'
        }

        It 'zeroes out host bits to produce the network address' {
            $result = Get-DottedDecimalNotation -Cidr '192.168.1.100/24'
            $result.Subnet.ToString() | Should -Be '192.168.1.0'
        }

        It 'converts a /8 CIDR correctly' {
            $result = Get-DottedDecimalNotation -Cidr '10.5.6.7/8'
            $result.Subnet.ToString() | Should -Be '10.0.0.0'
            $result.Mask.ToString()   | Should -Be '255.0.0.0'
        }

        It 'converts a /0 CIDR to the zero subnet and mask' {
            $result = Get-DottedDecimalNotation -Cidr '192.0.2.7/0'
            $result.Subnet.ToString() | Should -Be '0.0.0.0'
            $result.Mask.ToString()   | Should -Be '0.0.0.0'
            $result.Cidr              | Should -Be '192.0.2.7/0'
        }

        It 'converts a /32 CIDR to the full host mask' {
            $result = Get-DottedDecimalNotation -Cidr '192.168.1.1/32'
            $result.Subnet.ToString() | Should -Be '192.168.1.1'
            $result.Mask.ToString()   | Should -Be '255.255.255.255'
        }

        It 'converts a /16 CIDR correctly' {
            $result = Get-DottedDecimalNotation -Cidr '172.16.0.0/16'
            $result.Subnet.ToString() | Should -Be '172.16.0.0'
            $result.Mask.ToString()   | Should -Be '255.255.0.0'
        }

        It 'throws when the mask exceeds 32' {
            { Get-DottedDecimalNotation -Cidr '192.168.1.0/33' } | Should -Throw
        }

        It 'rejects input that lacks CIDR slash notation' {
            { Get-DottedDecimalNotation -Cidr '192.168.1.0' } | Should -Throw
        }

        It 'accepts pipeline input' {
            $result = '10.0.0.0/8' | Get-DottedDecimalNotation
            $result.Subnet.ToString() | Should -Be '10.0.0.0'
        }
    }
}
