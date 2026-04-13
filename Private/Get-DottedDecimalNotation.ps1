function Get-DottedDecimalNotation {
    <#
    .SYNOPSIS
        Helper Function to support CIDR subnets for better readability
    #>
    [CmdletBinding()]
    param (
        # CIDR
        [Parameter(Mandatory, ValueFromPipeline)]
        [ValidatePattern('^(\d+\.){3}\d+\/\d+$')]
        [string]
        $Cidr
    )

    process {
        $ip, $maskBits = $Cidr.split('/')
        if (-not ($maskBits -in 0..32)) {
            throw "Mask $maskBits in supplied CIDR notataion $Cidr was out of the 0..32 range."
        }

        $result = [pscustomobject]@{
            # Will calculate later because we need to have the mask for this
            Subnet = [ipaddress]0

            # NOTE: ipaddress class operates on int64 (even though IPs are int32) so we use [int64]::MaxValue
            #
            # Shift [int64]::MaxValue (which is all 1s in binary) left by (64 - $maskBits) bits which zeroes out
            # rightmost bits and leaves the required number of 1s on the left. HostToNetworkOrder orders the bits
            # bits in the correct way for [ipaddress] to correctly parse
            Mask   = [ipaddress]::new( [ipaddress]::HostToNetworkOrder([int64]::MaxValue -shl (64 - $maskBits)) )
            Cidr   = $Cidr
        }
        # The IP address provided in the CIDR does not necessarily fall on start IP of the network. Zeroing out
        # host bits gets the network address
        $result.Subnet.Address = ([ipaddress]$ip).Address -band $result.Mask.Address
        $result
    }
}