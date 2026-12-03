function Get-WindowsFirewallWfpFilter {
    <#
    .SYNOPSIS
        Gets the current Windows Filtering Platform filters indexed by runtime filter ID
    .DESCRIPTION
        Dumps the current WFP state with netsh to a uniquely named temporary XML file, builds a lookup of
        runtime filter ID to filter details, then removes the temporary file so no trace is left on disk
    .EXAMPLE
        Get-WindowsFirewallWfpFilter
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param ()

    $tempFile = Join-Path ([IO.Path]::GetTempPath()) "wfpstate_$([guid]::NewGuid().Guid).xml"

    try {
        $output = & netsh.exe wfp show state "file=$tempFile"
        if ($LASTEXITCODE -ne 0) {
            throw "Unable to export the WFP state: netsh exited with code $LASTEXITCODE. $output"
        }

        # netsh can leave trailing data after the closing element, so trim anything beyond it before parsing
        $raw = Get-Content $tempFile -Raw -Encoding UTF8
        $end = $raw.IndexOf('</wfpstate>')
        if ($end -eq -1) {
            throw 'The exported WFP state does not contain a closing wfpstate element'
        }
        [xml]$xml = $raw.Substring(0, $end + '</wfpstate>'.Length)

        $filtersById = @{}
        foreach ($layerItem in $xml.wfpstate.layers.item) {
            foreach ($filter in $layerItem.filters.item) {
                if ($null -eq $filter) {
                    continue
                }
                $filterId = [uint64]$filter.filterId
                if (-not $filtersById.ContainsKey("$filterId")) {
                    $filtersById["$filterId"] = [pscustomobject]@{
                        FilterId    = $filterId
                        Name        = [string]$filter.displayData.name
                        Description = [string]$filter.displayData.description
                        Layer       = [string]$filter.layerKey
                    }
                }
            }
        }
        $filtersById
    }
    finally {
        if (Test-Path $tempFile) {
            Remove-Item $tempFile -Force
        }
    }
}
