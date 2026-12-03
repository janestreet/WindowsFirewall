function Write-FirewallConfigResults {
    <#
    .SYNOPSIS
        Writes a colour-coded summary of firewall configuration results to the console
    .DESCRIPTION
        Shared output formatter used by Set-WindowsFirewallRule and Set-WindowsFirewallProfile
        to display a consistent summary of what was changed (or would be changed in test mode).
    #>
    [CmdletBinding()]
    param (
        # The collection of result objects to display, which is empty when there was nothing to evaluate
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [pscustomobject[]]
        $Results,

        # Title to display in the banner (e.g. 'Firewall Rules' or 'Firewall Profile')
        [Parameter(Mandatory)]
        [string]
        $Title,

        # Whether the run was in test (dry-run) mode
        [switch]
        $TestMode
    )

    $modeLabel = if ($TestMode) { 'TEST MODE (no changes applied)' } else { 'APPLY MODE' }
    $divider = '=' * 80

    Write-Host ''
    Write-Host $divider -ForegroundColor Cyan
    Write-Host "  $Title Results - $modeLabel" -ForegroundColor Cyan
    Write-Host "  Computer: $env:COMPUTERNAME    Time: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    Write-Host $divider -ForegroundColor Cyan
    Write-Host ''

    $grouped = $Results | Group-Object Action

    $noChange = ($grouped | Where-Object Name -eq 'NoChange').Count
    $create   = ($grouped | Where-Object Name -eq 'Create').Count
    $update   = ($grouped | Where-Object Name -eq 'Update').Count
    $recreate = ($grouped | Where-Object Name -eq 'Recreate').Count
    $disable  = ($grouped | Where-Object Name -eq 'Disable').Count
    $remove   = ($grouped | Where-Object Name -eq 'Remove').Count
    $errors   = ($grouped | Where-Object Name -eq 'Error').Count

    if (-not $noChange)  { $noChange = 0 }
    if (-not $create)    { $create = 0 }
    if (-not $update)    { $update = 0 }
    if (-not $recreate)  { $recreate = 0 }
    if (-not $disable)   { $disable = 0 }
    if (-not $remove)    { $remove = 0 }
    if (-not $errors)    { $errors = 0 }

    $actionVerb = if ($TestMode) { 'would be' } else { 'were' }

    Write-Host '  Summary' -ForegroundColor White
    Write-Host "  -------"
    Write-Host "  Total items evaluated : $($Results.Count)"
    Write-Host "  Already configured    : " -NoNewline; Write-Host $noChange -ForegroundColor Green
    if ($create -gt 0 -or $Results.Action -contains 'Create') {
        Write-Host "  Items $actionVerb created  : " -NoNewline; Write-Host $create -ForegroundColor Cyan
    }
    Write-Host "  Items $actionVerb updated  : " -NoNewline; Write-Host $update -ForegroundColor Yellow
    if ($recreate -gt 0 -or $Results.Action -contains 'Recreate') {
        Write-Host "  Items $actionVerb recreated: " -NoNewline; Write-Host $recreate -ForegroundColor Yellow
    }
    if ($disable -gt 0 -or $Results.Action -contains 'Disable') {
        Write-Host "  Items $actionVerb disabled : " -NoNewline; Write-Host $disable -ForegroundColor DarkYellow
    }
    if ($remove -gt 0 -or $Results.Action -contains 'Remove') {
        Write-Host "  Items $actionVerb removed  : " -NoNewline; Write-Host $remove -ForegroundColor DarkYellow
    }
    if ($errors -gt 0) {
        Write-Host "  Errors                : " -NoNewline; Write-Host $errors -ForegroundColor Red
    }
    Write-Host ''

    # Detail section: show only items with changes or errors
    $changedResults = $Results | Where-Object Action -ne 'NoChange'
    if ($changedResults) {
        Write-Host '  Details' -ForegroundColor White
        Write-Host "  -------"
        foreach ($r in $changedResults) {
            $color = switch ($r.Action) {
                'Create'   { 'Cyan' }
                'Update'   { 'Yellow' }
                'Recreate' { 'Yellow' }
                'Disable'  { 'DarkYellow' }
                'Remove'   { 'DarkYellow' }
                'Error'    { 'Red' }
                default    { 'White' }
            }
            $prefix = if ($TestMode) { '[WOULD]' } else { '[DONE] ' }
            Write-Host "  $prefix " -NoNewline -ForegroundColor DarkGray
            Write-Host "$($r.Action.PadRight(10))" -NoNewline -ForegroundColor $color
            Write-Host " $($r.ItemName)" -ForegroundColor White

            if ($r.Changes -and $r.Changes.Count -gt 0) {
                foreach ($prop in $r.Changes.Keys | Sort-Object) {
                    $change = $r.Changes[$prop]
                    Write-Host "             $($prop): " -NoNewline -ForegroundColor DarkGray
                    Write-Host "$($change.From)" -NoNewline -ForegroundColor Red
                    Write-Host ' -> ' -NoNewline -ForegroundColor DarkGray
                    Write-Host "$($change.To)" -ForegroundColor Green
                }
            }
            if ($r.Error) {
                Write-Host "             Error: $($r.Error)" -ForegroundColor Red
            }
        }
        Write-Host ''
    }

    # Show configured items in a compact list
    $configuredResults = $Results | Where-Object Action -eq 'NoChange'
    if ($configuredResults) {
        Write-Host "  Already Configured ($($configuredResults.Count) items)" -ForegroundColor Green
        Write-Host "  -------"
        foreach ($r in $configuredResults) {
            Write-Host "  [OK]     $($r.ItemName)" -ForegroundColor DarkGreen
        }
        Write-Host ''
    }

    Write-Host $divider -ForegroundColor Cyan
    Write-Host ''
}
