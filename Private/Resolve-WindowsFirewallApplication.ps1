function Resolve-WindowsFirewallApplication {
    <#
    .SYNOPSIS
        Resolves a firewall Application object to a concrete Program or Package filter.
    #>
    [CmdletBinding()]
    param (
        # Application object from a firewall rule definition
        [Parameter(Mandatory)]
        [object]
        $Application,

        # Name of the firewall rule being resolved
        [string]
        $RuleName
    )

    $whenMissingRaw = if ($Application.WhenMissing) {$Application.WhenMissing} else {'Fail'}
    if ($whenMissingRaw -notin @('Fail', 'Skip')) {
        $message = "Application WhenMissing must be Fail or Skip, not $whenMissingRaw"
        throw [WindowsFirewallApplicationConfigException]::new($message, $RuleName)
    }
    $whenMissing = [WindowsFirewallWhenMissing]$whenMissingRaw

    if (-not $Application.Type) {
        throw [WindowsFirewallApplicationConfigException]::new('Application requires Type', $RuleName)
    }

    switch ($Application.Type) {
        'AppxPackage' {
            if (-not $Application.Target) {
                $message = 'AppxPackage application requires Target'
                throw [WindowsFirewallApplicationConfigException]::new($message, $RuleName)
            }

            switch ($Application.Target) {
                'Program' {
                    if (-not $Application.PackageName) {
                        $message = 'AppxPackage application with Target Program requires PackageName'
                        throw [WindowsFirewallApplicationConfigException]::new($message, $RuleName)
                    }
                    if (-not $Application.ExecutableRelativePath) {
                        $message = 'AppxPackage application with Target Program requires ExecutableRelativePath'
                        throw [WindowsFirewallApplicationConfigException]::new($message, $RuleName)
                    }

                    $packages = Get-AppxPackage -Name $Application.PackageName -AllUsers
                    $package = $packages |
                        where {$_.InstallLocation} |
                        sort -Property {[version]$_.Version} -Descending |
                        select -First 1
                    if (-not $package) {
                        $message = if ($packages) {
                            $fullNames = $packages.PackageFullName -join ', '
                            "AppxPackage $($Application.PackageName) has no InstallLocation: $fullNames"
                        }
                        else {
                            "AppxPackage $($Application.PackageName) was not found"
                        }
                        $exception = [WindowsFirewallMissingApplicationException]::new(
                            $message,
                            $RuleName,
                            $whenMissing)
                        throw $exception
                    }

                    $appPath = Join-Path $package.InstallLocation $Application.ExecutableRelativePath
                    if (-not (Test-Path -Path $appPath -PathType Leaf)) {
                        $message = "AppxPackage executable was not found at $appPath"
                        $exception = [WindowsFirewallMissingApplicationException]::new(
                            $message,
                            $RuleName,
                            $whenMissing)
                        throw $exception
                    }

                    [pscustomobject]@{
                        Program = $appPath
                    }
                }
                'Package' {
                    if (-not $Application.PackageFamilyName) {
                        $message = 'AppxPackage application with Target Package requires PackageFamilyName'
                        throw [WindowsFirewallApplicationConfigException]::new($message, $RuleName)
                    }

                    # Firewall rules identify a package by its SID, not its family name, so convert it here
                    # for the rule to be created and to match the current state returned by the firewall
                    try {
                        $packageSid = ConvertTo-WindowsFirewallPackageSid -PackageFamilyName (
                            $Application.PackageFamilyName)
                    }
                    catch {
                        throw [WindowsFirewallApplicationConfigException]::new($_.Exception.Message, $RuleName)
                    }

                    [pscustomobject]@{
                        Package = $packageSid
                    }
                }
                default {
                    $message = "Unsupported AppxPackage target $($Application.Target)"
                    throw [WindowsFirewallApplicationConfigException]::new($message, $RuleName)
                }
            }
        }
        'ExeSearch' {
            if (-not $Application.ExecutableName) {
                $message = 'ExeSearch application requires ExecutableName'
                throw [WindowsFirewallApplicationConfigException]::new($message, $RuleName)
            }

            $rootDirs = if ($Application.RootDirs) {
                [string[]]$Application.RootDirs
            }
            else {
                @('$env:PROGRAMFILES', '${env:ProgramFiles(x86)}')
            }
            try {
                $expandedRootDirs = Expand-WindowsFirewallEnvironmentPath -Path $rootDirs
            }
            catch {
                throw [WindowsFirewallApplicationConfigException]::new($_.Exception.Message, $RuleName)
            }
            foreach ($rootDir in $expandedRootDirs) {
                if (-not (Test-Path -Path $rootDir -PathType Container)) {
                    $message = "Directory $rootDir does not exist"
                    $exception = [WindowsFirewallMissingApplicationException]::new(
                        $message,
                        $RuleName,
                        $whenMissing)
                    throw $exception
                }
            }

            $searchDepth = if ($null -ne $Application.Depth) {
                try {
                    [int]$Application.Depth
                }
                catch {
                    $message = "ExeSearch application Depth must be an integer, not $($Application.Depth)"
                    throw [WindowsFirewallApplicationConfigException]::new($message, $RuleName)
                }
            }
            else {
                5
            }
            $getChildItemParams = @{
                Path        = $expandedRootDirs
                Recurse     = $true
                Depth       = $searchDepth
                Filter      = $Application.ExecutableName
                ErrorAction = 'SilentlyContinue'
            }
            $appExe = Get-ChildItem @getChildItemParams
            if ($Application.DirectoryNamePattern) {
                $appExe = $appExe | where {$_.Directory.Name -match $Application.DirectoryNamePattern}
            }

            $appPath = ($appExe | sort -Property CreationTime -Descending |
                    select -First 1).FullName
            if (-not $appPath) {
                $searchedDirs = $expandedRootDirs -join ', '
                $message = "$($Application.ExecutableName) was not found in $searchedDirs"
                $exception = [WindowsFirewallMissingApplicationException]::new(
                    $message,
                    $RuleName,
                    $whenMissing)
                throw $exception
            }

            [pscustomobject]@{
                Program = $appPath
            }
        }
        default {
            $message = "Unsupported application type $($Application.Type)"
            throw [WindowsFirewallApplicationConfigException]::new($message, $RuleName)
        }
    }
}
