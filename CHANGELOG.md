# WindowsFirewall changelog

## 2.0.1

### Fixed
- A rule that failed validation (e.g. TCP without `RemotePort`) was skipped with a warning, so
  `Set-WindowsFirewallRule` disabled the existing rule of that name. It now fails the rule file before any change
  is made ([#1](https://github.com/janestreet/WindowsFirewall/issues/1))

## 2.0.0

### Added
- Dynamic keyword addresses: `Get-`, `New-` and `Remove-WindowsFirewallDynamicKeywordAddress`. Rules can name
  addresses in a `RemoteKeywordAddress` property, resolved from the definitions passed with
  `-DynamicKeywordAddressFile` (see `Rules\DynamicRules.json` and
  `DynamicKeywordAddresses\DynamicKeywordAddresses.json`). `Set-WindowsFirewallRule` creates them before the rules
  that use them and removes ones no longer referenced. A rule naming an address that is not defined fails its
  rule file, and a rule whose addresses could not be created is reported as an error. On OS versions without
  dynamic keyword addresses (e.g. Windows Server 2019) rules that need them are skipped with a warning
- `Application` objects on rules, which find the program when the rules are applied: `ExeSearch` (newest executable
  under `RootDirs`) and `AppxPackage` (with `Target` `Program` or `Package`). `WhenMissing` decides whether a rule
  whose application is not found is skipped (`Skip`) or fails the run (`Fail`, the default)
- `Set-WindowsFirewallRule -Additive` to apply only the given rules, leaving all other rules and dynamic keyword
  addresses untouched
- `Get-WindowsFirewallRule` fetches all rules in bulk and has an `-Action` filter
- `New-WindowsFirewallTempRule -Action Block` (with a typed confirmation) and `-RemoteFQDN` for outbound rules to a
  domain, using dynamic keyword addresses
- `Start-` and `Stop-WindowsFirewallAuditLogging`, and `Get-WindowsFirewallEventLogTraffic` to see which firewall
  filter allowed or blocked audited traffic

### Changed
- Breaking: `Get-WindowsFirewallAppPath` and wildcard `Program` paths are removed in favour of `Application`
  objects
- `New-WindowsFirewallTempRule -RemoteAddress` is optional and defaults to any address
- A rule's `Package` must be a package SID (S-1-15-2-...); use an `Application` with `Target` `Package` to give a
  package family name
- `Set-WindowsFirewallRule` reports a failure against the rule it happened for and still applies the other rules,
  instead of stopping the run

### Fixed
- `Test-WindowsFirewallHealthProbe` matched the port anywhere in a log line (443 matched a source port such as
  54430, a destination port such as 4430 or 8443, or an address), so unrelated drops could create the temporary
  allow rule and then disable the profile's inbound default-deny. It now matches the protocol and destination port
  fields
- `Test-WindowsFirewallHealthProbe` returned nothing after a recent reboot; it now returns `$true`
- A rule whose wildcard `Program` path matched nothing was created without `-Program`, so it applied to all
  programs. With `Application` objects such a rule is skipped or fails the run
- A failed `Disable-NetFirewallRule` was reported as a successful Disable
- `ICMPv4` temporary rules always failed, and a `Port` with a protocol other than TCP or UDP was ignored, which
  could make a block rule cover every port. It is now rejected
- A temporary rule's expiry was written and parsed in the current culture, so it could fail to round trip
- `Set-WindowsFirewallRule` threw when there was nothing to report
