[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param([ValidateSet('Enable', 'Disable')][string]$Action = 'Enable')
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this optional firewall tool as administrator.'
}
$root = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'SBMS'
$rules = foreach ($exe in @('sbms.exe', 'sbms-tray.exe')) {
    foreach ($direction in @('Inbound', 'Outbound')) {
        [pscustomobject]@{
            Name = "SBMS-Local-Offline-$exe-$direction"
            Program = Join-Path $root $exe
            Direction = $direction
        }
    }
}
foreach ($rule in $rules) {
    $existing = Get-NetFirewallRule -Name $rule.Name -ErrorAction SilentlyContinue
    if ($existing) {
        $filter = $existing | Get-NetFirewallApplicationFilter
        if ($existing.Group -ne 'SBMS Local Offline' -or
            $filter.Program -ne $rule.Program -or
            $existing.Direction.ToString() -ne $rule.Direction -or
            $existing.Action.ToString() -ne 'Block') {
            throw "Firewall rule name collision: $($rule.Name)"
        }
    }
    if ($Action -eq 'Disable') {
        if ($existing -and $PSCmdlet.ShouldProcess($rule.Name, 'Remove SBMS-only firewall rule')) {
            $existing | Remove-NetFirewallRule
        }
    } elseif ($PSCmdlet.ShouldProcess($rule.Program, "Block $($rule.Direction) traffic")) {
        if ($existing) {
            $existing | Set-NetFirewallRule -Enabled True -Profile Any
        } else {
            $options = @{
                Name = $rule.Name
                DisplayName = $rule.Name
                Group = 'SBMS Local Offline'
                Program = $rule.Program
                Direction = $rule.Direction
                Action = 'Block'
                Profile = 'Any'
                Enabled = 'True'
            }
            New-NetFirewallRule @options | Out-Null
        }
    }
}
# Do not modify global firewall defaults, Explorer, Windows services or WUDFHost.
