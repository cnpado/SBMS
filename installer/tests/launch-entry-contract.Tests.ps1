$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$repository = [IO.Path]::GetFullPath(
    (Join-Path $PSScriptRoot '..\..')
)
$installerScript = Join-Path $repository 'installer\SBMS.iss'
$maintenanceScript = Join-Path $repository 'installer\maintenance.ps1'
$launchBroker = Join-Path $repository 'src\launch_broker.rs'
$deviceBroker = Join-Path $repository 'src\device_broker.rs'

function Get-InnoSection {
    param(
        [Parameter(Mandatory)]
        [string]$Source,

        [Parameter(Mandatory)]
        [string]$Name
    )

    $match = [regex]::Match(
        $Source,
        "(?ms)^\[$([regex]::Escape($Name))\]\s*(?<body>.*?)(?=^\[|\z)"
    )
    if (-not $match.Success) {
        throw "Inno Setup section [$Name] was not found."
    }
    $match.Groups['body'].Value
}

Describe 'SBMS launch entry contract' {
    BeforeAll {
        $script:installerSource = [IO.File]::ReadAllText(
            $installerScript,
            [Text.Encoding]::UTF8
        )
        $script:maintenanceSource = [IO.File]::ReadAllText(
            $maintenanceScript,
            [Text.Encoding]::UTF8
        )
        $script:launchBrokerSource = [IO.File]::ReadAllText(
            $launchBroker,
            [Text.Encoding]::UTF8
        )

        $script:deviceBrokerSource = [IO.File]::ReadAllText(
            $deviceBroker, [Text.Encoding]::UTF8)

        $dispatchMarker = 'switch ($Action) {'
        $dispatchIndex = $script:maintenanceSource.LastIndexOf(
            $dispatchMarker,
            [StringComparison]::Ordinal
        )
        if ($dispatchIndex -lt 0) {
            throw 'maintenance.ps1 action dispatcher was not found.'
        }
        $definitions = $script:maintenanceSource.Substring(0, $dispatchIndex)
        $script:loadRoot = Join-Path $TestDrive 'install-root'
        New-Item -ItemType Directory -Path $script:loadRoot -Force | Out-Null
        . ([scriptblock]::Create($definitions)) `
            -Action Stop `
            -InstallRoot $script:loadRoot
    }

    It 'resolves the interactive account from the process owner SID' {
        $script:currentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
        Mock Get-Process { [pscustomobject]@{ Id = 123; SessionId = 1 } }
        Mock Get-CimInstance { [Microsoft.Management.Infrastructure.CimInstance]::new('Win32_Process') }
        Mock Invoke-CimMethod {
            [pscustomobject]@{ ReturnValue = 0; Sid = $script:currentIdentity.User.Value }
        }

        $identity = Get-InteractiveIdentity

        $identity.Sid | Should Be $script:currentIdentity.User.Value
        $identity.Name | Should Be $script:currentIdentity.Name
        Assert-MockCalled Invoke-CimMethod -Times 1 -Exactly -Scope It `
            -ParameterFilter { $MethodName -eq 'GetOwnerSid' }
    }

    It 'marks the Start menu launch as an explicit open request' {
        $icons = Get-InnoSection `
            -Source $script:installerSource `
            -Name 'Icons'
        $shortcut = @(
            $icons -split "`r?`n" |
                Where-Object {
                    $_ -match '(?i)^\s*Name:\s*"\{group\}\\SBMS"\s*;'
                }
        )

        $shortcut.Count | Should Be 1
        $shortcut[0] | Should Match (
            '(?i);\s*Filename:\s*"\{app\}\\sbms-tray\.exe"\s*;' +
            '\s*Parameters:\s*"--open"(?:\s*;|\s*$)'
        )
    }

    It 'does not register or start an elevated task during a successful install' {
        Mock Assert-InstallIdentity {}
        Mock Get-OwnedTaskSnapshots { @() }
        Mock Remove-SbmsTask {}
        Mock Find-SbmsDriverPackages { @() }
        Mock Find-ObsoleteSbmsDriverPackages { @() }
        Mock Remove-DriverPackages {}
        Mock Install-SbmsDriver {}
        Mock Register-ScheduledTask { throw 'Unexpected task registration' }
        Mock Start-ScheduledTask { throw 'Unexpected task start' }

        Install-Sbms

        Assert-MockCalled Remove-SbmsTask -Times 1 -Exactly -Scope It
        Assert-MockCalled Install-SbmsDriver -Times 1 -Exactly -Scope It
        Assert-MockCalled Register-ScheduledTask -Times 0 -Exactly -Scope It
        Assert-MockCalled Start-ScheduledTask -Times 0 -Exactly -Scope It
        $script:launchBrokerSource | Should Not Match 'lpVerb:\s*w!\("runas"\)'
        $script:deviceBrokerSource | Should Match 'lpVerb:\s*w!\("runas"\)'
        $script:installerSource | Should Match 'sbms-device-broker\.exe'
        $script:launchBrokerSource | Should Not Match 'schtasks\.exe'
    }

    It 'accepts the legacy empty task arguments during an upgrade' {
        Mock Get-ScheduledTask {
            [pscustomobject]@{
                Actions = @(
                    [pscustomobject]@{
                        Execute = $script:tray
                        Arguments = ''
                        WorkingDirectory = $script:loadRoot
                    }
                )
            }
        }

        $task = Get-VerifiedTask -Path '\SBMS\' -Name 'test'

        $task | Should Not BeNullOrEmpty
    }

    It 'rejects an unexpected action count before indexing the task action' {
        Mock Get-ScheduledTask {
            [pscustomobject]@{ Actions = @() }
        }

        $failure = $null
        try {
            Get-VerifiedTask -Path '\SBMS\' -Name 'test'
        }
        catch {
            $failure = $_
        }

        $failure | Should Not BeNullOrEmpty
        $failure.Exception.Message | Should Match 'Scheduled task collision'
    }

    It 'keeps the registered task name identical in Rust and PowerShell' {
        $rustName = [regex]::Match(
            $script:launchBrokerSource,
            '(?ms)pub const REGISTERED_TASK_NAME:\s*&str\s*=\s*r"([^"]+)";'
        )
        $powerShellPath = [regex]::Match(
            $script:maintenanceSource,
            '(?m)^\$taskPath\s*=\s*''([^'']+)'''
        )
        $powerShellName = [regex]::Match(
            $script:maintenanceSource,
            '(?m)^\$taskName\s*=\s*''([^'']+)'''
        )

        $rustName.Success | Should Be $true
        $powerShellPath.Success | Should Be $true
        $powerShellName.Success | Should Be $true
        ($powerShellPath.Groups[1].Value + $powerShellName.Groups[1].Value) |
            Should Be $rustName.Groups[1].Value
    }
}
